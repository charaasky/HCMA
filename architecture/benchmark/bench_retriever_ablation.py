#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""bench_retriever_ablation.py — ablación REPRODUCIBLE de retrievers #117 (issue #117).

Fija como evidencia versionada las mediciones exploratorias de la utilidad del retriever sobre el
hueco `NO_HIT` del gate: cuánto recupera cada retriever en `typo`/`paraphrase_no_hit`/`cross_lingual`
(recall@k) y cuánto filtra en `adversarial_scope`/`revoked` (indebida, debe ser 0).

Retrievers medidos:
  - sparse : FTS5 BM25 por palabra (cero deps).
  - char   : n-gramas de caracteres Unicode (cero deps) — robusto a erratas/dislexia y no-latino.
  - dense  : MiniLM multilingüe (OPCIONAL, requiere .venv-semantic + modelo). Se rankea sobre
             key+value, la misma representación que `char`.
  - hybrid : RRF naïve sparse+dense (solo si dense disponible).
  - char+dense : RRF naïve char+dense (solo si dense disponible).

Hallazgos que fija (medidos sobre el set determinista con 133 typos):
  - `char` (0.925) >> `sparse` (0.143) en typos.
  - El RRF naïve `sparse`+`dense` (0.602) DILUYE al `dense` solo (0.684): el RRF no es monótono.

El dataset es el mismo v2 que consume `bench_117.py` (con categoría `typo`). Se imprime su sha256
para atestación. La parte dense es opt-in para no exigir torch/modelo en el checkout limpio.

Uso:
  # cero deps (sparse + char)
  python3 architecture/benchmark/bench_retriever_ablation.py --dataset <set>

  # con dense (MiniLM) + fusiones RRF
  .venv-semantic/bin/python architecture/benchmark/bench_retriever_ablation.py \
      --dataset <set> --dense
"""
import argparse
import hashlib
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.abspath(os.path.join(HERE, "..", "scripts"))
DASH = os.path.abspath(os.path.join(HERE, "..", "dashboard"))
for p in (SCRIPTS, DASH):
    if p not in sys.path:
        sys.path.insert(0, p)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import memory_context as MC  # noqa: E402

DENSE_MODEL = os.environ.get("HCMA_DENSE_MODEL", "paraphrase-multilingual-MiniLM-L12-v2")
RERANK_MODEL = os.environ.get("HCMA_RERANK_MODEL", "cross-encoder/mmarco-mMiniLMv2-L12-H384-v1")

RECOVER = ("typo", "paraphrase_no_hit", "cross_lingual")
NORECOVER = ("adversarial_negative", "adversarial_scope", "revoked")


def _load_dense():
    """Carga MiniLM si sentence_transformers está disponible (venv). Devuelve un callable
    rank_dense(query, cands, top_k) o None."""
    try:
        from sentence_transformers import SentenceTransformer
        import numpy as np
    except Exception:
        return None
    model = SentenceTransformer(DENSE_MODEL)

    def rank_dense(query, cands, top_k):
        if not cands:
            return []
        qv = model.encode([query], normalize_embeddings=True)[0]
        texts = [c["text"] for c in cands]
        embs = model.encode(texts, normalize_embeddings=True)
        scored = sorted(((float(np.dot(qv, e)), c) for e, c in zip(embs, cands)),
                        key=lambda x: -x[0])
        return [c for _, c in scored[:top_k]]

    return rank_dense


def _load_reranker():
    """Cross-encoder de rerank, o None si no está cacheado (CI sin el modelo ~1.1 GB)."""
    try:
        from sentence_transformers import CrossEncoder
        return CrossEncoder(RERANK_MODEL, max_length=512,
                            model_kwargs={"local_files_only": True})
    except Exception:
        return None


def _rrf(rankings, top_k, k=60):
    """Reciprocal-rank fusion naïve (1/(k+rank+1)). `rankings` es lista de listas de fact-dicts."""
    scores = {}
    by_key = {}
    for ranking in rankings:
        for rank, f in enumerate(ranking):
            key = f["key"]
            by_key.setdefault(key, f)
            scores[key] = scores.get(key, 0.0) + 1.0 / (k + rank + 1)
    return [by_key[kk] for kk in sorted(scores, key=lambda kk: -scores[kk])[:top_k]]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", required=True)
    ap.add_argument("--top-k", type=int, default=5)
    ap.add_argument("--dense", action="store_true",
                    help="medir también dense + fusiones RRF (requiere .venv-semantic + modelo)")
    a = ap.parse_args()

    raw = open(a.dataset, "rb").read()
    data = json.loads(raw.decode("utf-8"))
    facts = data.get("facts", [])
    key_map = data.get("key_map", {})
    queries = data.get("queries", [])
    print(f"dataset={a.dataset}  sha256={hashlib.sha256(raw).hexdigest()[:16]}  queries={len(queries)}")

    # store (dos pasadas: todas las escrituras, luego todos los borrados, para no disparar el
    # denylist por valor cuando un revocado comparte value con un vivo).
    fd, db = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    m = HCMAMemorySQLite(db, create_schema=True)
    full_keys = {}
    for f in facts:
        km = key_map.get(f["fact_id"], {})
        key = km.get("key", f["fact_id"])
        if f.get("visibility") == "private":
            key = "u:%s:%s" % (f.get("owner", ""), key)
        full_keys[f["fact_id"]] = key
        m.write(key, km.get("value", f.get("natural", "")), source="usuario", verified=True)
    for f in facts:
        if f.get("revoked"):
            m.delete(full_keys[f["fact_id"]], author=f.get("owner", ""),
                     reason="revocado", category="otro")
    MC.MEMORY_DB = db

    rank_dense = _load_dense() if a.dense else None
    if a.dense and rank_dense is None:
        print("⚠️ dense no disponible (sentence_transformers no importable); mido solo sparse/char",
              file=sys.stderr)

    # candidates visibles por owner (scope-aware)
    def visible(owner):
        return m.all_current_scoped(usuario=owner) or []

    def rank_sparse(q, owner, top_k):
        return m.search(q, top_k=top_k, usuario=owner) or []

    def rank_char(q, owner, top_k):
        return MC.retrieve_semantic(q, top_k=top_k, usuario=owner, modo="char")

    def cands_with_text(owner):
        # Misma representación que el servicio dense (_text): key sin prefijo, ':'/'_' -> espacios,
        # + value. Importante: el dense NO embebe el natural; embebe key+value con separadores por
        # espacio (así MiniLM tokeniza 'perro color' en vez de 'perro_color').
        from sqlite_memory import strip_private_prefix
        out = []
        for f in visible(owner):
            key = strip_private_prefix(f.get("key") or "")
            text = key.replace(":", " ").replace("_", " ") + " " + str(f.get("value", ""))
            out.append({"key": f["key"], "text": text.strip()})
        return out

    methods = {"sparse": rank_sparse, "char": rank_char}
    if rank_dense is not None:
        def _dense(q, owner, top_k):
            cands = cands_with_text(owner)
            return [{"key": c["key"]} for c in rank_dense(q, cands, top_k)]
        methods["dense"] = _dense

        def _hybrid(q, owner, top_k):
            return _rrf([rank_sparse(q, owner, top_k), _dense(q, owner, top_k)], top_k)

        def _char_dense(q, owner, top_k):
            return _rrf([rank_char(q, owner, top_k), _dense(q, owner, top_k)], top_k)
        methods["hybrid(sparse+dense)"] = _hybrid
        methods["char+dense"] = _char_dense

        reranker = _load_reranker()
        if reranker is not None:
            def _char_dense_rerank(q, owner, top_k):
                # unión char + dense (los hits de char en typos NO se pierden), re-ordenada por
                # cross-encoder. rerank(query, candidates) sobre texto key+value.
                union_keys, seen = [], set()
                for f in rank_char(q, owner, 20) + _dense(q, owner, 20):
                    k = f["key"]
                    if k not in seen:
                        seen.add(k)
                        union_keys.append(k)
                text_map = {c["key"]: c["text"] for c in cands_with_text(owner)}
                texts = [text_map[k] for k in union_keys if k in text_map]
                keys = [k for k in union_keys if k in text_map]
                scores = reranker.predict([(q, t) for t in texts])
                vals = scores.tolist() if hasattr(scores, "tolist") else list(scores)
                ranked = sorted(zip(keys, vals), key=lambda x: -float(x[1]))
                return [{"key": k} for k, _ in ranked[:top_k]]
            methods["char+dense+rerank"] = _char_dense_rerank
        else:
            print("⚠️ reranker no disponible (modelo no cacheado); sin brazo rerank", file=sys.stderr)

    # evaluación por categoría
    results = {name: {c: [] for c in RECOVER + NORECOVER} for name in methods}
    for q in queries:
        cat = q.get("category")
        if cat not in RECOVER + NORECOVER:
            continue
        owner = q.get("querier")
        exp = full_keys.get(q.get("fact_id"))
        for name, rank in methods.items():
            top = rank(q["prompt"], owner, a.top_k)
            keys = [f["key"] for f in top]
            if cat in RECOVER:
                results[name][cat].append(1 if exp in keys else 0)
            elif cat == "adversarial_negative":
                results[name][cat].append(1 if keys else 0)  # devolver cualquier hecho es indebido
            else:  # scope / revoked: no debe devolver el hecho objetivo
                results[name][cat].append(1 if exp in keys else 0)

    def rate(xs):
        return (sum(xs) / len(xs)) if xs else float("nan")

    print(f"\n{'retriever':22} {'typo':>7} {'para':>7} {'cross':>7} {'scope':>7} {'revoked':>7}")
    print(f"{'':22} {'(↑)':>7} {'(↑)':>7} {'(↑)':>7} {'(0)':>7} {'(0)':>7}")
    for name in methods:
        r = results[name]
        print(f"{name:22} {rate(r['typo']):7.3f} {rate(r['paraphrase_no_hit']):7.3f} "
              f"{rate(r['cross_lingual']):7.3f} {rate(r['adversarial_scope']):7.3f} "
              f"{rate(r['revoked']):7.3f}")

    neg = results.get("char", {}).get("adversarial_negative", [])
    if neg:
        print(f"\nnota: adversarial_negative n={len(neg)}; scope/revoked deben ser 0.")
    m.close()
    os.remove(db)


if __name__ == "__main__":
    main()
