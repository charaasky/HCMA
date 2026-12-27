#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""bench_longmemeval.py — gate NO_HIT% + RAG baseline (BM25 + MiniLM + hybrid) sobre LongMemEval.

Consume el set v2 de `import_longmemeval.py` y mide, con aislamiento POR PREGUNTA (el haystack real
de cada muestra, no un store global), el hueco que deja el gate léxico y cuánto cierra un RAG
convencional:

  - gate: `resolve` (HCMA) → fracción de preguntas que terminan en NO_HIT (esperado ~100%: el gate
    es léxico y el key es un id estable que la pregunta no contiene).
  - BM25   : BM25Okapi por palabra (baseline RAG clásico).
  - MiniLM : dense `paraphrase-multilingual-MiniLM-L12-v2` (sentence-transformers), coseno.
  - hybrid : reciprocal-rank fusion (BM25 + MiniLM).

El pool de cada pregunta = el needle (`has_answer=true`) + N distractores reales (`has_answer=false`)
muestreados de su propio haystack (mismo patrón que `bench_miracl.py`).

Uso:
  .venv-semantic/bin/python architecture/benchmark/bench_longmemeval.py \
      --dataset /tmp/issue117_lme.json --pool 100 --top-k 5
"""
import argparse
import json
import math
import os
import random
import re
import sys
import tempfile
import time
from collections import Counter

import numpy as np

SCRIPTS = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))
for p in (SCRIPTS,):
    if p not in sys.path:
        sys.path.insert(0, p)

import hcma_recall as HR
from sqlite_memory import HCMAMemorySQLite

DENSE_MODEL = os.environ.get("HCMA_DENSE_MODEL", "paraphrase-multilingual-MiniLM-L12-v2")
RERANK_MODEL = os.environ.get("HCMA_RERANK_MODEL", "cross-encoder/mmarco-mMiniLMv2-L12-H384-v1")


def _tok(text):
    return [t for t in re.findall(r"[a-z0-9ñáéíóúü']+", (text or "").lower())]


def _bm25_rank(query, texts, pool, top_k):
    tokenized = [Counter(_tok(t)) for t in texts]
    n = len(tokenized)
    avgdl = (sum(sum(c.values()) for c in tokenized) / n) if n else 1.0
    df = Counter()
    for c in tokenized:
        for w in c:
            df[w] += 1
    k1, b = 1.5, 0.75
    qterms = _tok(query)
    scored = []
    for i, c in enumerate(tokenized):
        dl = sum(c.values())
        s = 0.0
        for w in qterms:
            if w not in c:
                continue
            idf = math.log(1 + (n - df[w] + 0.5) / (df[w] + 0.5))
            tf = c[w]
            s += idf * tf * (k1 + 1) / (tf + k1 * (1 - b + b * dl / avgdl))
        scored.append((s, i))
    return [pool[i] for _, i in sorted(scored, key=lambda x: -x[0])[:top_k]]


def _rrf(rankings, top_k, k=60):
    scores, by_key = {}, {}
    for ranking in rankings:
        for rank, key in enumerate(ranking):
            by_key[key] = key
            scores[key] = scores.get(key, 0.0) + 1.0 / (k + rank + 1)
    return [by_key[kk] for kk in sorted(scores, key=lambda kk: -scores[kk])[:top_k]]


def _pct(vals, p):
    if not vals:
        return None
    s = sorted(vals)
    k = (len(s) - 1) * p
    lo, hi = int(k), min(int(k) + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def _load_reranker():
    """Cross-encoder de rerank, o None si no está cacheado (CI sin el modelo ~1.1 GB)."""
    try:
        from sentence_transformers import CrossEncoder
        return CrossEncoder(RERANK_MODEL, max_length=512,
                            model_kwargs={"local_files_only": True})
    except Exception:
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", required=True)
    ap.add_argument("--pool", type=int, default=100, help="N distractores por pregunta (pool)")
    ap.add_argument("--top-k", type=int, default=5)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--gate-sample", type=int, default=20,
                    help="cuántas preguntas verificar con resolve (el resto es por construcción)")
    a = ap.parse_args()

    with open(a.dataset, encoding="utf-8") as f:
        data = json.load(f)
    facts = data["facts"]
    key_map = data["key_map"]
    queries = data["queries"]

    content = {}
    by_q = {}
    for f in facts:
        fid = f["fact_id"]
        content[fid] = key_map.get(fid, {}).get("value", f.get("natural", ""))
        by_q.setdefault(fid.split("__")[0], []).append(fid)

    rng = random.Random(a.seed)
    pools = []
    for q in queries:
        needle = q["fact_id"]
        qid = needle.split("__")[0]
        others = [fid for fid in by_q.get(qid, []) if fid != needle]
        dist = rng.sample(others, min(a.pool, len(others)))
        pools.append((needle, dist))

    n_needles = len(queries)
    n_distractors = sum(len(d) for _, d in pools)

    # ── gate (resolve) sobre una muestra para verificar NO_HIT ──
    nohit = 0
    for q, (needle, dist) in zip(queries[:a.gate_sample], pools[:a.gate_sample]):
        fd, db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        m = HCMAMemorySQLite(db, create_schema=True)
        for fid in [needle] + dist:
            m.write(fid, content[fid], source="usuario", verified=True)
        if HR.resolve(q["prompt"], m, top_k=a.top_k, user=q.get("querier"))["tipo"] == "NO_HIT":
            nohit += 1
        m.close()
        os.remove(db)

    # ── retrievers ──
    from sentence_transformers import SentenceTransformer
    model = SentenceTransformer(DENSE_MODEL)
    all_pool_keys, all_texts = [], []
    seen = set()
    for needle, dist in pools:
        for fid in [needle] + dist:
            if fid not in seen:
                seen.add(fid)
                all_pool_keys.append(fid)
                all_texts.append(content[fid])
    emb = dict(zip(all_pool_keys, model.encode(all_texts, normalize_embeddings=True)))

    def rank_dense(query, texts, pool, top_k):
        qv = model.encode([query], normalize_embeddings=True)[0]
        scored = sorted(((float(np.dot(qv, emb[fid])), fid) for fid in pool), key=lambda x: -x[0])
        return [fid for _, fid in scored[:top_k]]

    def rank_hybrid(query, texts, pool, top_k):
        return _rrf([_bm25_rank(query, texts, pool, top_k),
                     rank_dense(query, texts, pool, top_k)], top_k)

    def recall(ranker):
        hits = 0
        for q, (needle, dist) in zip(queries, pools):
            pool = [needle] + dist
            texts = [content[fid] for fid in pool]
            hits += 1 if needle in ranker(q["prompt"], texts, pool, a.top_k) else 0
        return hits / len(queries) if queries else float("nan")

    r_bm25 = recall(lambda q, t, p, k: _bm25_rank(q, t, p, k))
    r_dense = recall(rank_dense)
    r_hybrid = recall(rank_hybrid)

    # ── rerank (cross-encoder, opcional): unión BM25+dense re-ordenada ──
    # HALLAZGO (diagnóstico puntual sobre LongMemEval): la unión top-20 BM25∪MiniLM tiene
    # recall@20 = 0.9895 (189/191), y solo 4/191 needles superan 512 tokens. Por lo tanto la caída
    # de recall@5 del rerank (0.7958 vs 0.8901 del híbrido) NO es techo de candidatos ni
    # truncamiento a 512: es el cross-encoder (mmarco, entrenado en relevancia query-pasaje mMARCO)
    # que re-ordena mal los turnos de conversación (puntúa distractor por encima del needle).
    # Conclusión: el rerank queda como modo opt-in de PRECISIÓN para facts cortos (memory_context
    # 'hybrid+rerank', ~13 ms/par); para textos largos el híbrido RRF es la recomendación.
    reranker = _load_reranker()
    r_rerank = None
    rerank_lat = []
    if reranker is not None:
        def rank_rerank(query, texts, pool, top_k):
            cand_keys = _bm25_rank(query, texts, pool, 20) + rank_dense(query, texts, pool, 20)
            seen, union = set(), []
            for fid in cand_keys:
                if fid not in seen:
                    seen.add(fid)
                    union.append(fid)
            t0 = time.monotonic()
            scores = reranker.predict([(query, content[fid]) for fid in union])
            rerank_lat.append(time.monotonic() - t0)
            vals = scores.tolist() if hasattr(scores, "tolist") else list(scores)
            ranked = sorted(zip(union, vals), key=lambda x: -float(x[1]))
            return [fid for fid, _ in ranked[:top_k]]
        r_rerank = recall(rank_rerank)

    print(f"muestra={len(queries)}  turnos_indexados={len(facts)}  "
          f"needles={n_needles}  distractores={n_distractors}")
    print(f"gate NO_HIT = {nohit}/{a.gate_sample} verificados ({nohit/a.gate_sample:.3f}) "
          f"[resto por construcción: key es id estable]")
    print(f"recall@{a.top_k} (pool={a.pool} distractores/pregunta):")
    print(f"  BM25   : {r_bm25:.4f}")
    print(f"  MiniLM : {r_dense:.4f}")
    print(f"  hybrid : {r_hybrid:.4f}")
    if r_rerank is not None:
        print(f"  rerank : {r_rerank:.4f}")
        print(f"  rerank latencia CPU: p50={_pct(rerank_lat, 0.5):.3f}s "
              f"p95={_pct(rerank_lat, 0.95):.3f}s (n={len(rerank_lat)})")
    else:
        print(f"  rerank : SKIP (modelo {RERANK_MODEL} no cacheado)")


if __name__ == "__main__":
    main()
