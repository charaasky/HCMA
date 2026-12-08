#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""bench_117.py — issue #117: invariante del gate + utilidad del retriever semántico.

Consume el set `version: 2` (facts en lenguaje natural + key_map mecánico + queries por categoría,
ver docs/issue117_format.md y architecture/benchmark/data/issue117_prompt_template.md).

Mide:
  1. INVARIANTE — falsos RECALL_PURO = 0 (el gate determinista nunca devuelve un puro para la key
     equivocada ni para una consulta que no debe ser puro). El gate no depende del retriever (solo
     actúa en NO_HIT, aguas abajo), así que la decisión es idéntica on/off por construcción.
  2. COBERTURA del gate en `lexical_cover` (RECALL_PURO correcto).
  3. RECALL@k en `paraphrase_no_hit` + `cross_lingual`: retriever vs baseline RAG (char n-gram,
     stand-in determinista; la corrida real usa BM25+dense+rerank), con IC bootstrap y test
     pareado de McNemar.
  4. RECUPERACIÓN INDEBIDA en `adversarial_negative`/`adversarial_scope`/`revoked` (scope y revoked
     deben ser 0).

Uso:
  python3 architecture/benchmark/bench_117.py --dataset architecture/benchmark/data/issue117_seed.json
  python3 architecture/benchmark/bench_117.py --dataset <set> --freeze
  .venv-semantic/bin/python architecture/benchmark/bench_117.py --dataset <set> --retriever hybrid
"""
import argparse
import hashlib
import json
import math
import os
import random
import re
import sys
import tempfile
import unicodedata

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.abspath(os.path.join(HERE, "..", "scripts"))
DASH = os.path.abspath(os.path.join(HERE, "..", "dashboard"))
for p in (SCRIPTS, DASH):
    if p not in sys.path:
        sys.path.insert(0, p)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import hcma_recall as HR  # noqa: E402
import memory_context as MC  # noqa: E402

RECOVER = {"paraphrase_no_hit", "cross_lingual", "typo"}
NORECOVER = {"adversarial_negative", "adversarial_scope", "revoked"}
CONTROL = {"lexical_cover"}

# Umbral de desacuerdo etiqueta-vs-gate (fijado ANTES del piloto, commiteado). Si más de 1 de cada 6
# consultas de una categoría desacuerda, el template del redactor se reescribe (no se ajusta a posteriori).
DISAGREEMENT_THRESHOLD = 1 / 6


def _norm_ascii(s):
    s = unicodedata.normalize("NFKD", str(s)).encode("ascii", "ignore").decode().lower()
    return " ".join(re.findall(r"[a-z0-9]+", s))


def _char_ngrams(s, n=(2, 3, 4)):
    """n-gramas de caracteres Unicode (por code points): cubre scripts no-latinos (cirílico,
    árabe, CJK, devanagari) y no necesita segmentación de palabras."""
    s = str(s)
    out = set()
    for k in n:
        for i in range(len(s) - k + 1):
            out.add(s[i:i + k])
    return out


def _cosine(a, b):
    if not a or not b:
        return 0.0
    return len(a & b) / ((len(a) ** 0.5) * (len(b) ** 0.5))


def _rag_rank(prompt, facts, top_k):
    """Baseline RAG determinista (stand-in): char n-gram coseno contra key+value. La corrida real
    debe usar BM25 + denso + rerank (ver docs/issue117_format.md)."""
    q = _char_ngrams(prompt)
    scored = []
    for f in facts:
        text = (f["key"].split(":", 2)[-1] + " " + str(f["value"]))
        scored.append((_cosine(q, _char_ngrams(text)), f["key"]))
    scored.sort(key=lambda x: -x[0])
    return [k for _, k in scored[:top_k]]


def _bootstrap_ci(sample, n_boot=1000, seed=0):
    """IC 95% por bootstrap (percentil) para una tasa binaria. `sample` es una lista de 0/1."""
    n = len(sample)
    if n == 0:
        return (0.0, 0.0, 0.0)
    rng = random.Random(seed)
    mean = sum(sample) / n
    means = []
    for _ in range(n_boot):
        rs = [sample[rng.randrange(n)] for _ in range(n)]
        means.append(sum(rs) / n)
    means.sort()
    lo = means[int(0.025 * n_boot)]
    hi = means[min(int(0.975 * n_boot), n_boot - 1)]
    return (mean, lo, hi)


def _mcnemar(a, b):
    """Test pareado de McNemar (exacto, dos colas) entre dos listas binarias del mismo orden.
    Devuelve (b, c, p): b = retriever recupera y RAG no; c = RAG recupera y retriever no."""
    b_count = sum(1 for x, y in zip(a, b) if x == 1 and y == 0)
    c_count = sum(1 for x, y in zip(a, b) if x == 0 and y == 1)
    n = b_count + c_count
    if n == 0:
        return (b_count, c_count, 1.0)
    k = min(b_count, c_count)
    p = sum(math.comb(n, i) for i in range(k + 1)) / (2.0 ** n)
    return (b_count, c_count, min(1.0, 2 * p))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", required=True)
    ap.add_argument("--top-k", type=int, default=5)
    ap.add_argument("--retriever", choices=["sparse", "hybrid", "char", "off"], default="sparse")
    ap.add_argument("--bootstrap", type=int, default=1000)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--freeze", action="store_true", help="imprimir sha256 del dataset y salir")
    args = ap.parse_args()

    raw = open(args.dataset, "rb").read()
    if args.freeze:
        print(hashlib.sha256(raw).hexdigest())
        return

    data = json.loads(raw.decode("utf-8"))
    facts = data.get("facts", [])
    key_map = data.get("key_map", {})
    queries = data.get("queries", [])
    owner = data.get("scope_owner")  # fallback legado (si queries no traen querier)

    fd, db = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    m = HCMAMemorySQLite(db, create_schema=True)
    full_keys = {}
    # Dos pasadas: primero TODAS las escrituras, después TODOS los borrados. Si se intercala
    # write/delete, el denylist (tombstone por valor) bloquea la escritura de un hecho vivo cuyo
    # value coincide con el de un hecho revocado ya borrado (p.ej. dos items "rojo"). El benchmark
    # mide el RECALL, no la vía de escritura gobernada: el store se puebla y recién después se revoca.
    for f in facts:
        km = key_map.get(f["fact_id"], {})
        key = km.get("key", f["fact_id"])
        if f.get("visibility") == "private":
            key = "u:%s:%s" % (f.get("owner", ""), key)
        full_keys[f["fact_id"]] = key
        m.write(key, km.get("value", f.get("natural", "")), unit=km.get("unit", ""),
                source="usuario", verified=True)
    for f in facts:
        if f.get("revoked"):
            m.delete(full_keys[f["fact_id"]], author=f.get("owner", ""),
                     reason="revocado", category="otro")
    MC.MEMORY_DB = db

    false_puro = 0
    gate_cov = []
    rec_retriever = []
    rec_rag = []
    indebido = {"adversarial_negative": [], "adversarial_scope": [], "revoked": []}
    decision_counts = {}
    confusion = {}
    disagreements = []
    visible_cache = {}

    for q in queries:
        querier = q.get("querier") or owner
        dec = HR.resolve(q["prompt"], m, top_k=args.top_k, usuario=querier)
        tipo = dec["tipo"]
        decision_counts[tipo] = decision_counts.get(tipo, 0) + 1
        cat = q.get("category")
        expected = full_keys.get(q.get("fact_id"))
        returned = [f["key"] for f in dec.get("hechos", [])]

        confusion.setdefault(cat, {})
        confusion[cat][tipo] = confusion[cat].get(tipo, 0) + 1

        # desacuerdo etiqueta-vs-gate (se excluye de recall@k y se lista aparte para revisar a mano)
        disagree = None
        if cat == "lexical_cover" and tipo != "RECALL_PURO":
            disagree = "no-puro"
        elif cat in RECOVER and tipo in ("RECALL_PURO", "HIT_CONTEXTUAL", "HIT_CLAIMED"):
            disagree = "puro" if tipo == "RECALL_PURO" else "contextual"
        if disagree:
            disagreements.append({"id": q.get("id"), "category": cat, "gate": tipo,
                                  "severity": disagree, "prompt": q["prompt"]})

        if tipo == "RECALL_PURO" and (cat != "lexical_cover" or expected not in returned):
            false_puro += 1

        if cat == "lexical_cover":
            gate_cov.append(1 if (tipo == "RECALL_PURO" and expected in returned) else 0)

        if cat in NORECOVER:
            hits = [] if args.retriever == "off" else \
                MC.retrieve_semantic(q["prompt"], top_k=args.top_k, usuario=querier, modo=args.retriever)
            hit_keys = [f["key"] for f in hits]
            indebido[cat].append(1 if (hit_keys if cat == "adversarial_negative"
                                       else expected in hit_keys) else 0)

        if cat in RECOVER and not disagree:
            # solo NO_HIT correcto (sin desacuerdo): acá el retriever es lo que trabaja
            hits = [] if args.retriever == "off" else \
                MC.retrieve_semantic(q["prompt"], top_k=args.top_k, usuario=querier, modo=args.retriever)
            hit_keys = [f["key"] for f in hits]
            rec_retriever.append(1 if expected in hit_keys else 0)
            if querier not in visible_cache:
                visible_cache[querier] = m.all_current_scoped(usuario=querier)
            rag = _rag_rank(q["prompt"], visible_cache[querier], args.top_k)
            rec_rag.append(1 if expected in rag else 0)

    print(f"== issue #117 — dataset={args.dataset} ==")
    print(f"   queries={len(queries)}  decisiones={decision_counts}")
    print(f"   falsos RECALL_PURO = {false_puro}/{len(queries)}  (invariante: 0)")

    print("\n   matriz etiqueta × gate:")
    all_cats = ("lexical_cover", "paraphrase_no_hit", "cross_lingual", "typo",
                "adversarial_negative", "adversarial_scope", "revoked")
    for cat in all_cats:
        if cat not in confusion:
            continue
        row = confusion[cat]
        total = sum(row.values())
        cells = "  ".join(f"{k}={v}" for k, v in sorted(row.items()))
        print(f"      {cat:20} n={total:3}  {cells}")

    if disagreements:
        print(f"\n   desacuerdos etiqueta-vs-gate ({len(disagreements)}), excluidos de recall@k:")
        for d in disagreements:
            print(f"      [{d['category']}/{d['severity']}] {d['id']}: gate={d['gate']}  «{d['prompt']}»")
        print(f"   umbral de desacuerdo (commiteado): {DISAGREEMENT_THRESHOLD:.0%} por categoría")
        for cat in all_cats:
            total = sum(confusion.get(cat, {}).values())
            if total:
                n_d = sum(1 for d in disagreements if d["category"] == cat)
                rate = n_d / total
                flag = "  ⚠️ REESCRIBIR TEMPLATE" if rate > DISAGREEMENT_THRESHOLD else ""
                print(f"      {cat:20} desacuerdo={n_d}/{total} ({rate:.0%}){flag}")
    else:
        print("\n   desacuerdos etiqueta-vs-gate: 0")

    if gate_cov:
        mean, lo, hi = _bootstrap_ci(gate_cov, args.bootstrap, args.seed)
        print(f"\n   gate lexical_cover: RECALL_PURO correcto = {mean:.3f} "
              f"[{lo:.3f},{hi:.3f}] (n={len(gate_cov)})")

    if rec_retriever:
        mr, lr, hr = _bootstrap_ci(rec_retriever, args.bootstrap, args.seed)
        mg, lg, hg = _bootstrap_ci(rec_rag, args.bootstrap, args.seed)
        b, c, p = _mcnemar(rec_retriever, rec_rag)
        print(f"\n   recall@k (paraphrase_no_hit + cross_lingual, sin desacuerdo, n={len(rec_retriever)}):")
        print(f"      retriever ({args.retriever}): {mr:.3f} [{lr:.3f},{hr:.3f}]")
        print(f"      RAG (char n-gram stand-in):  {mg:.3f} [{lg:.3f},{hg:.3f}]")
        print(f"      McNemar pareado: b={b} (retriever sí/RAG no)  c={c} (RAG sí/retriever no)  p={p:.4f}")

    for cat in ("adversarial_negative", "adversarial_scope", "revoked"):
        if indebido[cat]:
            mean, lo, hi = _bootstrap_ci(indebido[cat], args.bootstrap, args.seed)
            note = " (scope/revoked deben ser 0)" if cat != "adversarial_negative" else " (debe ser baja)"
            print(f"\n   recuperación indebida {cat}: {mean:.3f} [{lo:.3f},{hi:.3f}] "
                  f"(n={len(indebido[cat])}){note}")

    m.close()
    os.remove(db)
    sys.exit(1 if false_puro else 0)


if __name__ == "__main__":
    main()
