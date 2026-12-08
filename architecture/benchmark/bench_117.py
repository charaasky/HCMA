#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""bench_117.py — issue #117: invariante del gate + utilidad del retriever semántico (NO_HIT).

Mide, sobre un set CONGELADO de (prompt, expected_key):

  1. INVARIANTE — falsos RECALL_PURO = 0: el gate determinista nunca devuelve RECALL_PURO para la
     key equivocada (ni para una consulta que se espera `no_hit`). El gate NO depende del retriever
     (el retriever solo actúa en NO_HIT, aguas abajo), así que la decisión es idéntica con el
     retriever on/off por construcción; acá se mide el falso RECALL_PURO como guardia de regresión.
  2. UTILIDAD — de las consultas que caen a NO_HIT *sin hechos* (paráfrasis/otro idioma: la key no
     cubre el prompt), qué fracción recupera el hecho correcto, con el retriever semántico
     (sparse/hybrid) y con un baseline RAG (char n-gram coseno, determinista, stand-in de B0).

Set: --dataset <json>. --freeze imprime el sha256 del set (para fijarlo/atestiguarlo). El set FINAL
no debe ser generado por el autor (issue #117): redactado por otra persona u otro modelo con
instrucciones fijas. El .json de semilla es SOLO para correr el harness, no el held-out.

Formato del JSON:
  {"scope_owner": "mauro",
   "facts": [{"key","value","unit","source","verified","meta"}...],
   "queries": [{"id","prompt","expected_key","kind"}...]}   # kind: lexical_hit|paraphrase_no_hit|adversarial_negative

Uso:
  python3 architecture/benchmark/bench_117.py --dataset architecture/benchmark/data/issue117_seed.json
  python3 architecture/benchmark/bench_117.py --dataset ... --freeze
  .venv-semantic/bin/python architecture/benchmark/bench_117.py --dataset ... --retriever hybrid
"""
import argparse
import hashlib
import json
import os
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


def _norm_ascii(s):
    s = unicodedata.normalize("NFKD", str(s)).encode("ascii", "ignore").decode().lower()
    return " ".join(re.findall(r"[a-z0-9]+", s))


def _char_ngrams(s, n=(3, 4)):
    s = _norm_ascii(s).replace(" ", "")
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
    """Baseline RAG determinista: char n-gram coseno del prompt contra key+value de cada hecho."""
    q = _char_ngrams(prompt)
    scored = []
    for f in facts:
        text = (f["key"].split(":", 2)[-1] + " " + str(f["value"]))
        scored.append((_cosine(q, _char_ngrams(text)), f["key"]))
    scored.sort(key=lambda x: -x[0])
    return [k for _, k in scored[:top_k]]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", required=True)
    ap.add_argument("--top-k", type=int, default=5)
    ap.add_argument("--retriever", choices=["sparse", "hybrid", "off"], default="sparse")
    ap.add_argument("--freeze", action="store_true", help="imprimir sha256 del dataset y salir")
    args = ap.parse_args()

    raw = open(args.dataset, "rb").read()
    if args.freeze:
        print(hashlib.sha256(raw).hexdigest())
        return

    data = json.loads(raw.decode("utf-8"))
    facts = data.get("facts", [])
    queries = data.get("queries", [])
    owner = data.get("scope_owner")

    fd, db = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    m = HCMAMemorySQLite(db, create_schema=True)
    for f in facts:
        m.write(f["key"], f["value"], unit=f.get("unit", ""),
                source=f.get("source", "usuario"), verified=f.get("verified", True),
                meta=f.get("meta"))
    MC.MEMORY_DB = db

    false_puro = 0
    n = 0
    decision_counts = {}
    nohit_paraphrase = []  # NO_HIT sin hechos (paráfrasis/otro idioma: acá actúa el retriever)

    for q in queries:
        n += 1
        dec = HR.resolve(q["prompt"], m, top_k=args.top_k, usuario=owner)
        tipo = dec["tipo"]
        decision_counts[tipo] = decision_counts.get(tipo, 0) + 1
        expected = q.get("expected_key")
        returned = [f["key"] for f in dec.get("hechos", [])]
        # falso RECALL_PURO: puro con key equivocada, o puro cuando se esperaba no_hit
        if tipo == "RECALL_PURO" and (expected == "no_hit" or expected not in returned):
            false_puro += 1
        if expected != "no_hit" and tipo == "NO_HIT" and not dec.get("hechos"):
            nohit_paraphrase.append(q)

    print(f"== issue #117 (harness) — dataset={args.dataset} ==")
    print(f"   queries={n}  decisiones={decision_counts}")
    print(f"   falsos RECALL_PURO = {false_puro}/{n}  (invariante: debe ser 0)")

    if nohit_paraphrase:
        print(f"\n   utilidad (retriever={args.retriever}, NO_HIT sin hechos, "
              f"n={len(nohit_paraphrase)}):")
        got = 0
        for q in nohit_paraphrase:
            hits = [] if args.retriever == "off" else \
                MC.retrieve_semantic(q["prompt"], top_k=args.top_k, usuario=owner, modo=args.retriever)
            if q["expected_key"] in [f["key"] for f in hits]:
                got += 1
        print(f"      retriever semántico: {got}/{len(nohit_paraphrase)} recupera la key correcta")

        visible = m.all_current_scoped(usuario=owner)
        rag_got = sum(1 for q in nohit_paraphrase
                      if q["expected_key"] in _rag_rank(q["prompt"], visible, args.top_k))
        print(f"      RAG (char n-gram):  {rag_got}/{len(nohit_paraphrase)}")
    else:
        print("   (sin consultas NO_HIT sin hechos en el set)")

    m.close()
    os.remove(db)
    sys.exit(1 if false_puro else 0)


if __name__ == "__main__":
    main()
