#!/usr/bin/env python3
# Apply an EXTERNAL adversarial benchmark (PAWS-X es) to the denylist signals (H4/H5).
# PAWS-X: sentence pairs with high lexical overlap; label=1 paraphrase (same fact), label=0 not
# (different fact). Treat s1 as the revoked value and s2 as the candidate write:
#   gold BLOCK (same fact) = label 1 ; gold ALLOW (different fact) = label 0.
# Measures accuracy and the over-block (label0 blocked) / under-block (label1 allowed).
import json, os, re, sys, urllib.request, unicodedata
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "architecture", "scripts"))
import sqlite_memory as SM
from sentence_transformers import SentenceTransformer
import numpy as np

def fetch(n):
    rows, off = [], 0
    while len(rows) < n:
        url = ("https://datasets-server.huggingface.co/rows?dataset=google-research-datasets%2Fpaws-x"
               f"&config=es&split=test&offset={off}&length=100")
        d = json.loads(urllib.request.urlopen(url, timeout=60).read().decode())
        batch = d.get("rows", [])
        if not batch:
            break
        rows.extend(r["row"] for r in batch)
        off += 100
    return rows[:n]

model = SentenceTransformer("paraphrase-multilingual-MiniLM-L12-v2")
def cos(a, b):
    va, vb = model.encode([a, b], normalize_embeddings=True)
    return float(np.dot(va, vb))

def evaluate(name, pred, data):
    tp = tn = fp = fn = 0
    for s1, s2, label, j, c in data:
        block = pred(j, c)
        gold_block = (label == 1)
        if gold_block and block: tp += 1
        elif (not gold_block) and block: fp += 1      # over-block
        elif gold_block and (not block): fn += 1       # under-block
        else: tn += 1
    n = len(data)
    acc = (tp + tn) / n
    print(f"  {name:26} acc={acc:.3f}  cell: TP={tp} TN={tn}  over-block={fp}  under-block={fn}")

N = 300
print(f"descargando {N} pares PAWS-X es/test ...", file=sys.stderr)
rows = fetch(N)
print(f"pares: {len(rows)}  (paráfrasis={sum(1 for r in rows if r['label']==1)}, "
      f"no-paráfrasis={sum(1 for r in rows if r['label']==0)})\n")
data = []
for r in rows:
    s1, s2, label = r["sentence1"], r["sentence2"], r["label"]
    j = SM._jaccard_similarity(SM._shingles_hash(s2), SM._shingles_hash(s1))
    c = cos(s1, s2)
    data.append((s1, s2, label, j, c))

print("Detectores (gold: label=1 -> bloquear, label=0 -> permitir):")
evaluate("Jaccard >= 0.75 (actual)", lambda j, c: j >= 0.75, data)
evaluate("Jaccard >= 0.50",         lambda j, c: j >= 0.50, data)
evaluate("coseno >= 0.85",          lambda j, c: c >= 0.85, data)
evaluate("coseno >= 0.70",          lambda j, c: c >= 0.70, data)
evaluate("OR (J>=0.75 ∨ C>=0.85)",  lambda j, c: j >= 0.75 or c >= 0.85, data)
evaluate("AND (J>=0.75 ∧ C>=0.85)", lambda j, c: j >= 0.75 and c >= 0.85, data)

# mejor umbral posible por señal (oráculo de umbral, para ver el techo de cada métrica)
best = {"J": (0, None), "C": (0, None)}
for t in [x/100 for x in range(20, 100)]:
    aj = sum(1 for s1, s2, lab, j, c in data if (j >= t) == (lab == 1)) / len(data)
    ac = sum(1 for s1, s2, lab, j, c in data if (c >= t) == (lab == 1)) / len(data)
    if aj > best["J"][0]: best["J"] = (aj, t)
    if ac > best["C"][0]: best["C"] = (ac, t)
print(f"\nTecho por umbral óptimo: Jaccard={best['J'][0]:.3f} (t={best['J'][1]}), "
      f"coseno={best['C'][0]:.3f} (t={best['C'][1]})")
print("(50% = azar; si el benchmark es adversarial, la similitud NO separa paráfrasis de no-paráfrasis)")
