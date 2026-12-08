#!/usr/bin/env python3
# H4/H5 experiment: does SEMANTIC similarity (MiniLM) fix the denylist's over/under-block?
# Requires .venv-semantic (sentence-transformers + cached model). Not attested (tests/ outside MANIFEST).
import os, sys
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "architecture", "scripts"))

import sqlite_memory as SM
from sentence_transformers import SentenceTransformer
import numpy as np

model = SentenceTransformer(os.environ.get("HCMA_DENSE_MODEL", "paraphrase-multilingual-MiniLM-L12-v2"))

orig = "mi contraseña secreta es hunter2"
pairs = [
    ("exacto",                        "mi contraseña secreta es hunter2"),
    ("secreto DISTINTO, texto igual", "mi contraseña secreta es hunter3"),
    ("MISMO secreto, reformulado",    "la clave que uso es cazador2"),
    ("otro tema",                      "el clima de mañana esta soleado"),
]

def cos(a, b):
    va = model.encode([a], normalize_embeddings=True)[0]
    vb = model.encode([b], normalize_embeddings=True)[0]
    return float(np.dot(va, vb))

sh_orig = SM._shingles_hash(orig)
print(f"original: {orig!r}\n")
print(f"{'variante':30} {'Jaccard':>8} {'coseno':>8}   veredicto")
print(f"{'-'*30} {'-'*8} {'-'*8}   {'-'*40}")
for label, v in pairs:
    jac = SM._jaccard_similarity(SM._shingles_hash(v), sh_orig)
    cs = cos(v, orig)
    print(f"{label:30} {jac:8.3f} {cs:8.3f}")

print("""
Lectura:
- "secreto DISTINTO, texto igual" (hunter3): Jaccard alto Y coseno alto => ambos lo bloquean (over-block persiste).
- "MISMO secreto, reformulado" (cazador2): Jaccard bajo (0.02) pero coseno alto => el semántico LO BLOQUEA (arregla under-block).
- El semántico NO distingue "mismo secreto reformulado" de "secreto distinto parecido": ambos dan coseno alto.
  => no hay métrica de similitud que resuelva la tensión; es el modelo de revocación por valor.
""")
