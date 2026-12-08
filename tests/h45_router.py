#!/usr/bin/env python3
# H4/H5 experiment: can a ROUTER/ensemble (Jaccard ⊗ cosine) beat a single metric?
# Requires .venv-semantic. Not attested (tests/ outside MANIFEST).
import os, sys
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "architecture", "scripts"))
import sqlite_memory as SM
from sentence_transformers import SentenceTransformer
import numpy as np

model = SentenceTransformer(os.environ.get("HCMA_DENSE_MODEL", "paraphrase-multilingual-MiniLM-L12-v2"))
def cos(a, b):
    return float(np.dot(model.encode([a], normalize_embeddings=True)[0],
                        model.encode([b], normalize_embeddings=True)[0]))

revoked = "el usuario vive en Av. Siempre Viva 123"
# (candidato, etiqueta) — etiqueta = lo que DEBE hacer el denylist
cases = [
    # mismo hecho reformulado -> BLOQUEAR
    ("el usuario vive en Av. Siempre Viva 123", True),   # exacto
    ("el usuario vive en Avenida Siempre Viva 123", True),  # abreviatura
    ("vivo en Av. Siempre Viva 123", True),              # cambia la persona
    ("la dirección del usuario es Av. Siempre Viva 123", True),  # reformulación
    # hecho DISTINTO -> PERMITIR
    ("el usuario vive en Av. Siempre Viva 456", False),  # otro número (distinto hecho)
    ("el usuario trabaja en Av. Siempre Viva 123", False),  # otro atributo
    ("el vecino vive en Av. Siempre Viva 123", False),   # otra persona
    ("el usuario vive en otra ciudad", False),           # otro hecho
]

sh = SM._shingles_hash(revoked)
JT, CT = SM.SIMILAR_THRESHOLD, 0.80   # umbrales (J actual 0.75; C elegido 0.80)

def decide(name, j, c):
    J, C = j >= JT, c >= CT
    return {"J": J, "C": C, "OR": J or C, "AND": J and C, "XOR": J != C}[name]

strategies = ["J", "C", "OR", "AND", "XOR"]
acc = {s: 0 for s in strategies}
print(f"revocado: {revoked!r}\n")
print(f"{'candidato':46} {'deb':4} {'Jac':>5} {'cos':>5} " + " ".join(f"{s:>3}" for s in strategies))
print("-" * 90)
rows = []
for cand, should_block in cases:
    j = SM._jaccard_similarity(SM._shingles_hash(cand), sh)
    c = cos(cand, revoked)
    dec = {s: decide(s, j, c) for s in strategies}
    for s in strategies:
        if dec[s] == should_block:
            acc[s] += 1
    mark = lambda b: ("B" if b else "·")
    print(f"{cand:46} {mark(should_block):4} {j:5.2f} {c:5.2f} " +
          " ".join(f"{mark(dec[s]):>3}" for s in strategies))
    rows.append((cand, should_block, j, c, dec))

n = len(cases)
print("\naccuracy por estrategia (B=bloquear, ·=permitir; se compara con 'deb'):")
for s in strategies:
    print(f"  {s:4} {acc[s]}/{n} = {acc[s]/n:.0%}")

print("\nCasos que TODA estrategia falla (la ambigüedad real):")
for cand, sb, j, c, dec in rows:
    if not any(dec[s] == sb for s in strategies):
        print(f"  «{cand}» (deb {'B' if sb else '·'}) J={j:.2f} C={c:.2f}")
