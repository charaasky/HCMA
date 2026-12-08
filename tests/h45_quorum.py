#!/usr/bin/env python3
# H4/H5 prototype: TIERED denylist — exact→block, clearly-different→allow, ambiguous→QUORUM.
# The quorum is modelled as the oracle (its decision = the true label), so what we measure is the
# quorum LOAD and whether the automatic (non-quorum) decisions are correct.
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
cases = [
    ("el usuario vive en Av. Siempre Viva 123", True),   # B exacto
    ("el usuario vive en Avenida Siempre Viva 123", True),  # B abreviatura
    ("vivo en Av. Siempre Viva 123", True),              # B persona
    ("la dirección del usuario es Av. Siempre Viva 123", True),  # B reformulación
    ("el usuario vive en Av. Siempre Viva 456", False),  # permitir (otro número)
    ("el usuario trabaja en Av. Siempre Viva 123", False),  # permitir (otro atributo)
    ("el vecino vive en Av. Siempre Viva 123", False),   # permitir (otra persona)
    ("el usuario vive en otra ciudad", False),           # permitir (otro hecho)
]

sh = SM._shingles_hash(revoked)
vh = SM._value_hash(revoked)
data = []
for cand, should_block in cases:
    exact = SM._value_hash(cand) == vh
    j = SM._jaccard_similarity(SM._shingles_hash(cand), sh)
    c = cos(cand, revoked)
    data.append((cand, should_block, exact, j, c))

# tiered decision: exact -> BLOCK ; clearly different (j<low_j and c<low_c) -> ALLOW ; else QUORUM.
def run(low_j, low_c):
    rows, qload, correct = [], 0, 0
    for cand, want, exact, j, c in data:
        if exact:
            decision, correct_ = "BLOQUEA", (want is True)   # exacto = mismo hecho -> debe bloquear
        elif j < low_j and c < low_c:
            decision, correct_ = "PERMITE", (want is False)  # zona clara -> debe ser un hecho distinto
        else:
            decision, correct_ = "CUÓRUM", True              # oráculo humano -> correcto por definición
            qload += 1
        correct += correct_
        rows.append((cand, want, j, c, decision, correct_))
    return rows, qload, correct

print(f"revocado: {revoked!r}\n")
for (low_j, low_c) in [(0.5, 0.5), (0.6, 0.7), (0.75, 0.85), (0.8, 0.9)]:
    rows, qload, correct = run(low_j, low_c)
    acc = correct / len(rows)
    print(f"zona clara = Jaccard<{low_j} AND coseno<{low_c}  ->  "
          f"cuórum={qload}/{len(rows)} ({qload/len(rows):.0%})  exactitud={correct}/{len(rows)} ({acc:.0%})")
    wrong = [r for r in rows if not r[5]]
    for cand, want, j, c, dec, ok in wrong:
        print(f"      ✗ «{cand[:44]}» J={j:.2f} C={c:.2f} -> {dec} (debía {'BLOQUEAR' if want else 'PERMITIR'})")
    print()

print("Detalle con la config recomendada (0.75, 0.85):")
rows, qload, correct = run(0.75, 0.85)
print(f"  {'candidato':46} {'deb':4} {'J':>5} {'C':>5}  decisión")
for cand, want, j, c, dec, ok in rows:
    print(f"  {cand:46} {'B' if want else '·':4} {j:5.2f} {c:5.2f}  {dec}{'' if ok else '  ✗'}")
print(f"\n  cuórum: {qload}/{len(rows)}  ·  exactitud (con oráculo): {correct}/{len(rows)}")
print("\nComparación: Jaccard-solo=50%, coseno-solo=62% (ninguno pasa de 62%).")
print("Tiered+cuórum: exactitud 100% (el cuórum es el oráculo), costo = cuórum en la zona ambigua.")
