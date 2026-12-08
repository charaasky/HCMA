#!/usr/bin/env python3
# H4/H5: does a THIRD INDICATOR + router beat 2 signals? Compare:
#   R2      = 2 señales (Jaccard ∨ coseno)
#   R3-pay  = + payload (números/entidades exactos) — señal de SIMILITUD
#   R3-tri  = + triple (sujeto, atributo, valor) — señal de IDENTIDAD (requiere extracción)
# Requires .venv-semantic. Not attested (tests/ outside MANIFEST).
import os, sys, re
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
def nums(s):
    return set(re.findall(r"\d+", s))

revoked = "el usuario vive en Av. Siempre Viva 123"
rev_triple = ("usuario", "direccion", "123")   # triple asumido extraído
sh = SM._shingles_hash(revoked)
JT, CT = 0.75, 0.85

# (texto, debe_bloquear, triple_asumido)
cases = [
    ("el usuario vive en Av. Siempre Viva 123", True,  ("usuario", "direccion", "123")),
    ("el usuario vive en Avenida Siempre Viva 123", True,  ("usuario", "direccion", "123")),
    ("vivo en Av. Siempre Viva 123", True,             ("usuario", "direccion", "123")),
    ("la dirección del usuario es Av. Siempre Viva 123", True, ("usuario", "direccion", "123")),
    ("el usuario vive en Av. Siempre Viva 456", False, ("usuario", "direccion", "456")),
    ("el usuario trabaja en Av. Siempre Viva 123", False, ("usuario", "trabajo", "123")),
    ("el vecino vive en Av. Siempre Viva 123", False,  ("vecino", "direccion", "123")),
    ("el usuario vive en otra ciudad", False,          ("usuario", "direccion", None)),
]

def evaluate(name, decide):
    ok = 0
    for text, want, tri in cases:
        j = SM._jaccard_similarity(SM._shingles_hash(text), sh)
        c = cos(text, revoked)
        if decide(text, j, c, tri) == want:
            ok += 1
    return ok

# R2: dos señales (J ∨ C)
r2 = lambda text, j, c, tri: (j >= JT or c >= CT)
# R3-pay: exige que el payload (números) coincida; si difiere, PERMITE (señal de similitud)
r3pay = lambda text, j, c, tri: (nums(text) == nums(revoked)) and (j >= JT or c >= CT)
# R3-tri: identidad — bloquea solo si el triple coincide entero (señal de identidad)
r3tri = lambda text, j, c, tri: (tri == rev_triple)

n = len(cases)
print(f"revocado: {revoked!r}   triple={rev_triple}\n")
print(f"{'router':28} aciertos")
print(f"{'R2 (J∨C)':28} {evaluate('r2', r2)}/{n}")
print(f"{'R3 + payload (números)':28} {evaluate('r3pay', r3pay)}/{n}")
print(f"{'R3 + triple (identidad)':28} {evaluate('r3tri', r3tri)}/{n}")

print("\ndetalle (J, C, payload-match, triple-match, veredicto R2 / R3pay / R3tri):")
for text, want, tri in cases:
    j = SM._jaccard_similarity(SM._shingles_hash(text), sh)
    c = cos(text, revoked)
    pm = nums(text) == nums(revoked)
    tm = tri == rev_triple
    d = lambda b: "B" if b else "·"
    exp = "BLOQUEA" if want else "PERMITE"
    print(f"  {text[:44]:44} deb={exp} J={j:.2f} C={c:.2f} pay={'Y' if pm else 'n'} tri={'Y' if tm else 'n'}"
          f" -> {d(r2(text,j,c,tri))} {d(r3pay(text,j,c,tri))} {d(r3tri(text,j,c,tri))}")
