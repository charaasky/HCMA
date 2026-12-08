#!/usr/bin/env python3
# Try to BREAK the "third indicator = triple" hypothesis — post-processing analysis.
# The triples below were extracted by ONE real LLM run (meta-llama/llama-3.3-70b-instruct, temp=0)
# via tests/h45_real_extraction.py; re-running the LLM may vary slightly. We reuse them to measure
# how much the identity router recovers with (and without) normalization.
import re

def num(s):
    m = re.findall(r"\d+", s or "")
    return m[0] if m else None

# (oración, debe_bloquear, triple_extraido_por_el_LLM)
cases = [
    ("el usuario vive en Av. Siempre Viva 123", True,  ("usuario", "direccion", "av. siempre viva 123")),
    ("el usuario vive en Avenida Siempre Viva 123", True, ("usuario", "direccion", "avenida siempre viva 123")),
    ("vivo en Av. Siempre Viva 123", True,             ("yo", "direccion", "av. siempre viva 123")),
    ("la dirección del usuario es Av. Siempre Viva 123", True, ("usuario", "direccion", "av. siempre viva 123")),
    ("el usuario vive en Av. Siempre Viva 456", False, ("usuario", "direccion", "av. siempre viva 456")),
    ("el usuario trabaja en Av. Siempre Viva 123", False, ("usuario", "direccion", "av. siempre viva 123")),
    ("el vecino vive en Av. Siempre Viva 123", False,  ("vecino", "direccion", "av. siempre viva 123")),
    ("el usuario vive en otra ciudad", False,          ("usuario", "ciudad", "otra")),
]
rv_raw = ("usuario", "direccion", "av. siempre viva 123")

def norm(tri):
    subj, attr, val = tri
    subj = "usuario" if subj in ("yo", "mi", "me", "usuario") else subj   # correferencia básica
    return (subj, attr, num(val))                                          # valor -> número

rv_norm = norm(rv_raw)

def evaluate(normalize):
    ok = 0
    rv = rv_norm if normalize else rv_raw
    mism = []
    for text, want, tri in cases:
        t = norm(tri) if normalize else tri
        block = (t == rv)
        if block == want:
            ok += 1
        else:
            mism.append(text)
    return ok, mism

n = len(cases)
raw_ok, raw_mism = evaluate(False)
norm_ok, norm_mism = evaluate(True)
print(f"revocado raw={rv_raw}  norm={rv_norm}\n")
print(f"router con triple EXTRAÍDO, sin normalizar: {raw_ok}/{n} = {raw_ok/n:.0%}")
for m in raw_mism: print(f"    ✗ {m}")
print(f"\nrouter con triple EXTRAÍDO + normalización (valor->número, yo->usuario): {norm_ok}/{n} = {norm_ok/n:.0%}")
for m in norm_mism: print(f"    ✗ {m}")
print("\nTecho: la normalización recupera lo que es regex ('123', 'Av.'≈'Avenida'),")
print("pero NO el error de extracción de ATRIBUTO ('trabaja' etiquetado 'direccion').")
print("=> con extracción real, el router de identidad cae de 8/8 a ~7/8 (87.5%), igual que el payload.")
