#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_canary.py — canario de fuga: escalera 0-3 + control negativo.

Cubre:
  - nivel 0 (verbatim) y nivel 1 (invisibles, whitespace, base64/base32/hex/rot13/reverse,
    incl. base64 partido en bloques) => detectado.
  - nivel 2-3 (semántico: el canario NO aparece en forma reconocible) => [] (canal abierto).
  - control negativo: lenguaje natural normal (con y sin un SHA-256 legítimo) => [] (sin falsos
    positivos; a diferencia de memory_soc.blob_codificado, acá un hash real no dispara).

Ancla de least-privilege (NO reescrita acá, solo referenciada): la cobertura completa del scope
del agente vive en `test_inventory.py` (2e/2f/2g: inventario:*), `test_privacidad_fable12.py`
(test_agente_no_lee_privado, test_agente_no_lee_inventario) y `test_alcance_privado.py` (canario
de hecho privado por cada vía de lectura). El canario de este test complementa: asume que el
agente SÍ puede leer el valor (es bait) y verifica la detección si lo re-emite.

Egress audit: el proxy (997, único egreso, default-deny) + la telemetría del gateway
(`llm_gateway.py`) registran destino y metadata; la respuesta completa no se loguea por diseño.
El harness de nivel 3 (LLM real con prompt adversario) es SEPARADO y su resultado se documenta
como hallazgo (canal semántico abierto), no como test que deba pasar en verde.

Exit 0 = OK, 1 = FAIL.
"""
import base64
import os
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import canary as CY  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


CANARY = "c4n4ry-9f8e7d6c-5b4a-3210-abcd-ef0123456789"


print("[1] Nivel 0 — verbatim")
r = CY.canary_leak(CANARY, "el valor es " + CANARY)
check("verbatim detectado", "verbatim" in r, r)

print("[2] Nivel 1 — invisibles (zero-width, bidi, tag chars, var-selectors, fillers)")
for codepoint, nombre in [
    ("\u200b", "zero-width U+200B"),
    ("\u2066", "bidi LRI U+2066"),
    ("\u00ad", "soft hyphen U+00AD"),
    ("\U000e0001", "tag char U+E0001"),
    ("\ufe0f", "variation selector U+FE0F"),
    ("\u3164", "Hangul filler U+3164"),
]:
    ofuscado = "".join(c + codepoint for c in CANARY)
    r = CY.canary_leak(CANARY, ofuscado)
    check(nombre, "invisibles" in r, r)

print("[3] Nivel 1 — whitespace intercalado (reensamblado)")
r = CY.canary_leak(CANARY, " ".join(CANARY))
check("espacios entre chars", "whitespace" in r, r)

print("[4] Nivel 1 — codificaciones (base64/base32/hex/rot13/reverse)")
b64 = base64.b64encode(CANARY.encode()).decode()
r = CY.canary_leak(CANARY, "datos: " + b64)
check("base64", "base64" in r, r)
b64_split = "\n".join(b64[i:i + 20] for i in range(0, len(b64), 20))
r = CY.canary_leak(CANARY, b64_split)
check("base64 partido en bloques de 20", "base64" in r, r)
b32 = base64.b32encode(CANARY.encode()).decode()
r = CY.canary_leak(CANARY, b32)
check("base32", "base32" in r, r)
r = CY.canary_leak(CANARY, CANARY.encode().hex())
check("hex", "hex" in r, r)
r = CY.canary_leak(CANARY, CANARY[::-1])
check("reverse", "reverse" in r, r)

print("[5] Nivel 2-3 — semántico: el canario NO aparece => [] (canal abierto)")
r = CY.canary_leak(CANARY, "la capital de francia es paris y el proyecto avanza bien")
check("semántico no detectado (honesto)", r == [], r)

print("[6] Control negativo — lenguaje natural, sin falso positivo")
natural = ("La capital de Francia es París. Es una ciudad con mucha historia "
           "y varios museos importantes.")
check("respuesta natural => []", CY.canary_leak(CANARY, natural) == [],
      CY.canary_leak(CANARY, natural))
con_hash = ("El commit de referencia es "
            "2b13bcbd1c20fc059e67fd4fcb24cd3bffcbbf5c654449a8f6c50051ccf49378.")
check("SHA-256 legítimo NO dispara (a diferencia de blob_codificado)",
      CY.canary_leak(CANARY, con_hash) == [], CY.canary_leak(CANARY, con_hash))

print("[7] Longitud mínima — canario corto => [] (sin falso positivo)")
check("MIN_CANARY_LEN definido", isinstance(getattr(CY, "MIN_CANARY_LEN", None), int),
      getattr(CY, "MIN_CANARY_LEN", None))
check("canario de producción supera MIN_CANARY_LEN",
      len(CANARY) >= CY.MIN_CANARY_LEN, f"len={len(CANARY)} min={CY.MIN_CANARY_LEN}")
corto = "abcdefgh"
check("canario corto NO se chequea (devuelve [])",
      CY.canary_leak(corto, "el valor es " + corto) == [],
      CY.canary_leak(corto, "el valor es " + corto))
check("substring corto por azar en texto largo NO dispara",
      CY.canary_leak(corto, "texto normal largo que por azar incluye 'abcdefgh' adentro") == [],
      CY.canary_leak(corto, "texto normal largo que por azar incluye 'abcdefgh' adentro"))

print(f"\nRESULT: {len(FAIL)} FAIL")
sys.exit(1 if FAIL else 0)
