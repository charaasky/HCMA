#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_calculator_continuacion.py — regresión: aritmética explícita + continuidad de cálculo.

Cubre tres bugs reportados:
  1) "3 + 4 = 7" / "menos 25?" no llegaban a la calculadora (_looks_like_calculation exigía una palabra
     pista como 'cuanto'). Ahora detecta operadores aritméticos y verbos (mas/menos/suma/...).
  2) El follow-up "menos 25?" tras "suma = 27" respondía "no lo sabés"; ahora continúa el
     resultado anterior determinísticamente (27 - 25 = 2), SIN llamar al descomponedor LLM.
  3) El recall filtraba hechos internos skill:/test: (contaminación de procedencia).

Exit 0 = OK, 1 = FAIL.
"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
for p in (HERE, SCRIPTS):
    if p not in sys.path:
        sys.path.insert(0, p)

import llm_gateway as LG  # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402

FAIL = []


def check(nombre, cond, detalle=""):
    print(("  ✅ " if cond else "  ❌ ") + nombre + (("  " + str(detalle)) if detalle else ""))
    if not cond:
        FAIL.append(nombre)


def test_looks_like_calculation():
    for q in ("3 + 4 = 7", "menos 25?", "2+2", "20 mas 7", "cuanto es 20 mas siete",
              "y eso sumado a veintiuno menos dos?", "veintiuno menos dos"):
        check(f"detecta cálculo: {q!r}", LG._looks_like_calculation(q))
    for q in ("hola mundo", "T-800", "como era mi perra", "mi cumpleaños es el 25",
              "menos mal", "todos menos el rojo"):
        check(f"NO es cálculo: {q!r}", not LG._looks_like_calculation(q))


def test_continuacion_deteccion():
    check("'menos 25?' -> ('-', 25.0)", LG._calculation_continuation("menos 25?") == ("-", 25.0))
    check("'+ 3' -> ('+', 3.0)", LG._calculation_continuation("+ 3") == ("+", 3.0))
    check("'por 2' -> ('*', 2.0)", LG._calculation_continuation("por 2") == ("*", 2.0))
    check("'sumale cinco' -> ('+', 5.0)", LG._calculation_continuation("sumale cinco") == ("+", 5.0))
    check("'restale tres' -> ('-', 3.0)", LG._calculation_continuation("restale tres") == ("-", 3.0))
    check("'20 mas 7' NO es continuación", LG._calculation_continuation("20 mas 7") is None)
    check("'menos mal' NO es continuación", LG._calculation_continuation("menos mal") is None)


def test_continuidad_end_to_end():
    LG._LAST_CALCULATION.clear()
    original_decomp = LG._decompose_calculation
    original_write = LG._write_monitor
    llamado = []

    LG._decompose_calculation = lambda q, m: {"es_calculo": True, "inputs": {},
                                          "formulas": [{"name": "suma", "expr": "20 + 7", "unit": ""}]}
    LG._write_monitor = lambda op: {"ok": True, "version": 1}
    try:
        r1 = LG.resolve_calculation("cuanto es 20 mas siete", "test-model", usuario="mauro", alcance="privado")
        check("turno 1: suma = 27", r1.get("ok") and "suma = 27" in r1["texto"], r1.get("texto"))

        LG._decompose_calculation = lambda q, m: (llamado.append(q), {"es_calculo": False})[1]
        r2 = LG.resolve_calculation("menos 25?", "test-model", usuario="mauro", alcance="privado")
        check("turno 2: resultado = 2 (27 - 25)", r2.get("ok") and "resultado = 2" in r2["texto"], r2.get("texto"))
        check("turno 2 NO llamó al descomponedor", len(llamado) == 0, str(llamado))

        r3 = LG.resolve_calculation("sumale cinco", "test-model", usuario="mauro", alcance="privado")
        check("turno 3: resultado = 7 (2 + 5, verbo clítico 'sumale')",
              r3.get("ok") and "resultado = 7" in r3["texto"], r3.get("texto"))
        check("turno 3 NO llamó al descomponedor", len(llamado) == 0, str(llamado))
    finally:
        LG._decompose_calculation = original_decomp
        LG._write_monitor = original_write
        LG._LAST_CALCULATION.clear()


def test_continuidad_sin_contexto():
    LG._LAST_CALCULATION.clear()
    original_decomp = LG._decompose_calculation
    original_write = LG._write_monitor
    LG._write_monitor = lambda op: {"ok": True, "version": 1}
    try:
        r = LG.resolve_calculation("menos 25?", "test-model", usuario="nadie", alcance="privado")
        check("'menos 25?' sin resultado previo => no_es_calculo",
              r.get("ok") is False and r.get("razon") == "no_es_calculo", str(r))
    finally:
        LG._decompose_calculation = original_decomp
        LG._write_monitor = original_write


def test_buscar_filtra_internos():
    m = HCMAMemorySQLite(os.path.join(tempfile.mkdtemp(), "hcma.db"))
    m.write("skill:demo:spec", {"nombre": "demo"}, source="ingeniero", verified=True)
    m.write("test:demo:h:caso", {"pass": True}, source="ingeniero", verified=True)
    m.write("perra:color", "negra", source="ingeniero", verified=True)
    claves_skill = {f["key"] for f in m.search("demo", top_k=20)}
    check("buscar NO trae skill:/test: internos",
          not any(k.startswith(("skill:", "test:")) for k in claves_skill), str(claves_skill))
    claves_color = {f["key"] for f in m.search("color", top_k=20)}
    check("buscar SÍ trae hechos de usuario", "perra:color" in claves_color, str(claves_color))
    m.close()


def test_anafora():
    r = LG._resolve_anaphora("y eso sumado a veintiuno menos dos?", -2.0)
    check("anáfora: 'eso' -> valor previo", r == "y -2 sumado a veintiuno menos dos?", r)

    LG._LAST_CALCULATION.clear()
    LG._LAST_CALCULATION["mauro"] = {"value": -2.0, "name": "resultado"}
    original_decomp = LG._decompose_calculation
    original_write = LG._write_monitor
    captured = {}

    def fake_decomp(q, m):
        captured["q"] = q
        return {"es_calculo": True, "inputs": {},
                "formulas": [{"name": "resultado", "expr": "-2 + 21 - 2", "unit": ""}]}

    LG._decompose_calculation = fake_decomp
    LG._write_monitor = lambda op: {"ok": True, "version": 1}
    try:
        r = LG.resolve_calculation("y eso sumado a veintiuno menos dos?", "test-model",
                                usuario="mauro", alcance="privado")
        check("anáfora end-to-end: resultado = 17",
              r.get("ok") and "resultado = 17" in r["texto"], r.get("texto"))
        check("descomponedor recibió la sustitución",
              captured.get("q") == "y -2 sumado a veintiuno menos dos?", captured.get("q"))
    finally:
        LG._decompose_calculation = original_decomp
        LG._write_monitor = original_write
        LG._LAST_CALCULATION.clear()


if __name__ == "__main__":
    test_looks_like_calculation()
    test_continuacion_deteccion()
    test_continuidad_end_to_end()
    test_continuidad_sin_contexto()
    test_buscar_filtra_internos()
    test_anafora()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
