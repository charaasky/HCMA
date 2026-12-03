#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_calculator_unit.py — normalización del campo `unit` del spec (metadata del LLM).

Regresión del bug "2+2 -> sum = 4 1": el descomponedor devolvía `unit` basura (número puro '1'
o token 'sin unidad') y `computar` lo pasaba sin filtrar, contaminando la respuesta y el hecho
persistido. La regla es DETERMINISTA y de un solo punto (`calculator.computar`), por lo que cubre
tanto `resolver_calculo` como `ejecutar_skill`.

Exit 0 = OK, 1 = FAIL.
"""
import os
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import calculator as C  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _unit(spec):
    out = C.computar(spec)
    return out[0]["unit"], out[0]["value"]


def test_unidad_basura_descartada():
    # (bug reportado) unit numérico -> no debe contaminar "sum = 4"
    u, v = _unit({"inputs": {}, "formulas": [{"name": "sum", "expr": "2+2", "unit": 1}]})
    check("unit=1 (int) -> ''", u == "" and v == 4.0, f"unit={u!r} value={v!r}")

    u, v = _unit({"inputs": {}, "formulas": [{"name": "sum", "expr": "2+2", "unit": "1"}]})
    check("unit='1' (str) -> ''", u == "" and v == 4.0, f"unit={u!r}")

    u, v = _unit({"inputs": {}, "formulas": [{"name": "sum", "expr": "2+2", "unit": "adimensional"}]})
    check("unit='adimensional' -> ''", u == "", f"unit={u!r}")

    u, v = _unit({"inputs": {}, "formulas": [{"name": "sum", "expr": "2+2", "unit": None}]})
    check("unit=None -> ''", u == "", f"unit={u!r}")

    u, v = _unit({"inputs": {}, "formulas": [{"name": "sum", "expr": "2+2", "unit": "-"}]})
    check("unit='-' -> ''", u == "", f"unit={u!r}")

    u, v = _unit({"inputs": {}, "formulas": [{"name": "sum", "expr": "2+2", "unit": "n/a"}]})
    check("unit='n/a' -> ''", u == "", f"unit={u!r}")


def test_unidad_valida_preservada():
    u, _ = _unit({"inputs": {}, "formulas": [{"name": "v", "expr": "10/2", "unit": "m/s"}]})
    check("unit='m/s' preservado", u == "m/s", f"unit={u!r}")

    u, _ = _unit({"inputs": {}, "formulas": [{"name": "e", "expr": "2*3", "unit": "J"}]})
    check("unit='J' preservado", u == "J", f"unit={u!r}")

    u, _ = _unit({"inputs": {}, "formulas": [{"name": "f", "expr": "1/2", "unit": "1/s"}]})
    check("unit='1/s' preservado (frecuencia)", u == "1/s", f"unit={u!r}")

    u, _ = _unit({"inputs": {}, "formulas": [{"name": "x", "expr": "5", "unit": "  kg  "}]})
    check("unit con espacios -> strip a 'kg'", u == "kg", f"unit={u!r}")


def test_subproceso_tambien_normaliza():
    # El fix vive en `computar`, que es lo que corre el worker del subproceso: debe aplicar igual.
    r = C.computar_en_subproceso(
        {"inputs": {}, "formulas": [{"name": "sum", "expr": "2+2", "unit": 1}]})
    check("subproceso unit=1 -> ''",
          len(r) == 1 and r[0]["unit"] == "" and r[0]["value"] == 4.0, str(r))


if __name__ == "__main__":
    test_unidad_basura_descartada()
    test_unidad_valida_preservada()
    test_subproceso_tambien_normaliza()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
