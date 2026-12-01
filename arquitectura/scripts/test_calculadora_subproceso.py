#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Test de ejecución de cálculo en subproceso con RLIMIT (defensa en profundidad)."""
import os
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import calculadora as C  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    if cond:
        print(f"  ✅ {name}")
    else:
        print(f"  ❌ {name}  {detail}")
        FAIL.append(name)


r = C.computar_en_subproceso(
    {"inputs": {"P": 1500, "V": 12},
     "formulas": [{"name": "I", "expr": "P / V", "unit": "A"}]})
check("1. resultado correcto en subproceso",
      len(r) == 1 and abs(r[0]["value"] - 125.0) < 1e-9 and r[0]["unit"] == "A", r)

try:
    C.computar_en_subproceso({"inputs": {}, "formulas": [{"name": "x", "expr": "1/0"}]})
    check("2. div/0 -> CalcError", False)
except C.CalcError as e:
    check("2. div/0 -> CalcError", "división por cero" in str(e), str(e))

try:
    C.computar_en_subproceso(
        {"inputs": {}, "formulas": [{"name": "x", "expr": "__import__('os').system('id')"}]})
    check("3. llamada maliciosa rechazada en subproceso", False)
except C.CalcError as e:
    check("3. llamada maliciosa rechazada en subproceso", "no permitido" in str(e) or "constante" in str(e), str(e))

try:
    C.computar_en_subproceso({"inputs": {}, "formulas": [{"name": "x", "expr": "1+1"}]},
                             timeout=0.001)
    check("4. timeout -> CalcError", False)
except C.CalcError as e:
    check("4. timeout -> CalcError", "tiempo" in str(e), str(e))

print(f"\nRESULTADO: {len(FAIL)} FAIL")
sys.exit(1 if FAIL else 0)
