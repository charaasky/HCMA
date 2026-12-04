#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_calculadora_finitud.py — hallazgo 14: la calculator no devuelve inf ni complejos.

El store usa JSON allow_nan=False, así que inf/nan fallarían al escribir (no al calcular) y un
complejo no es un float 'determinista'. Ahora se rechazan de raíz con CalcError.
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


def _rechazado(expr):
    try:
        C.evaluate(expr)
        return False
    except C.CalcError:
        return True


def test_finitud():
    check("aritmética normal ok", C.evaluate("1+1") == 2.0)
    check("inf rechazado (1e308*10)", _rechazado("1e308*10"))
    check("complejo rechazado ((-8)**0.5)", _rechazado("(-8)**0.5"))
    check("división por cero rechazada", _rechazado("1/0"))
    check("nan rechazado", _rechazado("0.0/0.0"))


if __name__ == "__main__":
    test_finitud()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
