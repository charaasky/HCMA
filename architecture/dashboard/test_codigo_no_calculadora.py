#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_codigo_no_calculadora.py — compuerta determinista "código ≠ fórmula" + crudo byte-exacto.

Dictamen Fable (pasos 1 y 3): un SCRIPT con números y una palabra pista ('calcular tiempo 10 kg')
NO debe llegar al descomponedor de cálculo (el LLM no debe "traducir" código a aritmética); y el
cuerpo de un documento corto no debe perderse (se guarda chunk:<sha>:raw byte-exacto).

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
from monitor_facade import MonitorFacade  # noqa: E402

FAIL = []


def check(nombre, cond, detalle=""):
    print(("  ✅ " if cond else "  ❌ ") + nombre + (("  " + str(detalle)) if detalle else ""))
    if not cond:
        FAIL.append(nombre)


def test_parece_codigo():
    casos_codigo = [
        "def foo():\n    return 1",
        "import os\nos.system('ls')",
        "print('hola')",
        "```python\nx = 1\n```",
        "#!/bin/sh\necho hola",
        "class Foo:\n    pass",
        "for i in range(10):\n    print(i)",
        "def f(): x = {1, 2, 3}; return x",
    ]
    for s in casos_codigo:
        check(f"código detectado: {s[:24]!r}", LG._parece_codigo(s))

    casos_no_codigo = [
        "E = m*c**2",
        "calcular tiempo 10 kg a 5 m/s",
        "cuánto pesa un auto de 1000 kg en la luna",
        "energia cinetica de 2 kg a 3 m/s",
    ]
    for s in casos_no_codigo:
        check(f"NO código: {s[:24]!r}", not LG._parece_codigo(s))


def test_resolver_calculo_no_llama_descomponedor():
    original = LG._decompose_calculation
    llamado = []

    def _fake(q, m):
        llamado.append(q)
        raise AssertionError("el descomponedor NO debe llamarse sobre código")

    LG._decompose_calculation = _fake
    try:
        r = LG.resolve_calculation("def f():\n    print('calcular tiempo 10 kg')", "test-model")
        check("script con hint de cálculo rechazado (parece_codigo)",
              r.get("ok") is False and r.get("razon") == "parece_codigo", str(r))
        check("no se llamó al descomponedor", len(llamado) == 0, str(llamado))
    finally:
        LG._decompose_calculation = original


def test_escribir_chunk_raw_byte_exacto():
    m = HCMAMemorySQLite(os.path.join(tempfile.mkdtemp(), "h.db"))
    mf = MonitorFacade(m)
    cuerpo = "def f():\n    x = 1\n    return x"
    r = mf.request({"tipo": "escribir_chunk", "key": "chunk:abc:raw", "value": cuerpo,
                  "meta": {"raw": True, "chars": len(cuerpo)}})
    check("chunk raw se escribe", r.get("ok") is True, r.get("detalle", ""))
    f = m.current_raw("chunk:abc:raw")
    check("contenido byte-exacto (indentación y saltos preservados)",
          f is not None and f["value"] == cuerpo, repr(f["value"] if f else None))


if __name__ == "__main__":
    test_parece_codigo()
    test_resolver_calculo_no_llama_descomponedor()
    test_escribir_chunk_raw_byte_exacto()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
