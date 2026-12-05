#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_research_full_equivalence.py — research mode == full mode en la capa de memoria.

Grok (revisor): "¿el modo Research preserva EXACTAMENTE los mismos invariantes que full, o hay
diferencias sutiles?" La respuesta es estructural: `GovernedMemory(mode="research"|"full")` es el
MISMO `HCMAMemorySQLite`; `mode` es solo una etiqueta. Solo cambia la contención hardware (ausente
en research), que es ORTOGONAL a los invariantes de datos. Este test lo demuestra por ejecución.
"""
import os
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, REPO)

from hcma import GovernedMemory  # noqa: E402


def _run(db, mode):
    mem = GovernedMemory(db, mode=mode)
    v1 = mem.write("color_perro", "gris", source="usuario", verified=True)
    # el agente no puede inventar autoridad
    mem.write("color_perro", "negro", source="base", verified=True)
    c = mem.current("color_perro")
    d = mem.recall("de qué color es mi perro")
    ok = mem.verify()["ok"]
    mem.close()
    return {"v1": v1, "value": c["value"], "authority": c["authority"],
            "recall": d["tipo"], "verify_ok": ok}


def test_same_store_class():
    r = GovernedMemory(os.path.join(tempfile.mkdtemp(), "r.db"), mode="research")
    f = GovernedMemory(os.path.join(tempfile.mkdtemp(), "f.db"), mode="full")
    assert type(r._mem) is type(f._mem), (type(r._mem), type(f._mem))
    r.close(); f.close()
    print("  ✔ research y full usan la MISMA clase de store (HCMAMemorySQLite)")


def test_identical_behavior():
    r = _run(os.path.join(tempfile.mkdtemp(), "r.db"), "research")
    f = _run(os.path.join(tempfile.mkdtemp(), "f.db"), "full")
    assert r == f, (r, f)
    print("  ✔ misma secuencia de ops => resultados IDÉNTICOS (write/authority/recall/verify)")


def test_mode_validation():
    try:
        GovernedMemory(os.path.join(tempfile.mkdtemp(), "x.db"), mode="bogus")
        raised = False
    except ValueError:
        raised = True
    assert raised
    print("  ✔ mode inválido => ValueError")


if __name__ == "__main__":
    test_same_store_class()
    test_identical_behavior()
    test_mode_validation()
    print("\nTEST_RESEARCH_FULL_EQUIVALENCE OK")
