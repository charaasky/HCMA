#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_research_full_equivalence.py — research mode == full mode en la capa de memoria.

Grok (revisor): "¿el modo Research preserva EXACTAMENTE los mismos invariantes que full?" La
respuesta es estructural: `GovernedMemory(mode="research"|"full")` es el MISMO `HCMAMemorySQLite`;
`mode` es solo una etiqueta. Solo cambia la contención hardware (ausente en research), que es
ORTOGONAL a los invariantes de datos. Este test lo demuestra por ejecución sobre la SUPERFICIE
COMPLETA de datos: authority, supersede, recall (RECALL_PURO/HIT_CONTEXTUAL/NO_HIT), scope privado,
retract/stale, denylist y verify.
"""
import os
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, REPO)

from hcma import GovernedMemory  # noqa: E402  (añade architecture/scripts a sys.path)
import sqlite_memory as SM     # noqa: E402


def _run(db, mode):
    mem = GovernedMemory(db, mode=mode)
    out = {}
    # 1) write canónico + agent write que no gana autoridad
    out["v1"] = mem.write("color_perro", "gris", source="usuario", verified=True)
    mem.write("color_perro", "negro", source="base", verified=True)
    c = mem.current("color_perro")
    out["current_value"] = c["value"]
    out["current_authority"] = c["authority"]
    # 2) segundo write versionado (supersede)
    out["v2"] = mem.write("color_perro", "marrón", source="usuario", verified=True)
    out["supersede_value"] = mem.current("color_perro")["value"]
    out["version_monotone"] = out["v2"] > out["v1"]
    # 3) recall: las 3 decisiones del gate
    out["recall_puro"] = mem.recall("de qué color es mi perro")["tipo"]
    out["recall_contextual"] = mem.recall("de qué color es mi perro y su edad")["tipo"]
    out["recall_nohit"] = mem.recall("cuál es la capital de francia")["tipo"]
    # 4) scope privado: público + propio visible; ajeno NO
    mem.write(SM.clave_privada("alice", "color"), "rojo", source="usuario", verified=True)
    keys_alice = [f["key"] for f in (mem.buscar("color", usuario="alice") or [])]
    out["privado_propio_visible"] = "u:alice:color" in keys_alice
    keys_anon = [f["key"] for f in (mem.buscar("color") or [])]
    out["privado_no_anon"] = all(not k.startswith("u:") for k in keys_anon)
    # 5) retract (stale)
    mem.write("retirable", "x", source="usuario", verified=True)
    mem.retract("retirable", reason="test", author="admin")
    out["retract_current"] = mem.current("retirable")
    # 6) denylist: delete + re-write rechazado
    mem.write("secreto", "la formula", source="usuario", verified=True)
    mem.delete("secreto", author="admin", reason="peligroso", category="peligroso")
    try:
        mem.write("secreto", "otra", source="usuario", verified=True)
        out["denylist_rechazado"] = False
    except ValueError:
        out["denylist_rechazado"] = True
    # 7) verify
    out["verify_ok"] = mem.verify()["ok"]
    mem.close()
    return out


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
    # sanity: la superficie ejercitada no es trivial
    assert r["version_monotone"] is True
    assert r["current_authority"] is True
    assert r["privado_propio_visible"] is True and r["privado_no_anon"] is True
    assert r["retract_current"] is None
    assert r["denylist_rechazado"] is True
    assert r["verify_ok"] is True
    print("  ✔ superficie COMPLETA idéntica: authority/supersede/recall(3)/scope/retract/denylist/verify")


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
