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

(Tras la separación de autoridad: Operator escribe/gobierna; GovernedMemory lee/recuerda/verifica.
El único efecto de `mode` sigue siendo que full exige ancla externa en verify().)
"""
import os
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, REPO)

from hcma import GovernedMemory, Operator  # noqa: E402  (añade architecture/scripts a sys.path)
import sqlite_memory as SM     # noqa: E402


def _run(db, mode):
    op = Operator(db, name="usuario")       # plano confiable (escritura canónica / gobernanza)
    mem = GovernedMemory(db, mode=mode)     # vista del agente (lectura / recall / verify)
    out = {}
    # 1) write canónico + agent write que no gana autoridad
    out["v1"] = op.write("color_perro", "gris", source="usuario", verified=True)
    try:
        mem.write("color_perro", "negro", source="base", verified=True)  # escalada -> PermissionError
    except PermissionError:
        pass
    mem.write("color_perro", "negro")       # claim base (0/0)
    c = mem.current("color_perro")
    out["current_value"] = c["value"]
    out["current_authority"] = c["authority"]
    # 2) segundo write versionado (supersede)
    out["v2"] = op.write("color_perro", "marrón", source="usuario", verified=True)
    out["supersede_value"] = mem.current("color_perro")["value"]
    out["version_monotone"] = out["v2"] > out["v1"]
    # 3) recall: las 3 decisiones del gate
    out["recall_puro"] = mem.recall("de qué color es mi perro")["tipo"]
    out["recall_contextual"] = mem.recall("de qué color es mi perro y su edad")["tipo"]
    out["recall_nohit"] = mem.recall("cuál es la capital de francia")["tipo"]
    # 4) scope privado: el plano CONFIABLE (Operator) ve el privado por usuario; el agente NO
    op.write(SM.private_key("alice", "color"), "rojo", source="usuario", verified=True)
    keys_alice = [f["key"] for f in (op.search("color", usuario="alice") or [])]
    out["privado_propio_visible"] = "u:alice:color" in keys_alice
    keys_anon = [f["key"] for f in (mem.search("color") or [])]
    out["privado_no_anon"] = all(not k.startswith("u:") for k in keys_anon)
    # 5) retract (stale)
    op.write("retirable", "x", source="usuario", verified=True)
    op.retract("retirable", reason="test", author="admin")
    out["retract_current"] = mem.current("retirable")
    # 6) denylist: delete + re-write del MISMO valor rechazado; valor nuevo (supersede) permitido
    op.write("secreto", "la formula", source="usuario", verified=True)
    op.delete("secreto", author="admin", reason="peligroso", category="peligroso")
    try:
        op.write("secreto", "la formula", source="usuario", verified=True)  # same value => blocked
        out["denylist_rechazado"] = False
    except ValueError:
        out["denylist_rechazado"] = True
    op.write("secreto", "otra", source="usuario", verified=True)  # supersede: valor nuevo pasa
    out["denylist_supersede_ok"] = mem.current("secreto")["value"] == "otra"
    # 7) verify
    out["verify_ok"] = mem.verify()["ok"]
    mem.close()
    op.close()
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
    # (issue #116) full exige ancla externa => verify_ok difiere; el resto de la superficie es idéntico.
    assert {k: v for k, v in r.items() if k != "verify_ok"} == \
           {k: v for k, v in f.items() if k != "verify_ok"}, (r, f)
    # sanity: la superficie ejercitada no es trivial
    assert r["version_monotone"] is True
    assert r["current_authority"] is True
    assert r["privado_propio_visible"] is True and r["privado_no_anon"] is True
    assert r["retract_current"] is None
    assert r["denylist_rechazado"] is True
    assert r["denylist_supersede_ok"] is True
    assert r["verify_ok"] is True    # research sin ancla => ok
    assert f["verify_ok"] is False   # full sin ancla => no verificable (issue #116)
    print("  ✔ superficie de datos idéntica; full exige ancla externa (issue #116)")


def test_mode_validation():
    try:
        GovernedMemory(os.path.join(tempfile.mkdtemp(), "x.db"), mode="bogus")
        raised = False
    except ValueError:
        raised = True
    assert raised
    print("  ✔ mode inválido => ValueError")


def test_full_requires_anchor():
    """(issue #116) full sin ancla => verify() marca sin_ancla_externa; con ancla => ok."""
    f_no = GovernedMemory(os.path.join(tempfile.mkdtemp(), "f.db"), mode="full")
    op = Operator(f_no.path, name="usuario")
    op.write("x", 1, source="usuario", verified=True)
    r = f_no.verify()
    assert r["ok"] is False and any(p["tipo"] == "sin_ancla_externa" for p in r["problemas"]), r
    f_no.close(); op.close()
    anchor = os.path.join(tempfile.mkdtemp(), "ancla.log")
    f_ok = GovernedMemory(os.path.join(tempfile.mkdtemp(), "f2.db"), mode="full", anchor_path=anchor)
    op2 = Operator(f_ok.path, name="usuario")
    op2.write("x", 1, source="usuario", verified=True)
    r2 = f_ok.verify()
    assert r2["ok"] is True, r2
    f_ok.close(); op2.close()
    print("  ✔ full mode exige ancla externa (issue #116)")


if __name__ == "__main__":
    test_same_store_class()
    test_identical_behavior()
    test_mode_validation()
    test_full_requires_anchor()
    print("\nTEST_RESEARCH_FULL_EQUIVALENCE OK")
