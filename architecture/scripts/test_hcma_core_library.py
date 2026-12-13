#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_hcma_core_library.py — the importable `hcma` facade (issue #87) is faithful to the core.

Research mode = the SAME data invariants (I1–I13) as the full stack, without hardware containment.

Tras la separación de autoridad, `GovernedMemory` es la vista del AGENTE (escribe claims, nunca
autoridad) y `Operator` el plano CONFIABLE (escribe canónico / gobierna). Este test ejercita ambos.
"""
import os
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, REPO)

from hcma import GovernedMemory, Operator, RecallGate, Fact  # noqa: E402


def _tmp():
    return os.path.join(tempfile.mkdtemp(), "hcma.db")


def test_import_surface():
    assert GovernedMemory.MODES == ("research", "full")
    f = Fact(key="x", value="y")
    assert f.key == "x" and f.value == "y"
    print("  ✔ superficie importable (GovernedMemory / Operator / RecallGate / Fact)")


def test_write_recall_verify():
    op = Operator(_tmp(), name="usuario")
    mem = GovernedMemory(op.path, mode="research")
    v = op.write("color_perro", "gris", source="usuario", verified=True)
    assert isinstance(v, int) and v > 0
    c = mem.current("color_perro")
    assert c["authority"] is True and c["value"] == "gris"
    d = mem.recall("de qué color es mi perro")
    assert d["tipo"] in ("RECALL_PURO", "HIT_CONTEXTUAL")
    assert mem.verify()["ok"] is True
    mem.close()
    op.close()
    print("  ✔ write (Operator) / current / recall / verify")


def test_agent_cannot_invent_authority():
    op = Operator(_tmp(), name="usuario")
    mem = GovernedMemory(op.path)
    op.write("color_perro", "gris", source="usuario", verified=True)   # canónico vía Operator
    # el agente NO puede declarar source/verified (escalada -> PermissionError)
    try:
        mem.write("color_perro", "negro", source="base", verified=True)
        escalated = False
    except PermissionError:
        escalated = True
    mem.write("color_perro", "negro")  # claim base (0/0), no pisa el canónico
    c = mem.current("color_perro")
    assert escalated is True, "el agente debe ver bloqueada la declaración de source/verified"
    assert c["value"] == "gris" and c["authority"] is True
    mem.close()
    op.close()
    print("  ✔ el agente no declara verified/authority (escalada bloqueada)")


def test_agent_cannot_read_inventory():
    op = Operator(_tmp(), name="ingeniero")
    mem = GovernedMemory(op.path)
    # el plano confiable registra el SBOM (como inventory.register: source=calculadora, verified)
    op.write("inventario:binario:firecracker", {"version": "v1.18.0"},
             source="calculadora", verified=True)
    blocked = False
    try:
        mem.current("inventario:binario:firecracker")
    except PermissionError:
        blocked = True
    assert blocked is True, "el agente no debe leer inventario:* vía current()"
    hits = mem.search("firecracker", top_k=10)
    assert not any(h["key"].startswith("inventario:") for h in hits)
    mem.close()
    op.close()
    print("  ✔ el agente no lee inventario:* (current/search)")


def test_recall_gate_deterministic():
    op = Operator(_tmp(), name="usuario")
    mem = GovernedMemory(op.path)
    op.write("color_perro", "gris", source="usuario", verified=True)
    g = RecallGate(mem)
    d1 = g("de qué color es mi perro")
    d2 = g("de qué color es mi perro")
    assert d1["tipo"] == d2["tipo"]  # función pura
    assert g("capital de francia")["tipo"] == "NO_HIT"
    mem.close()
    op.close()
    print("  ✔ RecallGate determinista (misma query => misma decisión; NO_HIT)")


if __name__ == "__main__":
    test_import_surface()
    test_write_recall_verify()
    test_agent_cannot_invent_authority()
    test_agent_cannot_read_inventory()
    test_recall_gate_deterministic()
    print("\nTEST_HCma_CORE_LIBRARY OK")
