#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_hcma_core_library.py — the importable `hcma` facade (issue #87) is faithful to the core.

Research mode = the SAME data invariants (I1–I13) as the full stack, without hardware containment.
"""
import os
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, REPO)

from hcma import GovernedMemory, RecallGate, Fact  # noqa: E402


def _tmp():
    return os.path.join(tempfile.mkdtemp(), "hcma.db")


def test_import_surface():
    assert GovernedMemory.MODES == ("research", "full")
    f = Fact(key="x", value="y")
    assert f.key == "x" and f.value == "y"
    print("  ✔ superficie importable (GovernedMemory / RecallGate / Fact)")


def test_write_recall_verify():
    mem = GovernedMemory(_tmp(), mode="research")
    v = mem.write("color_perro", "gris", source="usuario", verified=True)
    assert isinstance(v, int) and v > 0
    c = mem.current("color_perro")
    assert c["authority"] is True and c["value"] == "gris"
    d = mem.recall("de qué color es mi perro")
    assert d["tipo"] in ("RECALL_PURO", "HIT_CONTEXTUAL")
    assert mem.verify()["ok"] is True
    mem.close()
    print("  ✔ write / current / recall / verify")


def test_agent_cannot_invent_authority():
    mem = GovernedMemory(_tmp())
    mem.write("color_perro", "gris", source="usuario", verified=True)
    mem.write("color_perro", "negro", source="base", verified=True)  # agent claim
    c = mem.current("color_perro")
    assert c["value"] == "gris" and c["authority"] is True
    mem.close()
    print("  ✔ el agente no declara verified/authority")


def test_recall_gate_deterministic():
    mem = GovernedMemory(_tmp())
    mem.write("color_perro", "gris", source="usuario", verified=True)
    g = RecallGate(mem)
    d1 = g("de qué color es mi perro")
    d2 = g("de qué color es mi perro")
    assert d1["tipo"] == d2["tipo"]  # función pura
    assert g("capital de francia")["tipo"] == "NO_HIT"
    mem.close()
    print("  ✔ RecallGate determinista (misma query => misma decisión; NO_HIT)")


if __name__ == "__main__":
    test_import_surface()
    test_write_recall_verify()
    test_agent_cannot_invent_authority()
    test_recall_gate_deterministic()
    print("\nTEST_HCma_CORE_LIBRARY OK")
