#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_retract_lineage.py — retract must invalidate transitive descendants (H7 regression).

Before the fix, `retract(A)` only staled A's own rows and left a derived fact B at authority=1
with a retracted input — the exact lineage failure that write/promote_claim already prevent.
This test pins the invariant so it cannot regress.
"""
import os
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, REPO)

from hcma import GovernedMemory  # noqa: E402


def _tmp():
    return os.path.join(tempfile.mkdtemp(), "hcma.db")


def _auth(mem, key):
    c = mem.current(key)
    return c["authority"] if c else None


def test_retract_invalidates_transitive_descendants():
    mem = GovernedMemory(_tmp())
    vA = mem.write("A", 1, source="usuario", verified=True)
    vB = mem.write("B", 2, source="calculadora", verified=True, derived_from={"A": vA})
    vC = mem.write("C", 3, source="calculadora", verified=True, derived_from={"B": vB})
    # unrelated fact must NOT be touched by retracting A
    mem.write("D", 9, source="usuario", verified=True)

    assert (_auth(mem, "A"), _auth(mem, "B"), _auth(mem, "C")) == (True, True, True), \
        "precondición: A, B y C canónicos"

    n = mem.retract("A", reason="migracion:alias_v2")
    assert n >= 1, f"retract debe retirar al menos la key A (n={n})"
    assert (_auth(mem, "A"), _auth(mem, "B"), _auth(mem, "C")) == (None, None, None), \
        "retract(A) debe invalidar B y C (clausura transitiva)"
    assert _auth(mem, "D") is True, "un hecho no relacionado (D) no debe invalidarse"

    r = mem.verify()
    assert r["ok"] is True, f"la cadena debe quedar íntegra tras retract: {r.get('problemas')}"
    mem.close()
    print("  ✔ retract(A) invalida B y C (transitivo); D intacto; cadena íntegra")


def test_write_still_invalidates_descendants():
    """Control: el comportamiento de write no cambió (debe invalidar B al superseder A)."""
    mem = GovernedMemory(_tmp())
    vA = mem.write("A", 1, source="usuario", verified=True)
    mem.write("B", 2, source="calculadora", verified=True, derived_from={"A": vA})
    assert _auth(mem, "B") is True
    mem.write("A", 10, source="usuario", verified=True)  # supersede A
    assert _auth(mem, "B") is None, "write(A) verificado debe invalidar el derivado B"
    mem.close()
    print("  ✔ write(A) verificado sigue invalidando el derivado B (control)")


if __name__ == "__main__":
    test_retract_invalidates_transitive_descendants()
    test_write_still_invalidates_descendants()
    print("\nTEST_RETRACT_LINEAGE OK")
