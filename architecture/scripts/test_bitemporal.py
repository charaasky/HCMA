#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_bitemporal.py — state_as_of(seq) reconstruye el estado transaccional (issue #90)."""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sqlite_memory import HCMAMemorySQLite  # noqa: E402


def _tmp():
    return os.path.join(tempfile.mkdtemp(), "m.db")


def _maxseq(m):
    return m.conn.execute("SELECT MAX(seq) s FROM facts_log").fetchone()["s"]


def test_state_as_of_supersede():
    m = HCMAMemorySQLite(_tmp())
    m.write("color", "rojo", source="usuario", verified=True)
    s1 = _maxseq(m)
    m.write("color", "azul", source="usuario", verified=True)
    s2 = _maxseq(m)
    assert m.state_as_of(s1)["color"]["value"] == "rojo", m.state_as_of(s1)
    assert m.state_as_of(s2)["color"]["value"] == "azul", m.state_as_of(s2)
    m.close()
    print("  ✔ supersede: as-of s1=rojo, as-of s2=azul (travel transaccional)")


def test_state_as_of_delete():
    m = HCMAMemorySQLite(_tmp())
    m.write("color", "rojo", source="usuario", verified=True)
    m.delete("color", author="admin", reason="m", category="otro")
    s = _maxseq(m)
    st = m.state_as_of(s)
    assert "color" not in st, st  # el hecho fue retirado
    assert any(k.startswith("revocado:") for k in st), st  # tombstone presente
    m.close()
    print("  ✔ delete: as-of ya no incluye el hecho retirado (solo el tombstone)")


def test_state_as_of_monotonic_readonly():
    m = HCMAMemorySQLite(_tmp())
    m.write("a", 1, source="usuario", verified=True)
    s0 = _maxseq(m)
    m.write("b", 2, source="usuario", verified=True)
    s1 = _maxseq(m)
    st0 = m.state_as_of(s0)
    st1 = m.state_as_of(s1)
    assert "a" in st0 and "b" not in st0
    assert "a" in st1 and "b" in st1
    # read-only: no muta el estado actual
    assert m.current("b") is not None
    m.close()
    print("  ✔ as-of es read-only y monótono (no muta el estado actual)")


if __name__ == "__main__":
    test_state_as_of_supersede()
    test_state_as_of_delete()
    test_state_as_of_monotonic_readonly()
    print("\nTEST_BITEMPORAL OK")
