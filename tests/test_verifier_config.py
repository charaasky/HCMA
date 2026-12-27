# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_verifier_config.py — unit tests del core mixin de verifier_config (Carril determinista).

Cubre:
  - verifier_config_hash canónico (determinista, sensible a pin/isolation, insensible al orden de axiomas).
  - register_verifier / active_verifier round-trip; rechazo de verifier/isolation inválidos.
  - revoke_verifier → active_verifier devuelve None; rotate_verifier recomputa config_hash.
  - Separación de canal: registrar/rotar/revocar ∈ GOVERNANCE_OPS y ∉ AGENT_OPS.

Uso: pytest -q tests/test_verifier_config.py
"""
import sqlite3
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
SCRIPTS = REPO / "architecture" / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import pytest  # noqa: E402

import monitor_channels as MC  # noqa: E402
from hcma._core.sqlite_memory import HCMAMemorySQLite  # noqa: E402


def _mem():
    return HCMAMemorySQLite(":memory:")


def test_config_hash_canonical_and_sensitive():
    m = _mem()
    try:
        h1 = m.verifier_config_hash("verifier:lean", "4.36.0", "bwrap", ["axiom_a", "axiom_b"])
        h2 = m.verifier_config_hash("verifier:lean", "4.36.0", "bwrap", ["axiom_b", "axiom_a"])
        h3 = m.verifier_config_hash("verifier:lean", "4.37.0", "bwrap", ["axiom_a", "axiom_b"])
        h4 = m.verifier_config_hash("verifier:lean", "4.36.0", "gvisor", ["axiom_a", "axiom_b"])
        assert h1 == h2, "el orden de axiomas no debe cambiar el hash"
        assert h1 != h3 and h1 != h4, "pin/isolation deben cambiar el hash"
        assert len(h1) == 64
    finally:
        m.close()


def test_register_and_active_roundtrip():
    m = _mem()
    try:
        h = m.register_verifier("verifier:calculator", "calc-1", "bwrap", ["ax1"], author="governance")
        a = m.active_verifier("verifier:calculator")
        assert a is not None
        assert a["config_hash"] == h
        assert a["pin"] == "calc-1" and a["isolation"] == "bwrap" and a["axioms"] == ["ax1"]
    finally:
        m.close()


def test_register_rejects_invalid():
    m = _mem()
    try:
        with pytest.raises(ValueError):
            m.register_verifier("verifier:foo", "p", "bwrap", [], author="g")
        with pytest.raises(ValueError):
            m.register_verifier("verifier:lean", "p", "docker", [], author="g")
        with pytest.raises(ValueError):
            m.register_verifier("verifier:lean", "p", "bwrap", ["no-str", 1], author="g")
    finally:
        m.close()


def test_revoke_then_inactive():
    m = _mem()
    try:
        m.register_verifier("verifier:lean", "4.36.0", "bwrap", [], author="g")
        assert m.active_verifier("verifier:lean") is not None
        n = m.revoke_verifier("verifier:lean", author="g")
        assert n == 1
        assert m.active_verifier("verifier:lean") is None
    finally:
        m.close()


def test_rotate_recomputes_hash():
    m = _mem()
    try:
        h1 = m.register_verifier("verifier:symbolic", "sym-1", "bwrap", [], author="g")
        n = m.rotate_verifier("verifier:symbolic", "sym-2", "gvisor", ["ax1"], author="g")
        assert n == 1
        a = m.active_verifier("verifier:symbolic")
        assert a["config_hash"] != h1
        assert a["pin"] == "sym-2" and a["isolation"] == "gvisor" and a["axioms"] == ["ax1"]
    finally:
        m.close()


def test_verifier_ops_governance_only():
    ops = ("registrar_verificador", "rotar_verificador", "revocar_verificador",
           "register_verifier", "rotate_verifier", "revoke_verifier")
    for op in ops:
        assert op in MC.GOVERNANCE_OPS, f"{op} debe estar en GOVERNANCE_OPS"
        assert op not in MC.AGENT_OPS, f"{op} NO debe estar en AGENT_OPS"


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
