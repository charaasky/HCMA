#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_safe_mode.py — la máquina de degradación controlada (issue #89) es correcta y monótona."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import safe_mode as SM  # noqa: E402


def test_normal():
    r = SM.evaluate({})
    assert r["estado"] == "NORMAL" and r["nivel"] == SM.NORMAL, r
    assert SM.accepts_write(r["nivel"]) and SM.accepts_read(r["nivel"])
    print("  ✔ sin señales => NORMAL (lecturas + escrituras)")


def test_degraded_read_only():
    r = SM.evaluate({"contaminacion": True})
    assert r["estado"] == "DEGRADED", r
    assert (not SM.accepts_write(r["nivel"])) and SM.accepts_read(r["nivel"])
    r2 = SM.evaluate({"quorum_roto": True})
    assert r2["estado"] == "DEGRADED", r2
    print("  ✔ contaminación/quorum_roto => DEGRADED (read-only)")


def test_frozen_sealed():
    for sig in ("tamper", "escape", "ancla_truncada"):
        r = SM.evaluate({sig: True})
        assert r["estado"] == "FROZEN", (sig, r)
        assert (not SM.accepts_write(r["nivel"])) and (not SM.accepts_read(r["nivel"]))
    print("  ✔ tamper/escape/ancla_truncada => FROZEN (sellado)")


def test_severity_monotone():
    r = SM.evaluate({"contaminacion": True, "tamper": True})
    assert r["estado"] == "FROZEN", r  # tamper (FROZEN) gana sobre contaminacion (DEGRADED)
    assert "tamper" in r["razones"] and "contaminacion" in r["razones"]
    print("  ✔ severidad monótona: el disparador más severo gana")


def test_signals_from_verify():
    r = SM.signals_from_verify({"problemas": [{"tipo": "cadena_rota"}]})
    assert r.get("tamper") is True, r
    r2 = SM.signals_from_verify({"problemas": [{"tipo": "ancla_truncada"}]})
    assert r2.get("ancla_truncada") is True and r2.get("tamper") is None, r2
    r3 = SM.signals_from_verify({"problemas": [], "ok": True})
    assert r3 == {}, r3
    print("  ✔ signals_from_verify() mapea verify() -> señales")


if __name__ == "__main__":
    test_normal()
    test_degraded_read_only()
    test_frozen_sealed()
    test_severity_monotone()
    test_signals_from_verify()
    print("\nTEST_SAFE_MODE OK")
