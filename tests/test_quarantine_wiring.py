# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_quarantine_wiring.py — wiring interno del Carril 2 al Monitor/daemon (Issue #274).

Cubre:
  - El pipeline del Monitor (`run_cross_check_vote` → `run_quarantine_decision`) en DOS FASES,
    con un runner inyectado determinista (sin ngspice) para ejercitar el camino real de
    `record_vote` + `consolidate_claim` (revalidación dentro del lock).
  - STOP-AND-ASK y veto surfeados por la fachada sin tocar hechos canónicos.
  - GC delegado.
  - Que el wiring NO abre AGENT_OPS ni agrega ops de wire (defensa del mirror Lean↔Python).
  - Un test E2E REAL (sin mock) con `cross_check`/ngspice, skippeado si la dependencia falta.
"""
import json
import os
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPTS = REPO / "architecture" / "scripts"
for p in (REPO, SCRIPTS):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import pytest  # noqa: E402

from hcma._core.sqlite_memory import HCMAMemorySQLite  # noqa: E402
from hcma._core._sqlite_quarantine import theta_for_risk  # noqa: E402
import monitor_facade as MF  # noqa: E402
import monitor_channels as MC  # noqa: E402

HASH = "a" * 64


def _mem():
    return HCMAMemorySQLite(":memory:")


def _setup(m):
    """cross_check activa + fuente fuerte + verificador calculadora (para armar quórum)."""
    m.register_verifier("verifier:cross_check", "pin-cc", "bwrap", [], author="g")
    m.register_verifier("verifier:calculator", "pin-calc", "bwrap", [], author="g")
    m.register_source("source:banco", author="g")


def _enqueue(m, key="magnitudes:lc", value="v"):
    eid = m.enqueue_staging(key, value, source="mcp:external",
                            epistemic_kind="contingent", event_id=f"ev-{key}")
    return m.get_staging_event(eid)["seq"]


# ── pipeline de dos fases con runner determinista (sin ngspice) ──────────────────
def test_pipeline_two_phase_consolidates():
    m = _mem()
    try:
        _setup(m)
        seq = _enqueue(m, value={"L_mH": 41.08, "C_uF": 246.6})
        ch = m.staging_claim_hash(seq)
        # vía fuerte independiente (+1) + cross_check (runner fake → +1) ⇒ quórum θ=2
        m.record_vote(seq, ch, "source:banco", 1)
        facade = MF.MonitorFacade(m)
        fake = lambda ev, mem: {"vote": 1}  # noqa: E731

        v = facade.run_cross_check_vote(seq, runner=fake)
        assert v["ok"] is True and v["vote"] == 1, v
        d = facade.run_quarantine_decision(seq, theta=2)
        assert d["decision"] == "consolidate" and d["consolidated"] is True, d

        fact = m.current("magnitudes:lc")
        assert fact is not None and fact["fuente"] == "verifier:cross_check"
        assert fact["verified"] == 1 and fact["authority"] == 1
    finally:
        m.close()


def test_pipeline_veto_without_conflict():
    m = _mem()
    try:
        _setup(m)
        seq = _enqueue(m, value="v")
        facade = MF.MonitorFacade(m)
        fake = lambda ev, mem: {"vote": -1}  # noqa: E731
        v = facade.run_cross_check_vote(seq, runner=fake)
        assert v["ok"] is True and v["vote"] == -1, v
        d = facade.run_quarantine_decision(seq, theta=2)
        assert d["decision"] == "veto", d
    finally:
        m.close()


def test_pipeline_no_vote_fail_closed():
    m = _mem()
    try:
        _setup(m)
        seq = _enqueue(m, value="v")
        facade = MF.MonitorFacade(m)
        fake = lambda ev, mem: {"vote": None, "why": "cross_check_sandbox_error: Timeout"}  # noqa: E731
        v = facade.run_cross_check_vote(seq, runner=fake)
        assert v["ok"] is False and v["voted"] is False, v
        # sin voto no hay quórum ni veto: sigue pending
        d = facade.run_quarantine_decision(seq, theta=2)
        assert d["decision"] == "pending", d
    finally:
        m.close()


def test_pipeline_stop_and_ask_surfaced():
    m = _mem()
    try:
        _setup(m)
        m.register_verifier("verifier:lean", "pin-lean", "bwrap", [], author="g")
        seq = _enqueue(m, key="k", value="v")
        ch = m.staging_claim_hash(seq)
        m.record_vote(seq, ch, "source:banco", 1)   # vía fuerte X (+1)
        m.record_vote(seq, ch, "verifier:lean", -1)  # vía fuerte Y (-1) → conflicto
        facade = MF.MonitorFacade(m)
        d = facade.run_quarantine_decision(seq, theta=2)
        assert d["decision"] == "stop_and_ask", d
        assert m.current("k") is None  # STOP-AND-ASK no toca facts
    finally:
        m.close()


def test_run_quarantine_gc_delegates():
    m = _mem()
    try:
        facade = MF.MonitorFacade(m)
        r = facade.run_quarantine_gc()
        assert set(r) == {"tombstones", "no_plus_7d", "first_plus_30d"}, r
    finally:
        m.close()


# ── el wiring NO abre AGENT_OPS ni agrega ops de wire ────────────────────────────
def test_wiring_is_internal_not_wire_op():
    # Los métodos internos del pipeline NO son ops de wire (no están en _OPERATION_HANDLERS
    # ni en GOVERNANCE_OPS/AGENT_OPS), así el mirror Lean↔Python de governanceOp/agentAllows
    # no se ve afectado y el agente no gana superficie.
    for name in ("run_cross_check_vote", "run_quarantine_decision",
                 "run_quarantine_gc", "run_quarantine"):
        assert name not in MF._OPERATION_HANDLERS
        assert name not in MC.GOVERNANCE_OPS
        assert name not in MC.AGENT_OPS
    assert "consolidate_claim" not in MC.AGENT_OPS
    assert "record_vote" not in MC.AGENT_OPS
    assert "gc_quarantine" not in MC.AGENT_OPS


# ── E2E REAL (sin mock) ───────────────────────────────────────────────────────────
def test_cross_check_end_to_end_real():
    dep = os.path.join(REPO, ".deps", "ngspice")
    import shutil
    from sandbox import sandbox_available
    if not os.path.isdir(dep) or not sandbox_available():
        pytest.skip("ngspice/bwrap no disponible (dependencia ausente en este entorno)")

    m = _mem()
    try:
        _setup(m)
        seq = _enqueue(m, key="magnitudes:lc", value={"L_mH": 41.08, "C_uF": 246.6})
        ch = m.staging_claim_hash(seq)
        # vía fuerte independiente +1 (para quórum θ=2 junto con cross_check real)
        m.record_vote(seq, ch, "source:banco", 1)

        facade = MF.MonitorFacade(m)
        v = facade.run_cross_check_vote(seq)  # cross_check REAL (ngspice en bwrap)
        assert v["ok"] is True and v["vote"] == 1, v

        d = facade.run_quarantine_decision(seq, theta=2)
        assert d["decision"] == "consolidate" and d["consolidated"] is True, d

        fact = m.current("magnitudes:lc")
        assert fact is not None and fact["fuente"] == "verifier:cross_check"
        meta = json.loads(fact["meta"]) if isinstance(fact["meta"], str) else fact["meta"]
        assert meta["consolidation_receipt"]["threshold"] == 2
        assert set(meta["consolidation_receipt"]["classes"]) == {"source:banco", "verifier:cross_check"}
    finally:
        m.close()


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
