# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_quarantine_motor.py — motor de consolidación/veto/GC del Carril 2 (Paso 3).

Cubre:
  - theta_for_risk: 2 para riesgo 0/1, 3 para riesgo 2.
  - consolidación por quórum θ (clases +1 distintas) → facts con fuente verifier:cross_check +
    meta.consolidation_receipt auditable + verifier_config_hash activo.
  - veto -1 por claim_hash: tombstone 90d + descarte silencioso del claim (nunca key global).
  - GC de ventana fija: 7d sin +1, 30d desde el primer +1, tombstone vencido.
"""
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

import pytest  # noqa: E402

from hcma._core.sqlite_memory import HCMAMemorySQLite  # noqa: E402
from hcma._core._sqlite_quarantine import theta_for_risk, _ts_ago, _ts_plus_days  # noqa: E402

HASH = "a" * 64


def _mem():
    return HCMAMemorySQLite(":memory:")


def _staging(m, seq, key="k", value="v", ts=None, fuente="mcp:external"):
    m.conn.execute(
        "INSERT INTO staging_events(seq,event_id,ts_enqueued,key,value,unit,fuente,epistemic_kind) "
        "VALUES(?,?,?,?,?, '',?,?)",
        (seq, f"ev-{seq}", ts or _ts_ago(0), key, json.dumps(value), fuente, "contingent"),
    )
    m.conn.commit()
    return m.staging_claim_hash(seq)


def _config(m, verifier="verifier:cross_check"):
    m.conn.execute(
        "INSERT INTO verifier_config(verifier,pin,isolation,axioms,config_hash,status,updated_at,updated_by) "
        "VALUES(?,?,?,?,?,?,?,?)",
        (verifier, "pin-1", "bwrap", "[]", HASH, "active", "t", "governance"),
    )
    m.conn.commit()


def _vote(m, seq, claim_hash, cls, vote):
    m.conn.execute(
        "INSERT INTO quarantine_votes(staging_seq,claim_hash,independence_class,vote,ts) "
        "VALUES(?,?,?,?,?)", (seq, claim_hash, cls, vote, _ts_ago(0)),
    )
    m.conn.commit()


# ── theta_for_risk ────────────────────────────────────────────────────────────────
def test_theta_for_risk():
    assert theta_for_risk(0) == 2
    assert theta_for_risk(1) == 2
    assert theta_for_risk(2) == 3


# ── consolidación por quórum ──────────────────────────────────────────────────────
def test_consolidate_requires_quorum():
    m = _mem()
    try:
        ch = _staging(m, 1)
        _config(m)
        m.register_source("source:banco", author="humano")
        _config(m, "verifier:calculator")
        _vote(m, 1, ch, "source:banco", 1)  # 1 sola clase < θ=2
        r = m.consolidate_claim(1, theta=2)
        assert r["ok"] is False and "quorum_not_reached" in r["detalle"], r
    finally:
        m.close()


def test_consolidate_with_quorum_writes_cross_check_fact():
    m = _mem()
    try:
        ch = _staging(m, 1, key="color_perro", value="negro")
        _config(m)  # verifier:cross_check activa
        m.register_source("source:banco", author="humano")
        _config(m, "verifier:calculator")
        _vote(m, 1, ch, "source:banco", 1)
        _vote(m, 1, ch, "verifier:calculator", 1)
        r = m.consolidate_claim(1, theta=2)
        assert r["ok"] is True, r
        assert r["classes"] == ["source:banco", "verifier:calculator"]
        fact = m.current("color_perro")
        assert fact is not None
        assert fact["fuente"] == "verifier:cross_check"
        assert fact["verified"] == 1 and fact["authority"] == 1
        meta = json.loads(fact["meta"]) if isinstance(fact["meta"], str) else fact["meta"]
        receipt = meta["consolidation_receipt"]
        assert receipt["threshold"] == 2
        assert receipt["classes"] == ["source:banco", "verifier:calculator"]
        assert receipt["claim_hash"] == ch
        assert receipt["vetoes"] == 0
        assert meta["verifier_config_hash"] == HASH
        st = m.conn.execute("SELECT status,promoted_version FROM staging_events WHERE seq=1").fetchone()
        assert st["status"] == "promoted" and st["promoted_version"] == fact["version"]
    finally:
        m.close()


def test_consolidate_blocked_by_veto():
    m = _mem()
    try:
        _config(m)
        m.register_source("source:banco", author="humano")
        _config(m, "verifier:calculator")
        _config(m, "verifier:lean")
        # contenido idéntico re-enqueado bajo dos seqs → mismo claim_hash
        ch1 = _staging(m, 1, key="k", value="v")
        ch2 = _staging(m, 2, key="k", value="v")
        assert ch1 == ch2
        # veto el claim_hash vía el primer seq (lo rechaza + crea tombstone)
        m.record_vote(1, ch1, "verifier:lean", -1)
        # el segundo seq (mismo contenido) sigue pending pero el claim_hash está vetado
        _vote(m, 2, ch2, "source:banco", 1)
        _vote(m, 2, ch2, "verifier:calculator", 1)
        r = m.consolidate_claim(2, theta=2)
        assert r["ok"] is False and "vetoed_claim" in r["detalle"], r
    finally:
        m.close()


# ── veto -1 por claim_hash (nunca key global) ─────────────────────────────────────
def test_veto_creates_tombstone_and_rejects_claim():
    m = _mem()
    try:
        _config(m, "verifier:lean")
        ch = _staging(m, 1, key="k")
        m.record_vote(1, ch, "verifier:lean", -1)
        assert m.has_active_veto(ch) is True
        st = m.conn.execute("SELECT status,reject_reason FROM staging_events WHERE seq=1").fetchone()
        assert st["status"] == "rejected"
        assert "vetoed_by" in st["reject_reason"]
    finally:
        m.close()


def test_veto_is_per_claim_hash_not_key():
    m = _mem()
    try:
        _config(m, "verifier:lean")
        # mismo key, contenido distinto → claim_hash distinto
        ch_a = _staging(m, 1, key="k", value="a")
        ch_b = _staging(m, 2, key="k", value="b")
        assert ch_a != ch_b
        m.record_vote(1, ch_a, "verifier:lean", -1)
        assert m.has_active_veto(ch_a) is True
        assert m.has_active_veto(ch_b) is False  # el veto NO toca la key global ni otro contenido
    finally:
        m.close()


def test_tombstone_blocks_reingest_with_different_fuente():
    m = _mem()
    try:
        _config(m, "verifier:lean")
        ch_a = _staging(m, 1, key="k", value="v", fuente="mcp:external")
        m.record_vote(1, ch_a, "verifier:lean", -1)  # veto + tombstone 90d
        # re-ingesta del MISMO (key, value, unit) desde OTRA fuente → mismo claim_hash
        ch_b = _staging(m, 2, key="k", value="v", fuente="ext:other")
        assert ch_b == ch_a  # la fuente NO fragmenta el claim_hash
        assert m.has_active_veto(ch_b) is True  # el tombstone sigue bloqueando el contenido
    finally:
        m.close()


# ── GC de ventana fija ────────────────────────────────────────────────────────────
def test_gc_no_plus_7d():
    m = _mem()
    try:
        ch = _staging(m, 1, key="old", ts=_ts_ago(8))  # sin +1, > 7d
        _staging(m, 2, key="fresh", ts=_ts_ago(0))
        r = m.gc_quarantine()
        assert r["no_plus_7d"] == 1
        assert m.conn.execute("SELECT 1 FROM staging_events WHERE seq=1").fetchone() is None
        assert m.conn.execute("SELECT 1 FROM staging_events WHERE seq=2").fetchone() is not None
    finally:
        m.close()


def test_gc_first_plus_30d():
    m = _mem()
    try:
        _config(m, "verifier:calculator")
        ch = _staging(m, 1, key="oldplus")
        # primer +1 hace > 30d
        m.conn.execute(
            "INSERT INTO quarantine_votes(staging_seq,claim_hash,independence_class,vote,ts) "
            "VALUES(?,?,?,?,?)", (1, ch, "verifier:calculator", 1, _ts_ago(31)),
        )
        m.conn.commit()
        r = m.gc_quarantine()
        assert r["first_plus_30d"] == 1
        assert m.conn.execute("SELECT 1 FROM staging_events WHERE seq=1").fetchone() is None
    finally:
        m.close()


def test_gc_tombstone_expiry():
    m = _mem()
    try:
        m.conn.execute(
            "INSERT INTO veto_tombstones(claim_hash,vetoed_at,veto_class,expires_at,epoch) "
            "VALUES(?,?,?,?,0)", ("h", _ts_ago(91), "verifier:lean", _ts_plus_days(-1)),
        )
        m.conn.commit()
        r = m.gc_quarantine()
        assert r["tombstones"] == 1
        assert m.conn.execute("SELECT 1 FROM veto_tombstones WHERE claim_hash='h'").fetchone() is None
    finally:
        m.close()


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
