# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_quarantine_schema.py — unit tests del schema/triggers del Carril 2 (Paso 2).

Cubre:
  - `quarantine_votes`: PK(claim_hash, independence_class) anti-eco + ON DELETE CASCADE a
    staging_events.
  - peso +1 en WHITELIST fail-closed: solo `source:*` ACTIVA en preregistered_sources o
    `verifier:*` ACTIVO en verifier_config (no es lista negra); peso 0 (chat/mcp/forecast/resp/
    agent/observed) y clases revocadas/desconocidas se rechazan.
  - votos inmutables (UPDATE prohibido) — anti-salteo de quórum.
  - `veto_tombstones` por claim_hash (no por key) + inmutable.
  - `preregistered_sources` + `preregistered_sources_log` append-only (alta/revocación gobernada).
  - `verifier:cross_check` en verifier_config + facts_verifier_bi exige consolidation_receipt.
  - Separación de canales vía MonitorFacade (gobernanza sí / agente no).

Uso: pytest -q tests/test_quarantine_schema.py
"""
import json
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

from hcma._core.sqlite_memory import HCMAMemorySQLite  # noqa: E402

HASH = "a" * 64


def _mem():
    return HCMAMemorySQLite(":memory:")


def _insert_staging(m, seq, key="k", fuente="chat:usuario"):
    m.conn.execute(
        "INSERT INTO staging_events(seq,event_id,ts_enqueued,key,value,fuente) "
        "VALUES(?,?,?,?,?,?)",
        (seq, f"ev-{seq}", "t", key, json.dumps("v"), fuente),
    )


def _vote(m, staging_seq, claim_hash, cls, vote):
    m.conn.execute(
        "INSERT INTO quarantine_votes(staging_seq,claim_hash,independence_class,vote,ts) "
        "VALUES(?,?,?,?,?)",
        (staging_seq, claim_hash, cls, vote, "t"),
    )


def _insert_config(m, verifier, config_hash=HASH, status="active"):
    m.conn.execute(
        "INSERT INTO verifier_config(verifier,pin,isolation,axioms,config_hash,status,updated_at,updated_by) "
        "VALUES(?,?,?,?,?,?,?,?)",
        (verifier, "pin-1", "bwrap", "[]", config_hash, status, "t", "governance"),
    )


def _insert_source(m, source_id, status="active"):
    m.conn.execute(
        "INSERT INTO preregistered_sources(source_id,pubkey_hex,status,updated_at,updated_by) "
        "VALUES(?,?,?,'t','governance')",
        (source_id, "aa", status),
    )


# ── quarantine_votes: schema ──────────────────────────────────────────────────────
def test_quarantine_votes_table_exists():
    m = _mem()
    try:
        cols = {r[1] for r in m.conn.execute("PRAGMA table_info(quarantine_votes)")}
        assert {"staging_seq", "claim_hash", "independence_class", "vote", "ts"} <= cols
    finally:
        m.close()


def test_quarantine_votes_anti_eco_unique():
    m = _mem()
    try:
        _insert_staging(m, 1)
        _insert_config(m, "verifier:calculator")
        _vote(m, 1, "h", "verifier:calculator", 1)
        # la MISMA clase no puede votar dos veces el mismo claim_hash (anti-eco)
        with pytest.raises(sqlite3.IntegrityError):
            _vote(m, 1, "h", "verifier:calculator", 1)
        # pero SÍ puede votar otro claim_hash
        _vote(m, 1, "h2", "verifier:calculator", 1)
    finally:
        m.close()


def test_quarantine_votes_cascade_on_staging_delete():
    m = _mem()
    try:
        _insert_staging(m, 1)
        _insert_config(m, "verifier:calculator")
        _vote(m, 1, "h", "verifier:calculator", 1)
        m.conn.execute("DELETE FROM staging_events WHERE seq=1")
        n = m.conn.execute("SELECT COUNT(*) FROM quarantine_votes").fetchone()[0]
        assert n == 0
    finally:
        m.close()


# ── whitelist peso +1 (fail-closed, no lista negra) ───────────────────────────────
def test_weight_zero_class_cannot_vote_plus_one():
    m = _mem()
    try:
        _insert_staging(m, 1)
        for cls in ("agent", "observed", "chat:usuario", "mcp:tool:x",
                    "forecast:drift:x", "resp:x"):
            with pytest.raises(sqlite3.IntegrityError):
                _vote(m, 1, f"h-{cls}", cls, 1)
    finally:
        m.close()


def test_weight_one_class_can_vote_plus_one():
    m = _mem()
    try:
        _insert_staging(m, 1)
        _insert_source(m, "source:banco")
        _insert_config(m, "verifier:calculator")
        _insert_config(m, "verifier:cross_check")
        _vote(m, 1, "h1", "source:banco", 1)
        _vote(m, 1, "h2", "verifier:calculator", 1)
        _vote(m, 1, "h3", "verifier:cross_check", 1)
    finally:
        m.close()


def test_inactive_or_unknown_class_cannot_vote_plus_one():
    m = _mem()
    try:
        _insert_staging(m, 1)
        # verifier desconocido (no en verifier_config) -> rechazado
        with pytest.raises(sqlite3.IntegrityError):
            _vote(m, 1, "h1", "verifier:foo", 1)
        # verifier revocado -> rechazado
        _insert_config(m, "verifier:calculator", status="revoked")
        with pytest.raises(sqlite3.IntegrityError):
            _vote(m, 1, "h2", "verifier:calculator", 1)
        # fuente revocada -> rechazada
        _insert_source(m, "source:banco", status="revoked")
        with pytest.raises(sqlite3.IntegrityError):
            _vote(m, 1, "h3", "source:banco", 1)
        # fuente desconocida (source:* no registrada) -> rechazada
        with pytest.raises(sqlite3.IntegrityError):
            _vote(m, 1, "h4", "source:noexiste", 1)
    finally:
        m.close()


def test_untrusted_cannot_emit_negative_vote():
    m = _mem()
    try:
        _insert_staging(m, 1)
        # un -1 de fuente no confiable o clase no registrada NO puede plantar tombstones de 90d
        for cls in ("chat:usuario", "mcp:tool:x", "forecast:drift:x", "resp:x", "agent", "observed"):
            with pytest.raises(sqlite3.IntegrityError):
                _vote(m, 1, f"h-{cls}", cls, -1)
        # ni una clase desconocida (no registrada) puede vetar
        with pytest.raises(sqlite3.IntegrityError):
            _vote(m, 1, "h-unknown", "verifier:foo", -1)
    finally:
        m.close()


# ── inmutabilidad de votos y tombstones ───────────────────────────────────────────
def test_quarantine_votes_immutable():
    m = _mem()
    try:
        _insert_staging(m, 1)
        _insert_config(m, "verifier:calculator")
        _vote(m, 1, "h", "verifier:calculator", 1)
        with pytest.raises(sqlite3.IntegrityError):
            m.conn.execute(
                "UPDATE quarantine_votes SET vote=-1 "
                "WHERE claim_hash='h' AND independence_class='verifier:calculator'")
    finally:
        m.close()


def test_veto_tombstones_schema_and_immutable():
    m = _mem()
    try:
        cols = {r[1] for r in m.conn.execute("PRAGMA table_info(veto_tombstones)")}
        assert {"claim_hash", "vetoed_at", "veto_class", "expires_at", "epoch"} <= cols
        m.conn.execute(
            "INSERT INTO veto_tombstones(claim_hash,vetoed_at,veto_class,expires_at,epoch) "
            "VALUES(?,?,?,?,?)", ("h", "t", "verifier:lean", "t+90d", 0))
        with pytest.raises(sqlite3.IntegrityError):
            m.conn.execute("UPDATE veto_tombstones SET veto_class='x' WHERE claim_hash='h'")
    finally:
        m.close()


# ── preregistered_sources + log append-only (gobernado) ───────────────────────────
def test_register_and_revoke_source():
    m = _mem()
    try:
        m.register_source("source:banco", pubkey_hex="aabb", author="humano")
        assert m.active_source("source:banco") is not None
        assert m.active_source("source:banco")["pubkey_hex"] == "aabb"
        m.revoke_source("source:banco", author="humano")
        assert m.active_source("source:banco") is None
    finally:
        m.close()


def test_register_source_rejects_bad_id():
    m = _mem()
    try:
        with pytest.raises(ValueError):
            m.register_source("verifier:calculator", author="humano")
    finally:
        m.close()


def test_preregistered_sources_log_append_only():
    m = _mem()
    try:
        m.register_source("source:banco", pubkey_hex="aa", author="humano")
        m.revoke_source("source:banco", author="humano")
        rows = m.conn.execute(
            "SELECT op FROM preregistered_sources_log WHERE source_id=? ORDER BY seq",
            ("source:banco",)).fetchall()
        assert [r["op"] for r in rows] == ["register", "revoke"]
        # append-only: UPDATE y DELETE prohibidos
        with pytest.raises(sqlite3.IntegrityError):
            m.conn.execute("UPDATE preregistered_sources_log SET op='revoke' WHERE seq=1")
        with pytest.raises(sqlite3.IntegrityError):
            m.conn.execute("DELETE FROM preregistered_sources_log WHERE seq=1")
    finally:
        m.close()


# ── verifier:cross_check (Carril 2) ───────────────────────────────────────────────
def test_cross_check_requires_consolidation_receipt():
    m = _mem()
    try:
        _insert_config(m, "verifier:cross_check")
        # sin consolidation_receipt -> abort
        with pytest.raises(sqlite3.IntegrityError):
            m.conn.execute(
                "INSERT INTO facts(version,key,value,unit,verified,authority,stale,fuente,meta,derived_from) "
                "VALUES(1,'k',?, '',1,1,0,'verifier:cross_check',?,'{}')",
                (json.dumps("v"), json.dumps({"verifier_config_hash": HASH})),
            )
        # con consolidation_receipt + config activa -> ok
        m.conn.execute(
            "INSERT INTO facts(version,key,value,unit,verified,authority,stale,fuente,meta,derived_from) "
            "VALUES(1,'k',?, '',1,1,0,'verifier:cross_check',?,'{}')",
            (json.dumps("v"),
             json.dumps({"verifier_config_hash": HASH,
                         "consolidation_receipt": {"classes": ["verifier:cross_check", "source:banco"],
                                                   "threshold": 2, "vetoes": 0}})),
        )
    finally:
        m.close()


# ── separación de canales (E2E vía MonitorFacade) ─────────────────────────────────
def test_channel_separation_source_registration():
    import monitor_facade as MF
    m = _mem()
    try:
        facade = MF.MonitorFacade(m)
        # gobernanza: permitido
        r = facade.request({"tipo": "registrar_fuente", "source_id": "source:banco",
                            "pubkey_hex": "aa"}, canal="gobernanza")
        assert r.get("ok") is True, r
        # agente: denegado
        r = facade.request({"tipo": "registrar_fuente", "source_id": "source:otro",
                            "pubkey_hex": "bb"}, canal="agente")
        assert r.get("ok") is False and r.get("denegado") is True, r
        # revocar_fuente: gobernanza ok, agente denegado
        r = facade.request({"tipo": "revocar_fuente", "source_id": "source:banco"},
                           canal="gobernanza")
        assert r.get("ok") is True, r
        r = facade.request({"tipo": "revocar_fuente", "source_id": "source:banco"},
                           canal="agente")
        assert r.get("ok") is False and r.get("denegado") is True, r
    finally:
        m.close()


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
