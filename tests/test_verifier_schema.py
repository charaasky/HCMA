# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_verifier_schema.py — unit tests del schema/triggers del Carril determinista (Paso 2.1).

Cubre:
  - `verifier_config`: CHECK de enumeración (verifier/isolation/status) + config_hash no vacío.
  - `facts_verifier_bi`: config ACTIVA + hash coincidente (EXISTS), y evidencia mínima por tipo
    (calculator ⇒ derived_from; lean/symbolic ⇒ proof_digest); no dispara en claims (verified=0).
  - `facts_verifier_bu`: promoción verified 0→1 bloqueada (bypass); inmutable fuente/derived_from/
    meta; relabel no-verifier → verifier bloqueado; retract (authority=0) NO bloqueado.
  - I11 intacto: chat/mcp siguen bloqueados a verified/authority.

Uso: pytest -q tests/test_verifier_schema.py
"""
import json
import sqlite3
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

import pytest  # noqa: E402

from hcma._core.sqlite_memory import HCMAMemorySQLite  # noqa: E402

HASH = "a" * 64


def _mem():
    return HCMAMemorySQLite(":memory:")


def _insert_config(m, verifier, config_hash=HASH, status="active", isolation="bwrap"):
    m.conn.execute(
        "INSERT INTO verifier_config(verifier,pin,isolation,axioms,config_hash,status,updated_at,updated_by) "
        "VALUES(?,?,?,?,?,?,?,?)",
        (verifier, "pin-1", isolation, "[]", config_hash, status, "t", "governance"),
    )


def _insert_verifier(m, version, key, fuente, meta, derived_from):
    m.conn.execute(
        "INSERT INTO facts(version,key,value,unit,verified,authority,stale,fuente,meta,derived_from) "
        "VALUES(?,?,?, '',1,1,0,?,?,?)",
        (version, key, json.dumps("v"), fuente, json.dumps(meta), json.dumps(derived_from)),
    )


def _insert_fact(m, version, key, fuente, verified, authority):
    m.conn.execute(
        "INSERT INTO facts(version,key,value,unit,verified,authority,stale,fuente,meta,derived_from) "
        "VALUES(?,?,?, '',?,?,0,?,'{}','{}')",
        (version, key, json.dumps("v"), verified, authority, fuente),
    )


# ── verifier_config ────────────────────────────────────────────────────────────────
def test_verifier_config_table_exists():
    m = _mem()
    try:
        cols = {r[1] for r in m.conn.execute("PRAGMA table_info(verifier_config)")}
        assert {"verifier", "pin", "isolation", "axioms", "config_hash",
                "status", "updated_at", "updated_by"} <= cols
    finally:
        m.close()


def test_verifier_config_rejects_unknown_verifier():
    m = _mem()
    try:
        with pytest.raises(sqlite3.IntegrityError):
            _insert_config(m, "verifier:foo")
    finally:
        m.close()


def test_verifier_config_rejects_bad_isolation_and_status():
    m = _mem()
    try:
        with pytest.raises(sqlite3.IntegrityError):
            _insert_config(m, "verifier:lean", isolation="docker")
        with pytest.raises(sqlite3.IntegrityError):
            _insert_config(m, "verifier:lean", status="pending")
        with pytest.raises(sqlite3.IntegrityError):
            _insert_config(m, "verifier:lean", config_hash="")
    finally:
        m.close()


# ── facts_verifier_bi ──────────────────────────────────────────────────────────────
def test_bi_calculator_requires_config_and_derived_from():
    m = _mem()
    try:
        # sin config activa -> abort (config check)
        with pytest.raises(sqlite3.IntegrityError):
            _insert_verifier(m, 1, "k", "verifier:calculator",
                             {"verifier_config_hash": HASH}, {"a": 1})
        # config activa + derived_from vacío -> abort (per-type)
        _insert_config(m, "verifier:calculator")
        with pytest.raises(sqlite3.IntegrityError):
            _insert_verifier(m, 1, "k", "verifier:calculator",
                             {"verifier_config_hash": HASH}, {})
        # ok: config activa + derived_from + hash
        _insert_verifier(m, 1, "k", "verifier:calculator",
                         {"verifier_config_hash": HASH}, {"a": 1})
    finally:
        m.close()


def test_bi_lean_symbolic_requires_config_and_proof_digest():
    m = _mem()
    try:
        _insert_config(m, "verifier:lean")
        _insert_config(m, "verifier:symbolic")
        # sin proof_digest -> abort
        with pytest.raises(sqlite3.IntegrityError):
            _insert_verifier(m, 1, "k", "verifier:lean",
                             {"verifier_config_hash": HASH}, {})
        # ok (teorema puro sin derived_from): proof_digest + hash
        _insert_verifier(m, 1, "k", "verifier:lean",
                         {"proof_digest": "p", "verifier_config_hash": HASH}, {})
        _insert_verifier(m, 2, "k2", "verifier:symbolic",
                         {"proof_digest": "p", "verifier_config_hash": HASH}, {})
    finally:
        m.close()


def test_bi_requires_active_config():
    m = _mem()
    try:
        _insert_config(m, "verifier:calculator", status="revoked")
        with pytest.raises(sqlite3.IntegrityError):
            _insert_verifier(m, 1, "k", "verifier:calculator",
                             {"verifier_config_hash": HASH}, {"a": 1})
    finally:
        m.close()


def test_bi_requires_matching_hash():
    m = _mem()
    try:
        _insert_config(m, "verifier:calculator", config_hash="b" * 64, status="active")
        with pytest.raises(sqlite3.IntegrityError):
            _insert_verifier(m, 1, "k", "verifier:calculator",
                             {"verifier_config_hash": HASH}, {"a": 1})
    finally:
        m.close()


def test_bi_does_not_fire_on_claim():
    m = _mem()
    try:
        # verified=0/authority=0 con fuente verifier:* NO dispara facts_verifier_bi (es un claim)
        _insert_fact(m, 1, "k", "verifier:calculator", verified=0, authority=0)
    finally:
        m.close()


# ── facts_verifier_bu ──────────────────────────────────────────────────────────────
def test_bu_blocks_verified_promotion_bypass():
    m = _mem()
    try:
        # claim verifier:* sin evidencia (facts_verifier_bi no corre en verified=0)
        _insert_fact(m, 1, "k", "verifier:calculator", verified=0, authority=0)
        # promover verified 0→1 por UPDATE -> bloqueado
        with pytest.raises(sqlite3.IntegrityError):
            m.conn.execute("UPDATE facts SET verified=1 WHERE version=1")
    finally:
        m.close()


def test_bu_blocks_relabel_and_evidence_change():
    m = _mem()
    try:
        _insert_config(m, "verifier:calculator")
        _insert_verifier(m, 1, "k", "verifier:calculator",
                         {"verifier_config_hash": HASH}, {"a": 1})
        _insert_fact(m, 2, "k2", "chat:usuario", verified=0, authority=0)

        # relabel no-verifier → verifier: bloqueado
        with pytest.raises(sqlite3.IntegrityError):
            m.conn.execute("UPDATE facts SET fuente='verifier:calculator' WHERE version=2")

        # evidencia inmutable de un verifier:* consolidado
        with pytest.raises(sqlite3.IntegrityError):
            m.conn.execute("UPDATE facts SET derived_from='{}' WHERE version=1")
        with pytest.raises(sqlite3.IntegrityError):
            m.conn.execute("UPDATE facts SET meta='{}' WHERE version=1")
        with pytest.raises(sqlite3.IntegrityError):
            m.conn.execute("UPDATE facts SET fuente='verifier:lean' WHERE version=1")

        # retract (authority=0, stale=1) NO está bloqueado
        m.conn.execute("UPDATE facts SET authority=0, stale=1 WHERE version=1")
    finally:
        m.close()


# ── I11 intacto ────────────────────────────────────────────────────────────────────
def test_i11_untrusted_still_blocked():
    m = _mem()
    try:
        for i, src in enumerate(("chat:usuario", "mcp:tool:x"), start=1):
            with pytest.raises(sqlite3.IntegrityError):
                _insert_fact(m, i, f"k{i}", src, verified=1, authority=1)
    finally:
        m.close()


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
