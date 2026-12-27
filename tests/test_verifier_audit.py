# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_verifier_audit.py — rotación de config + auditoría offline de verifier:* (Paso 3).

Cubre el caso borde de rotación (verifier_config PK=verifier sobrescribe config_hash) y los
re-chequeos independientes de hcma_audit.py (I11 + linaje/evidencia/historial de verifier:*).

Uso: pytest -q tests/test_verifier_audit.py
"""
import json
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPTS = REPO / "architecture" / "scripts"
for p in (REPO, SCRIPTS):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import pytest  # noqa: E402

import hcma_audit  # noqa: E402
from hcma._core.sqlite_memory import HCMAMemorySQLite  # noqa: E402


def _file_store():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    return path


def _insert_verifier_fact(m, version, key, fuente, meta, derived_from):
    m.conn.execute(
        "INSERT INTO facts(version,key,value,unit,verified,authority,stale,fuente,meta,derived_from) "
        "VALUES(?,?,?, '',1,1,0,?,?,?)",
        (version, key, json.dumps("v"), fuente, json.dumps(meta), json.dumps(derived_from)),
    )


def test_config_rotation_preserves_old_hashes():
    m = HCMAMemorySQLite(":memory:")
    try:
        h1 = m.register_verifier("verifier:calculator", "calc-1", "bwrap", [], author="g")
        h2 = m.verifier_config_hash("verifier:calculator", "calc-2", "gvisor", ["ax1"])
        n = m.rotate_verifier("verifier:calculator", "calc-2", "gvisor", ["ax1"], author="g")
        assert n == 1
        known = m.known_verifier_config_hashes("verifier:calculator")
        assert known == {h1, h2}, "la rotación debe conservar el hash viejo"
        assert m.active_verifier("verifier:calculator")["config_hash"] == h2
    finally:
        m.close()


def test_audit_flags_i11_violation_after_trigger_drop():
    path = _file_store()
    m = HCMAMemorySQLite(path)
    try:
        # el auditor re-chequea I11 INDEPENDIENTE del trigger: lo dropeamos para simular tampering.
        m.conn.execute("DROP TRIGGER facts_chat_claimed_bi")
        m.conn.execute(
            "INSERT INTO facts(version,key,value,unit,verified,authority,stale,fuente,meta,derived_from) "
            "VALUES(1,'k',?,'',1,1,0,'chat:usuario','{}','{}')",
            (json.dumps("v"),),
        )
        m.conn.commit()
    finally:
        m.close()
    r = hcma_audit.audit(path)
    assert any(p["tipo"] == "i11_fuente_no_confiable_verificada" for p in r["problemas"])
    os.remove(path)


def test_audit_flags_forged_config_hash_after_trigger_drop():
    path = _file_store()
    m = HCMAMemorySQLite(path)
    try:
        h = m.register_verifier("verifier:calculator", "calc-1", "bwrap", [], author="g")
        m.conn.execute("DROP TRIGGER facts_verifier_bi")
        _insert_verifier_fact(m, 1, "k", "verifier:calculator",
                              {"verifier_config_hash": "forged"}, {"parent": 1})
        m.conn.commit()
    finally:
        m.close()
    r = hcma_audit.audit(path)
    assert any(p["tipo"] == "verifier_config_hash_desconocido" for p in r["problemas"])
    os.remove(path)


def test_verifier_config_log_append_only_enforced():
    """`verifier_config_log` es append-only a nivel de DB: UPDATE y DELETE deben abortar."""
    m = HCMAMemorySQLite(":memory:")
    try:
        m.register_verifier("verifier:calculator", "calc-1", "bwrap", [], author="g")
        seq = m.conn.execute("SELECT seq FROM verifier_config_log LIMIT 1").fetchone()["seq"]
        with pytest.raises(sqlite3.IntegrityError):
            m.conn.execute("UPDATE verifier_config_log SET op='rotate' WHERE seq=?", (seq,))
        with pytest.raises(sqlite3.IntegrityError):
            m.conn.execute("DELETE FROM verifier_config_log WHERE seq=?", (seq,))
    finally:
        m.close()


def test_audit_accepts_rotated_historical_hash():
    path = _file_store()
    m = HCMAMemorySQLite(path)
    try:
        h1 = m.register_verifier("verifier:calculator", "calc-1", "bwrap", [], author="g")
        parent = m.write("parent", {"x": 1}, source="usuario", verified=True)
        v2 = m.conn.execute("SELECT COALESCE(MAX(version),0)+1 FROM facts").fetchone()[0]
        # hecho consolidado con el hash viejo h1
        _insert_verifier_fact(m, v2, "k", "verifier:calculator",
                              {"verifier_config_hash": h1}, {"parent": parent})
        m.conn.commit()
        # rotación: h1 se sobrescribe en verifier_config, pero queda en el log append-only
        h2 = m.verifier_config_hash("verifier:calculator", "calc-2", "gvisor", [])
        n = m.rotate_verifier("verifier:calculator", "calc-2", "gvisor", [], author="g")
        assert n == 1 and h1 != h2
        m.conn.commit()
    finally:
        m.close()
    r = hcma_audit.audit(path)
    # el hecho histórico (h1) NO debe marcarse como desconocido: el log conserva h1
    assert not any(p["tipo"] == "verifier_config_hash_desconocido" for p in r["problemas"]), r["problemas"]
    os.remove(path)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
