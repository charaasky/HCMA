# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_quarantine_audit.py — auditoría offline de verifier:cross_check (Carril 2, Paso 4).

Verifica que `hcma_audit.py` FALLA ante un consolidation_receipt faltante/adulterado (menos de θ
clases distintas, vetoes != 0, clase no registrada) y que PASA si una fuente participante fue
revocada DESPUÉS de la consolidación (validando contra el log append-only, no contra el status
activo).
"""
import json
import os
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
from hcma._core._sqlite_quarantine import theta_for_risk  # noqa: E402


def _file_store():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    return path


def _insert_cross_check(m, version, key, meta):
    m.conn.execute(
        "INSERT INTO facts(version,key,value,unit,verified,authority,stale,fuente,meta,derived_from) "
        "VALUES(?,?,?, '',1,1,0,'verifier:cross_check',?,'{}')",
        (version, key, json.dumps("v"), json.dumps(meta)),
    )


def _setup_classes(m):
    """Registra cross_check + calculator + source:banco (para receipts con clases conocidas)."""
    h = m.register_verifier("verifier:cross_check", "cc", "bwrap", [], author="g")
    m.register_verifier("verifier:calculator", "calc", "bwrap", [], author="g")
    m.register_source("source:banco", author="g")
    return h


def _probs(r):
    return {p["tipo"] for p in r["problemas"]}


def test_audit_flags_missing_receipt():
    path = _file_store()
    m = HCMAMemorySQLite(path)
    h = _setup_classes(m)
    m.conn.execute("DROP TRIGGER facts_verifier_bi")
    _insert_cross_check(m, 1, "k", {"verifier_config_hash": h})  # sin consolidation_receipt
    m.conn.commit()
    m.close()
    r = hcma_audit.audit(path)
    assert "cross_check_sin_receipt" in _probs(r), r["problemas"]
    os.remove(path)


def test_audit_flags_fewer_classes_than_theta():
    path = _file_store()
    m = HCMAMemorySQLite(path)
    h = _setup_classes(m)
    m.conn.execute("DROP TRIGGER facts_verifier_bi")
    _insert_cross_check(m, 1, "k", {
        "verifier_config_hash": h,
        "consolidation_receipt": {"threshold": 2, "classes": ["source:banco"], "vetoes": 0},
    })
    m.conn.commit()
    m.close()
    r = hcma_audit.audit(path)
    assert "cross_check_clases_insuficientes" in _probs(r), r["problemas"]
    os.remove(path)


def test_audit_flags_vetoes_nonzero():
    path = _file_store()
    m = HCMAMemorySQLite(path)
    h = _setup_classes(m)
    m.conn.execute("DROP TRIGGER facts_verifier_bi")
    _insert_cross_check(m, 1, "k", {
        "verifier_config_hash": h,
        "consolidation_receipt": {
            "threshold": 2, "classes": ["source:banco", "verifier:calculator"], "vetoes": 1},
    })
    m.conn.commit()
    m.close()
    r = hcma_audit.audit(path)
    assert "cross_check_vetoes_no_cero" in _probs(r), r["problemas"]
    os.remove(path)


def test_audit_flags_unregistered_class():
    path = _file_store()
    m = HCMAMemorySQLite(path)
    h = _setup_classes(m)
    m.conn.execute("DROP TRIGGER facts_verifier_bi")
    _insert_cross_check(m, 1, "k", {
        "verifier_config_hash": h,
        "consolidation_receipt": {"threshold": 1, "classes": ["source:noexiste"], "vetoes": 0},
    })
    m.conn.commit()
    m.close()
    r = hcma_audit.audit(path)
    assert "cross_check_clase_no_registrada" in _probs(r), r["problemas"]
    os.remove(path)


def test_audit_accepts_revoked_source_after_consolidation():
    """Una fuente revocada DESPUÉS de consolidar NO invalida el hecho (log append-only)."""
    path = _file_store()
    m = HCMAMemorySQLite(path)
    try:
        _setup_classes(m)
        eid = m.enqueue_staging("k", "v", source="mcp:external",
                                epistemic_kind="contingent", event_id="ev")
        seq = m.get_staging_event(eid)["seq"]
        ch = m.staging_claim_hash(seq)
        m.record_vote(seq, ch, "source:banco", 1)
        m.record_vote(seq, ch, "verifier:calculator", 1)
        assert m.consolidate_claim(seq, theta_for_risk(0))["ok"] is True
        # revocar la fuente DESPUÉS de consolidar
        m.revoke_source("source:banco", author="g")
    finally:
        m.close()
    r = hcma_audit.audit(path)
    # el log append-only conserva el 'register': no hay clase_no_registrada ni otro problema cross_check
    assert not any(p["tipo"].startswith("cross_check") for p in r["problemas"]), r["problemas"]
    os.remove(path)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
