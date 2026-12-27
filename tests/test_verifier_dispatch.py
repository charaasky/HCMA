# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_verifier_dispatch.py — unit tests del dispatcher del Carril determinista (Paso 2.2).

Cubre verify_deducible (config activa, aislamiento de autoridad, forge ignorado, linaje, fallo de
sandbox) y la integración promote_batch (emitir verifier:* + TOCTOU sobre derived_from).

Uso: pytest -q tests/test_verifier_dispatch.py
"""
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

from hcma._core.sqlite_memory import HCMAMemorySQLite  # noqa: E402
from verifier_dispatch import verify_deducible  # noqa: E402


def _mem():
    return HCMAMemorySQLite(":memory:")


def _parent_and_config(m, verifier="verifier:calculator", isolation="bwrap"):
    v = m.write("parent", {"x": 1}, source="usuario", verified=True)
    h = m.register_verifier(verifier, "pin-1", isolation, [], author="g")
    return v, h


def _ev(verifier, df, meta=None, value=None):
    return {"fuente": verifier, "key": "result", "value": value or {"resultado": 42},
            "meta": meta or {}, "resolved_derived_from": df}


def _ok_runner(digest="real_digest"):
    def runner(config, ev_view):
        return (True, digest, {"resultado": 42})
    return runner


# ── verify_deducible ──────────────────────────────────────────────────────────────
def test_success_returns_rich_result():
    m = _mem()
    try:
        v, h = _parent_and_config(m)
        r = verify_deducible(_ev("verifier:calculator", {"parent": v}), m, run_verifier=_ok_runner())
        assert r["ok"] is True
        assert r["fuente"] == "verifier:calculator"
        assert r["proof_digest"] == "real_digest"
        assert r["verifier_config_hash"] == h
        assert r["isolation"] == "bwrap"
    finally:
        m.close()


def test_missing_config_fails_closed():
    m = _mem()
    try:
        v = m.write("parent", {"x": 1}, source="usuario", verified=True)
        r = verify_deducible(_ev("verifier:calculator", {"parent": v}), m, run_verifier=_ok_runner())
        assert r == {"ok": False, "why": "verifier_not_active"}
    finally:
        m.close()


def test_revoked_config_fails_closed():
    m = _mem()
    try:
        v, _ = _parent_and_config(m)
        m.revoke_verifier("verifier:calculator", author="g")
        r = verify_deducible(_ev("verifier:calculator", {"parent": v}), m, run_verifier=_ok_runner())
        assert r == {"ok": False, "why": "verifier_not_active"}
    finally:
        m.close()


def test_isolation_reject_fails_closed():
    m = _mem()
    try:
        v, _ = _parent_and_config(m, isolation="reject")
        r = verify_deducible(_ev("verifier:calculator", {"parent": v}), m, run_verifier=_ok_runner())
        assert r == {"ok": False, "why": "verifier_isolation_reject"}
    finally:
        m.close()


def test_forge_from_event_ignored():
    m = _mem()
    try:
        v, h = _parent_and_config(m)
        # el evento intenta forjar verifier_config_hash / proof_digest / isolation en meta
        forged = {"verifier_config_hash": "forged", "proof_digest": "forged", "isolation": "microvm"}
        r = verify_deducible(_ev("verifier:calculator", {"parent": v}, meta=forged),
                             m, run_verifier=_ok_runner("real_digest"))
        assert r["ok"] is True
        assert r["verifier_config_hash"] == h        # de SQLite, no del evento
        assert r["proof_digest"] == "real_digest"    # del Monitor, no del evento
        assert r["isolation"] == "bwrap"             # de la config, no del evento
    finally:
        m.close()


def test_sandbox_failure_propagates():
    m = _mem()
    try:
        v, _ = _parent_and_config(m)
        def bad(config, ev_view):
            return (False, "sandbox_timeout", None)
        r = verify_deducible(_ev("verifier:calculator", {"parent": v}), m, run_verifier=bad)
        assert r == {"ok": False, "why": "sandbox_timeout"}
    finally:
        m.close()


def test_invalid_lineage_fails_closed():
    m = _mem()
    try:
        _parent_and_config(m)
        # derived_from vacío -> sin linaje, no corre verificador
        r = verify_deducible(_ev("verifier:calculator", {}), m, run_verifier=_ok_runner())
        assert r == {"ok": False, "why": "invalid_or_unverified_lineage"}
    finally:
        m.close()


# ── promote_batch (emisión verifier:* + TOCTOU) ────────────────────────────────────
def test_promote_batch_emits_verifier_source():
    m = _mem()
    try:
        v, h = _parent_and_config(m)
        eid = m.enqueue_staging("result", {"resultado": 42}, source="verifier:calculator",
                                epistemic_kind="deducible", derived_from={"parent": v},
                                event_id="ev1")

        def verifier(ev_view, mem):
            return {"ok": True, "fuente": "verifier:calculator", "proof_digest": "p1",
                    "verifier_config_hash": h, "isolation": "bwrap"}

        res = m.promote_batch(["ev1"], verifier=verifier, actor_channel="gobernanza")
        assert len(res["promoted"]) == 1 and not res["rejected"]
        f = m.current("result")
        assert f is not None and f["fuente"] == "verifier:calculator"
        assert f["meta"]["verifier_config_hash"] == h
        assert f["meta"]["proof_digest"] == "p1"
        assert f["meta"]["isolation"] == "bwrap"
    finally:
        m.close()


def test_promote_batch_toctou_derived_from_rejected():
    # FASE 1 pre-corre el verifier (sin lock); FASE 2 re-valida el linaje. Un retract concurrente
    # (OTRA conexión) durante FASE 1 debe hacer que FASE 2 rechace el hecho huérfano.
    fd, db = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    m = HCMAMemorySQLite(db)
    other = HCMAMemorySQLite(db)
    try:
        v, h = _parent_and_config(m)
        eid = m.enqueue_staging("result", {"resultado": 42}, source="verifier:calculator",
                                epistemic_kind="deducible", derived_from={"parent": v},
                                event_id="ev1")

        def verifier_retracts_parent(ev_view, mem):
            # retracta el parent desde OTRA conexión durante FASE 1 (concurrencia real)
            other.conn.execute("UPDATE facts SET stale=1, authority=0 WHERE key='parent'")
            other.conn.commit()
            return {"ok": True, "fuente": "verifier:calculator", "proof_digest": "p1",
                    "verifier_config_hash": h, "isolation": "bwrap"}

        res = m.promote_batch([eid], verifier=verifier_retracts_parent, actor_channel="gobernanza")
        assert not res["promoted"]
        assert any(r["reason"] == "invalid_or_unverified_lineage" for r in res["rejected"])
    finally:
        other.close()
        m.close()
        os.remove(db)


def test_promote_batch_precomputed_verifier_reused():
    # El verifier lento se pre-corre UNA vez en FASE 1 (sin lock) y FASE 2 reutiliza el resultado.
    m = _mem()
    try:
        v, h = _parent_and_config(m)
        eid = m.enqueue_staging("result", {"resultado": 42}, source="verifier:calculator",
                                epistemic_kind="deducible", derived_from={"parent": v},
                                event_id="ev1")
        calls = []

        def counting_verifier(ev_view, mem):
            calls.append(ev_view["event_id"])
            return {"ok": True, "fuente": "verifier:calculator", "proof_digest": "p1",
                    "verifier_config_hash": h, "isolation": "bwrap"}

        res = m.promote_batch([eid], verifier=counting_verifier, actor_channel="gobernanza")
        assert len(res["promoted"]) == 1
        assert calls == ["ev1"]  # FASE 1 lo pre-corre; FASE 2 lo reutiliza sin re-ejecutar
        f = m.current("result")
        assert f is not None and f["fuente"] == "verifier:calculator"
        assert f["meta"]["isolation"] == "bwrap"
    finally:
        m.close()


def test_promote_batch_rotate_verifier_between_phases_reverified():
    # Si rotate_verifier corre entre FASE 1 y FASE 2, el resultado cacheado (config_hash viejo) se
    # descarta y se re-ejecuta el verificador con la config actual. No aborta el batch.
    fd, db = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    m = HCMAMemorySQLite(db)
    other = HCMAMemorySQLite(db)
    try:
        v, h1 = _parent_and_config(m)
        eid = m.enqueue_staging("result", {"resultado": 42}, source="verifier:calculator",
                                epistemic_kind="deducible", derived_from={"parent": v},
                                event_id="ev1")
        state = {"rotated": False}

        def verifier_rotates(ev_view, mem):
            cur = mem.active_verifier("verifier:calculator")["config_hash"]
            if not state["rotated"]:
                # FASE 1: devuelve el hash ACTUAL y rota en OTRA conexión (deja el cacheado stale)
                other.rotate_verifier("verifier:calculator", "calc-2", "bwrap", [], author="g")
                state["rotated"] = True
            return {"ok": True, "fuente": "verifier:calculator", "proof_digest": "p1",
                    "verifier_config_hash": cur, "isolation": "bwrap"}

        res = m.promote_batch([eid], verifier=verifier_rotates, actor_channel="gobernanza")
        assert len(res["promoted"]) == 1, res
        f = m.current("result")
        assert f is not None and f["fuente"] == "verifier:calculator"
        # consolidado bajo el hash NUEVO (H2), no el stale H1
        assert f["meta"]["verifier_config_hash"] != h1
    finally:
        other.close()
        m.close()
        os.remove(db)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
