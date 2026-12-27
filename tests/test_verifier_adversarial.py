# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_verifier_adversarial.py — vectores de ataque del Carril determinista + 1 test e2e real.

Cubre los 6 vectores del diseño (bypass verified=0→1, relabel hacia verifier:*, mutación de meta
post-consolidación, forja de campos desde staging, config revocada, isolation='reject') y un test
end-to-end SIN mock que ejecuta calculator.py real (bwrap) a través de verify_deducible.

Uso: pytest -q tests/test_verifier_adversarial.py
"""
import json
import sqlite3
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPTS = REPO / "architecture" / "scripts"
for p in (REPO, SCRIPTS):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import pytest  # noqa: E402

from hcma._core.sqlite_memory import HCMAMemorySQLite  # noqa: E402
from verifier_dispatch import verify_deducible  # noqa: E402
from lean_verifier import LEAN_VERSION, _isolation_level  # noqa: E402


HASH = "a" * 64


def _mem():
    return HCMAMemorySQLite(":memory:")


def _insert_fact(m, version, key, fuente, verified, authority, meta="{}", derived_from="{}"):
    m.conn.execute(
        "INSERT INTO facts(version,key,value,unit,verified,authority,stale,fuente,meta,derived_from) "
        "VALUES(?,?,?, '',?,?,0,?,?,?)",
        (version, key, json.dumps("v"), verified, authority, fuente, meta, derived_from),
    )


# ── vectores de nivel trigger (facts_verifier_bi/bu) ──────────────────────────────
def test_bypass_verified_0_to_1_blocked():
    m = _mem()
    try:
        _insert_fact(m, 1, "k", "verifier:calculator", verified=0, authority=0)
        with pytest.raises(sqlite3.IntegrityError):
            m.conn.execute("UPDATE facts SET verified=1 WHERE version=1")
    finally:
        m.close()


def test_relabel_to_verifier_blocked():
    m = _mem()
    try:
        _insert_fact(m, 1, "k", "chat:usuario", verified=0, authority=0)
        with pytest.raises(sqlite3.IntegrityError):
            m.conn.execute("UPDATE facts SET fuente='verifier:calculator' WHERE version=1")
    finally:
        m.close()


def test_meta_mutation_post_consolidation_blocked():
    m = _mem()
    try:
        h = m.register_verifier("verifier:calculator", "calc-1", "bwrap", [], author="g")
        m.conn.execute(
            "INSERT INTO facts(version,key,value,unit,verified,authority,stale,fuente,meta,derived_from) "
            "VALUES(1,'k',?,'',1,1,0,'verifier:calculator',?,?)",
            (json.dumps("v"), json.dumps({"verifier_config_hash": h}), json.dumps({"p": 1})),
        )
        with pytest.raises(sqlite3.IntegrityError):
            m.conn.execute("UPDATE facts SET meta='{}' WHERE version=1")
    finally:
        m.close()


# ── vectores de nivel dispatcher (verify_deducible) ───────────────────────────────
def _parent_and_config(m, verifier="verifier:calculator", isolation="bwrap", pin="pin-1"):
    v = m.write("parent", {"x": 1}, source="usuario", verified=True)
    h = m.register_verifier(verifier, pin, isolation, [], author="g")
    return v, h


def test_forge_from_staging_ignored():
    m = _mem()
    try:
        v, h = _parent_and_config(m)
        forged = {"verifier_config_hash": "forged", "proof_digest": "forged", "isolation": "microvm"}
        r = verify_deducible({"fuente": "verifier:calculator", "key": "r", "value": 1,
                              "meta": forged, "resolved_derived_from": {"parent": v}},
                             m, run_verifier=lambda c, e: (True, "real_digest", {"resultado": 1}))
        assert r["ok"] is True
        assert r["verifier_config_hash"] == h and r["proof_digest"] == "real_digest"
        assert r["isolation"] == "bwrap"
    finally:
        m.close()


def test_revoked_config_fails_closed():
    m = _mem()
    try:
        v, _ = _parent_and_config(m)
        m.revoke_verifier("verifier:calculator", author="g")
        r = verify_deducible({"fuente": "verifier:calculator", "key": "r", "value": 1,
                              "meta": {}, "resolved_derived_from": {"parent": v}},
                             m, run_verifier=lambda c, e: (True, "d", {}))
        assert r == {"ok": False, "why": "verifier_not_active"}
    finally:
        m.close()


def test_isolation_reject_fails_closed():
    m = _mem()
    try:
        v, _ = _parent_and_config(m, isolation="reject")
        r = verify_deducible({"fuente": "verifier:calculator", "key": "r", "value": 1,
                              "meta": {}, "resolved_derived_from": {"parent": v}},
                             m, run_verifier=lambda c, e: (True, "d", {}))
        assert r == {"ok": False, "why": "verifier_isolation_reject"}
    finally:
        m.close()


# ── end-to-end REAL (sin mock): calculator.py en bwrap ────────────────────────────
def _calc_ev(v, expr):
    return {"fuente": "verifier:calculator", "key": "result",
            "value": {"inputs": {}, "formulas": [{"name": "res", "expr": expr, "unit": ""}]},
            "meta": {}, "resolved_derived_from": {"parent": v}}


def test_e2e_calculator_real():
    m = _mem()
    try:
        v, h = _parent_and_config(m)
        r = verify_deducible(_calc_ev(v, "1 + 2"), m)  # run_verifier_sandbox real
        assert r["ok"] is True, r
        assert r["fuente"] == "verifier:calculator"
        assert r["verifier_config_hash"] == h
        assert len(r["proof_digest"]) == 64
    finally:
        m.close()


def test_e2e_calculator_rejects_escape():
    m = _mem()
    try:
        v, _ = _parent_and_config(m)
        r = verify_deducible(_calc_ev(v, "__import__('os').system('id')"), m)
        assert r["ok"] is False, r
    finally:
        m.close()


# ── end-to-end REAL (sin mock): symbolic_verification.py (sympy) ──────────────────
def _sym_ev(v, ecuacion, valores):
    return {"fuente": "verifier:symbolic", "key": "ley",
            "value": {"ecuacion": ecuacion, "valores": valores},
            "meta": {}, "resolved_derived_from": {"parent": v}}


def test_e2e_symbolic_real():
    from symbolic_verification import symbolic_subprocess_available
    if not symbolic_subprocess_available():
        pytest.skip("sympy no disponible en el sandbox bwrap (requisito de deployment)")
    m = _mem()
    try:
        v, h = _parent_and_config(m, verifier="verifier:symbolic")
        # potencia: P = V*I => 220 = 220*1 (coherente)
        r = verify_deducible(_sym_ev(v, "potencia", {"V": 220, "I": 1, "P": 220}), m)
        assert r["ok"] is True, r
        assert r["fuente"] == "verifier:symbolic"
        assert r["verifier_config_hash"] == h
        assert len(r["proof_digest"]) == 64
    finally:
        m.close()


def test_e2e_symbolic_rejects_incoherent():
    from symbolic_verification import symbolic_subprocess_available
    if not symbolic_subprocess_available():
        pytest.skip("sympy no disponible en el sandbox bwrap (requisito de deployment)")
    m = _mem()
    try:
        v, _ = _parent_and_config(m, verifier="verifier:symbolic")
        # potencia incoherente: P=999 vs V*I=220 (no cierra en tolerancia)
        r = verify_deducible(_sym_ev(v, "potencia", {"V": 220, "I": 1, "P": 999}), m)
        assert r["ok"] is False, r
    finally:
        m.close()


def test_e2e_symbolic_rejects_malformed_value():
    m = _mem()
    try:
        v, _ = _parent_and_config(m, verifier="verifier:symbolic")
        # value sin forma {ecuacion,valores} ni lista => fail-closed
        r = verify_deducible({"fuente": "verifier:symbolic", "key": "ley",
                              "value": 42, "meta": {},
                              "resolved_derived_from": {"parent": v}}, m)
        assert r == {"ok": False, "why": "symbolic_value_invalido"}
    finally:
        m.close()


# ── end-to-end REAL (sin mock): lean_verifier.py (bwrap + leanchecker) ──────────────
_LEAN_UNAVAILABLE = {"SANDBOX_NO_DISPONIBLE", "FALTA_HERRAMIENTA",
                    "AUDITORIA_FALLO", "RECHECK_FALLO", "TIMEOUT"}


def test_e2e_lean_real():
    m = _mem()
    try:
        v, h = _parent_and_config(m, verifier="verifier:lean", pin=LEAN_VERSION)
        ev = {"fuente": "verifier:lean", "key": "t_smoke",
              "value": {"enunciado": "True", "prueba": "trivial", "nombre": "t_smoke"},
              "meta": {}, "resolved_derived_from": {"parent": v}}
        r = verify_deducible(ev, m)  # run_verifier_sandbox real (bwrap + lean + leanchecker)
        if not r["ok"] and r["why"] in _LEAN_UNAVAILABLE:
            pytest.skip(f"lean toolchain no disponible: {r['why']}")
        assert r["ok"] is True, r
        assert r["fuente"] == "verifier:lean"
        assert r["verifier_config_hash"] == h
        assert r["isolation"] == "bwrap"  # aislamiento EFECTIVAMENTE ejecutado
        assert len(r["proof_digest"]) == 64
    finally:
        m.close()


def test_lean_pin_mismatch_fails_closed():
    m = _mem()
    try:
        v, _ = _parent_and_config(m, verifier="verifier:lean", pin="pin-desconocido")
        ev = {"fuente": "verifier:lean", "key": "t",
              "value": {"enunciado": "True", "prueba": "trivial", "nombre": "t"},
              "meta": {}, "resolved_derived_from": {"parent": v}}
        r = verify_deducible(ev, m)
        assert r == {"ok": False, "why": "verifier_pin_no_coincide"}
    finally:
        m.close()


def test_lean_isolation_microvm_fails_no_silent_downgrade():
    m = _mem()
    try:
        # microVM NO disponible en este entorno (no-root): pedir microvm debe FALLAR, no caer a bwrap.
        v, _ = _parent_and_config(m, verifier="verifier:lean", isolation="microvm", pin=LEAN_VERSION)
        ev = {"fuente": "verifier:lean", "key": "t",
              "value": {"enunciado": "True", "prueba": "trivial", "nombre": "t"},
              "meta": {}, "resolved_derived_from": {"parent": v}}
        r = verify_deducible(ev, m)
        assert r["ok"] is False, r  # no downgrade silencioso a bwrap
    finally:
        m.close()


def test_lean_isolation_gvisor_fails_no_silent_downgrade():
    m = _mem()
    try:
        # gVisor/runsc NO disponible (no-root): pedir gvisor debe FALLAR, no caer a bwrap.
        v, _ = _parent_and_config(m, verifier="verifier:lean", isolation="gvisor", pin=LEAN_VERSION)
        ev = {"fuente": "verifier:lean", "key": "t",
              "value": {"enunciado": "True", "prueba": "trivial", "nombre": "t"},
              "meta": {}, "resolved_derived_from": {"parent": v}}
        r = verify_deducible(ev, m)
        assert r["ok"] is False, r  # no downgrade silencioso a bwrap
    finally:
        m.close()


def test_isolation_level_normalized_to_config_vocabulary():
    # meta.isolation debe usar el MISMO vocabulario que verifier_config.isolation (microvm/gvisor/bwrap).
    assert _isolation_level("firecracker") == "microvm"
    assert _isolation_level("runsc") == "gvisor"
    assert _isolation_level("bwrap") == "bwrap"
    assert _isolation_level("desconocido") == "desconocido"  # passthrough defensivo


def test_e2e_lean_rejects_non_dict_value():
    m = _mem()
    try:
        v, _ = _parent_and_config(m, verifier="verifier:lean")
        # value debe ser el artifacto {enunciado, prueba, nombre}; texto plano => fail-closed
        r = verify_deducible({"fuente": "verifier:lean", "key": "t", "value": "True",
                              "meta": {}, "resolved_derived_from": {"parent": v}}, m)
        assert r == {"ok": False, "why": "lean_artifacto_invalido"}
    finally:
        m.close()


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
