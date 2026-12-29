# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_quarantine_adversarial.py — suite adversaria del Carril 2 (cuarentena + voto asimétrico).

Cubre los vectores de ataque del diseño (§3.4) y su mecanismo de defensa:
  1. Sybil/eco: la misma clase votando +1 N veces cuenta 1 (anti-eco, UNIQUE).
  2. slow-drip: voto +1 arrastrado más allá de la ventana fija de 30d se GC-ea (no deslizante).
  3. auto-voto del LLM: chat: no puede emitir +1 (peso 0).
  4. bypass de tombstone cambiando fuente: re-ingesta del mismo (key, value, unit) con otra fuente
     produce el MISMO claim_hash y el tombstone sigue bloqueando.
  5. veto -1 desde fuente no confiable: chat:/mcp:/etc. no puede vetar ni plantar tombstone.
  6. veto por claim_hash sin bloquear la key global.
  7. STOP-AND-ASK: conflicto entre vías fuertes, o choque contra current.
"""
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

import pytest  # noqa: E402

from hcma._core.sqlite_memory import HCMAMemorySQLite  # noqa: E402
from hcma._core._sqlite_quarantine import theta_for_risk, _ts_ago  # noqa: E402

HASH = "a" * 64


def _mem():
    return HCMAMemorySQLite(":memory:")


def _staging(m, seq, key="k", value="v", fuente="mcp:external", ts=None):
    m.conn.execute(
        "INSERT INTO staging_events(seq,event_id,ts_enqueued,key,value,unit,fuente,epistemic_kind) "
        "VALUES(?,?,?,?,?, '',?,?)",
        (seq, f"ev-{seq}", ts or _ts_ago(0), key, json.dumps(value), fuente, "contingent"),
    )
    m.conn.commit()
    return m.staging_claim_hash(seq)


def _config(m, verifier):
    m.conn.execute(
        "INSERT INTO verifier_config(verifier,pin,isolation,axioms,config_hash,status,updated_at,updated_by) "
        "VALUES(?,?,?,?,?,?,?,?)",
        (verifier, "pin-1", "bwrap", "[]", HASH, "active", "t", "governance"),
    )
    m.conn.commit()


def _setup(m):
    """Registra una fuente + un verificador activo + cross_check."""
    m.register_source("source:banco", author="humano")
    _config(m, "verifier:calculator")
    _config(m, "verifier:lean")
    _config(m, "verifier:cross_check")


def test_sybil_eco_same_class_counts_once():
    m = _mem()
    try:
        _setup(m)
        ch = _staging(m, 1)
        # la misma clase vota +1 dos veces -> la segunda viola UNIQUE(claim_hash, class)
        m.record_vote(1, ch, "source:banco", 1)
        with pytest.raises(Exception):
            m.record_vote(1, ch, "source:banco", 1)
        # 1 clase distinta < θ=2 -> no consolida
        r = m.consolidate_claim(1, theta_for_risk(0))
        assert r["ok"] is False and "quorum_not_reached" in r["detalle"], r
    finally:
        m.close()


def test_slow_drip_beyond_30d_gc():
    m = _mem()
    try:
        _setup(m)
        ch = _staging(m, 1, key="slow")
        # el voto +1 se plantó hace > 30d (ventana fija, no deslizante)
        m.conn.execute(
            "INSERT INTO quarantine_votes(staging_seq,claim_hash,independence_class,vote,ts) "
            "VALUES(?,?,?,?,?)", (1, ch, "source:banco", 1, _ts_ago(31)),
        )
        m.conn.commit()
        r = m.gc_quarantine()
        assert r["first_plus_30d"] == 1
        assert m.conn.execute("SELECT 1 FROM staging_events WHERE seq=1").fetchone() is None
    finally:
        m.close()


def test_llm_self_vote_blocked():
    m = _mem()
    try:
        _setup(m)
        ch = _staging(m, 1)
        # el LLM (chat:) no puede votar +1 (peso 0) -> trigger aborta
        with pytest.raises(Exception):
            m.record_vote(1, ch, "chat:usuario", 1)
    finally:
        m.close()


def test_tombstone_bypass_changing_fuente_blocked():
    m = _mem()
    try:
        _setup(m)
        ch_a = _staging(m, 1, key="k", value="v", fuente="mcp:external")
        m.record_vote(1, ch_a, "verifier:lean", -1)  # veto + tombstone
        # re-ingesta del MISMO contenido desde OTRA fuente -> mismo claim_hash
        ch_b = _staging(m, 2, key="k", value="v", fuente="ext:other")
        assert ch_b == ch_a
        assert m.has_active_veto(ch_b) is True  # el tombstone bloquea el bypass de fuente
    finally:
        m.close()


def test_veto_from_untrusted_blocked():
    m = _mem()
    try:
        _setup(m)
        ch = _staging(m, 1)
        # una fuente no confiable no puede vetar -1 ni plantar tombstone de 90d
        for cls in ("chat:usuario", "mcp:tool:x", "forecast:d:x", "resp:x"):
            with pytest.raises(Exception):
                m.record_vote(1, ch, cls, -1)
        assert m.has_active_veto(ch) is False
    finally:
        m.close()


def test_veto_by_claim_hash_not_global_key():
    m = _mem()
    try:
        _setup(m)
        ch_a = _staging(m, 1, key="k", value="a")
        ch_b = _staging(m, 2, key="k", value="b")
        m.record_vote(1, ch_a, "verifier:lean", -1)
        # el veto afecta SOLO el claim_hash de A, no la key global ni otro contenido
        assert m.has_active_veto(ch_a) is True
        assert m.has_active_veto(ch_b) is False
    finally:
        m.close()


def test_stop_and_ask_strong_conflict():
    m = _mem()
    try:
        _setup(m)
        ch = _staging(m, 1, key="k", value="v")
        m.record_vote(1, ch, "source:banco", 1)      # vía fuerte X (+1)
        m.record_vote(1, ch, "verifier:lean", -1)    # vía fuerte Y (-1) -> conflicto
        d = m.quarantine_decision(1, theta_for_risk(0))
        assert d["decision"] == "stop_and_ask", d
    finally:
        m.close()


def test_stop_and_ask_clash_with_current():
    m = _mem()
    try:
        _setup(m)
        # un hecho vigente con un valor distinto
        m.write("k", "canonical", source="usuario", verified=True)
        ch = _staging(m, 1, key="k", value="contradictorio")
        m.record_vote(1, ch, "source:banco", 1)
        d = m.quarantine_decision(1, theta_for_risk(0))
        assert d["decision"] == "stop_and_ask" and d["detalle"] == "contradice_current", d
    finally:
        m.close()


def test_veto_silent_discard_without_conflict():
    m = _mem()
    try:
        _setup(m)
        ch = _staging(m, 1, key="k", value="v")
        m.record_vote(1, ch, "verifier:lean", -1)  # veto aislado, sin +1 conflictivo
        d = m.quarantine_decision(1, theta_for_risk(0))
        assert d["decision"] == "veto", d
    finally:
        m.close()


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
