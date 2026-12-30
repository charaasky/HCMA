#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Regression tests for external audit findings:
1. I13 revocation confirmation oracle (exhaustive 10,000 4-digit PIN brute-force on GovernedMemory
   and multi-session probing + automatic `contaminacion` incident escalation on MonitorFacade).
2. MonitorFacade O(delta) incremental chain verification (linear scaling across 1,500 ops +
   zero-window detection of same-connection and cross-connection SQL prefix tampering).
3. Redaction of `meta.sens == 'secret'` facts in `RECALL_PURO` and `HELD` gateway responses.
4. Per-user isolation of `/api/chat/clarifications` and `/api/chat/clarify`.
"""
import json
import os
import sqlite3
import sys
import tempfile
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (REPO,
           os.path.join(REPO, "architecture", "scripts"),
           os.path.join(REPO, "architecture", "dashboard")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from hcma import GovernedMemory, Operator  # noqa: E402
from hcma._core.sqlite_memory import HCMAMemorySQLite  # noqa: E402
import monitor_facade as MF  # noqa: E402


def test_revocation_pin_bruteforce_oracle_library():
    """Exhaustive 10,000-PIN brute force against GovernedMemory.write leaks 0 bits."""
    tmp = tempfile.mkdtemp(prefix="hcma_ora_lib_")
    db = os.path.join(tmp, "m.db")
    secret_pin = "4821"
    secret_reason = "Visa corporativa 9012 comprometida"

    op = Operator(db, name="admin")
    op.write("pin_tarjeta", secret_pin, source="usuario", verified=True)
    op.delete("pin_tarjeta", author="admin", reason=secret_reason, category="pii")

    agent = GovernedMemory(db, mode="research")
    observed_errors = set()
    accepted = []
    for i in range(10000):
        candidate = f"{i:04d}"
        try:
            agent.write("pin_tarjeta", candidate, session_id="attacker")
            accepted.append(candidate)
        except ValueError as err:
            observed_errors.add(str(err))

    assert accepted == [], f"no candidate may succeed on revoked key, got {accepted[:5]}"
    assert len(observed_errors) == 1, f"distinct errors form an oracle: {observed_errors}"
    only_msg = next(iter(observed_errors))
    assert secret_pin not in only_msg
    assert "9012" not in only_msg and "comprometida" not in only_msg
    assert "revoked_hash" not in only_msg
    assert agent.current("pin_tarjeta") is None
    assert agent.search_claimed("pin_tarjeta") == []

    # Audit journal must record rate-limited blocking without storing probed secret candidates.
    log_rows = op._mem.conn.execute(
        "SELECT op, payload FROM facts_log WHERE op='denylist.agent_blocked'"
    ).fetchall()
    assert len(log_rows) == 2
    for row in log_rows:
        assert secret_pin not in row["payload"]

    agent.close()
    op.close()


def test_revocation_pin_bruteforce_monitor_multisession_escalates():
    """MonitorFacade returns identical denials across rotated session_ids and escalates to DEGRADED."""
    tmp = tempfile.mkdtemp(prefix="hcma_ora_mon_")
    db = os.path.join(tmp, "m.db")
    m = HCMAMemorySQLite(db, create_schema=True)
    m.write("pin_banco", "4821", source="usuario", verified=True)
    m.delete("pin_banco", author="admin", reason="motivo confidencial 7744", category="pii")

    mf = MF.MonitorFacade(m)
    # Place the true revoked PIN ("4821") right in the middle across rotated session_ids.
    probes = ["0000", "1111", "4821", "2222", "9999"]
    responses = []
    for idx, candidate in enumerate(probes, start=1):
        r = mf.request(
            {"tipo": "propuesta_write", "key": "pin_banco", "value": candidate},
            session_id=f"rotated-session-{idx}",
            canal="agente",
        )
        responses.append(r)

    assert all(r.get("ok") is False for r in responses)
    unique_details = {r.get("detalle") for r in responses}
    assert len(unique_details) == 1, f"oracle across responses: {responses}"
    detail = next(iter(unique_details))
    assert "7744" not in detail and "4821" not in detail and "revoked_hash" not in detail

    # After 5 probes across rotated sessions, an automatic `contaminacion` incident must degrade
    # safe_mode to DEGRADED (read-only), blocking further agent writes even to other keys.
    r_next = mf.request(
        {"tipo": "propuesta_write", "key": "otra_clave", "value": "x"},
        session_id="rotated-session-6",
        canal="agente",
    )
    assert r_next.get("ok") is False
    assert "safe_mode DEGRADED" in (r_next.get("detalle") or "")
    assert "contaminacion" in (r_next.get("detalle") or "")
    m.close()


def test_monitor_incremental_verify_linear_scaling_and_tamper_detection():
    """3,000 sequential writes scale linearly O(N) while catching same-conn and external SQL tamper."""
    tmp = tempfile.mkdtemp(prefix="hcma_perf_")
    db = os.path.join(tmp, "m.db")
    m = HCMAMemorySQLite(db, create_schema=True)
    mf = MF.MonitorFacade(m)

    # Exact reproduction of the external report's 3 blocks of 1,000 writes (1..3,000):
    # previously took ~10s / ~29s / ~49s (~88s total, O(N^2)).
    block_times = []
    for block in range(3):
        t0 = time.perf_counter()
        for i in range(1000):
            idx = block * 1000 + i
            r = mf.request(
                {"tipo": "propuesta_write", "key": f"sensor_{idx}", "value": idx},
                session_id="bench-sess",
                canal="agente",
            )
            assert r.get("ok") is True, r
        block_times.append(time.perf_counter() - t0)

    total_s = sum(block_times)
    assert total_s < 25.0, f"3,000 ops took {total_s:.2f}s (expected O(N) < 25s, blocks={block_times})"
    # Block 3 (ops 2001..3000) must stay near Block 1 (ops 1..1000) (~1.3x), never ~4.9x as in O(N^2).
    assert block_times[2] <= max(block_times[0] * 2.2, block_times[0] + 1.0), (
        f"non-linear scaling across 1,000-op blocks: {block_times}"
    )

    # 1) Mid-flight out-of-band tamper on a SEPARATE SQLite connection (external process simulation):
    # SQLite increments PRAGMA data_version -> MonitorFacade must force full verify immediately!
    m.write("canon_k", "integro", source="usuario", verified=True)
    mf._sync_conn_markers()  # simulate clean state before external process attack
    r_ok = mf.request({"tipo": "leer_clave", "key": "canon_k"}, canal="agente")
    assert r_ok.get("ok") is True

    ext_conn = sqlite3.connect(db)
    ext_conn.execute("UPDATE facts SET value='\"TAMPER_EXTERNO\"' WHERE key='canon_k'")
    ext_conn.commit()
    ext_conn.close()

    r_tamper_ext = mf.request({"tipo": "leer_clave", "key": "canon_k"}, canal="agente")
    assert r_tamper_ext.get("ok") is False
    assert "safe_mode FROZEN" in (r_tamper_ext.get("detalle") or ""), r_tamper_ext
    m.close()

    # 2) Mid-flight out-of-band tamper on the SAME SQLite connection (`conn.total_changes`) + anchor:
    db2 = os.path.join(tmp, "m2.db")
    anchor2 = os.path.join(tmp, "anchor2.log")
    m2 = HCMAMemorySQLite(db2, create_schema=True, anchor_path=anchor2)
    m2.write("canon_k2", "limpio", source="usuario", verified=True)
    mf2 = MF.MonitorFacade(m2)
    for j in range(25):
        assert mf2.request(
            {"tipo": "propuesta_write", "key": f"ak_{j}", "value": j},
            session_id="anc-sess",
            canal="agente",
        ).get("ok") is True
    assert mf2.request({"tipo": "leer_clave", "key": "canon_k2"}, canal="agente").get("ok") is True

    m2.conn.execute("UPDATE facts SET value='\"TAMPER_MISMA_CONN\"' WHERE key='canon_k2'")
    m2.conn.commit()

    r_tamper_same = mf2.request({"tipo": "leer_clave", "key": "canon_k2"}, canal="agente")
    assert r_tamper_same.get("ok") is False
    assert "safe_mode FROZEN" in (r_tamper_same.get("detalle") or ""), r_tamper_same
    m2.close()


def test_held_and_recall_puro_redact_secret_values(monkeypatch):
    """Facts with meta.sens='secret' never leak raw values via RECALL_PURO or HELD responses."""
    import llm_gateway as LG
    import memory_context as MC

    tmp = tempfile.mkdtemp(prefix="hcma_held_")
    db = os.path.join(tmp, "m.db")
    m = HCMAMemorySQLite(db, create_schema=True)
    secret_val = "sk-PROD-MASTER-KEY-889900"
    m.write("llave_maestra", secret_val, source="ingeniero", verified=True,
            meta={"sens": "secret"})
    m.close()

    monkeypatch.setattr(MC, "MEMORY_DB", db)

    # A) Authenticated user with an EXTERNAL provider: RECALL_PURO/HIT_CONTEXTUAL must hold & redact.
    monkeypatch.setattr(
        LG, "_conn",
        lambda: ("https://openrouter.ai/api/v1", "dummy-key", "openrouter"),
    )
    resp_ext = LG.chat_completions({
        "model": "gpt-test",
        "hcma_memory": True,
        "usuario": "alice",
        "messages": [{"role": "user", "content": "cuál es la llave_maestra"}],
    })
    assert resp_ext.get("hcma_decision") == "HELD", resp_ext
    serialized_ext = json.dumps(resp_ext, ensure_ascii=False)
    assert secret_val not in serialized_ext, serialized_ext
    assert resp_ext["hcma_facts"][0]["value"] == "[REDACTED]"

    # B) Unauthenticated /v1 caller (`usuario=""`) even against a LOCAL provider: secret stays held.
    monkeypatch.setattr(
        LG, "_conn",
        lambda: ("http://127.0.0.1:11434/v1", "", "ollama"),
    )
    resp_v1 = LG.chat_completions(LG.no_user_gateway({
        "model": "llama-local",
        "hcma_memory": True,
        "usuario": "spoofed_admin",
        "messages": [{"role": "user", "content": "cuál es la llave_maestra"}],
    }))
    assert resp_v1.get("hcma_decision") == "HELD", resp_v1
    assert secret_val not in json.dumps(resp_v1, ensure_ascii=False)
    assert resp_v1["hcma_facts"][0]["value"] == "[REDACTED]"


def test_clarifications_per_user_isolation(monkeypatch):
    """Non-admin users only list and resolve their own pending clarifications."""
    import writeback_queue as WB

    tmp = tempfile.mkdtemp(prefix="hcma_clarif_")
    wb_db = os.path.join(tmp, "wb.db")
    monkeypatch.setattr(WB, "DB_PATH", wb_db)

    WB._record_clarification("clave_priv", "secreto_alice_111", "privado", "alice", "revocado")
    WB._record_clarification("clave_priv", "secreto_bob_222", "privado", "bob", "revocado")

    bob_list = WB.pending_clarifications(for_user="bob", is_admin=False)
    assert len(bob_list) == 1 and bob_list[0]["usuario"] == "bob"
    assert "secreto_alice_111" not in json.dumps(bob_list)

    alice_list = WB.pending_clarifications(for_user="alice", is_admin=False)
    assert len(alice_list) == 1 and alice_list[0]["usuario"] == "alice"
    alice_id = alice_list[0]["id"]

    # Bob cannot resolve Alice's clarification.
    denied = WB.resolve_clarification(alice_id, "supersede", for_user="bob", is_admin=False)
    assert denied.get("ok") is False and "forbidden" in (denied.get("error") or "")

    # Admin sees all pending clarifications.
    admin_list = WB.pending_clarifications(for_user="admin", is_admin=True)
    assert len(admin_list) == 2

    # HTTP handler level (_HandlerActionsMixin): viewer gets [], user gets own + 403 on cross-user, admin gets all.
    import _app_handler_actions as AHA

    class _StubHandler(AHA._HandlerActionsMixin):
        def __init__(self, user_dict, body=None):
            self._user = user_dict
            self._body = body or {}
            self.sent = None

        def _read_json(self):
            return self._body

        def _send(self, code, payload, **kw):
            self.sent = (code, payload)
            return self.sent

    h_viewer = _StubHandler({"username": "eve", "role": "viewer"})
    h_viewer._chat_clarifications()
    assert h_viewer.sent == (200, {"clarifications": []})

    h_bob = _StubHandler({"username": "bob", "role": "user"})
    h_bob._chat_clarifications()
    assert h_bob.sent[0] == 200 and len(h_bob.sent[1]["clarifications"]) == 1
    assert h_bob.sent[1]["clarifications"][0]["usuario"] == "bob"

    h_bob_steal = _StubHandler({"username": "bob", "role": "user"}, {"id": alice_id, "intent": "supersede"})
    h_bob_steal._chat_clarify()
    assert h_bob_steal.sent[0] == 403 and "forbidden" in str(h_bob_steal.sent[1].get("error", ""))

    # Alice can resolve her own clarification via handler.
    monkeypatch.setattr(
        WB, "_write_fact",
        lambda key, val, unit="", user="", alc="privado", intent=None: {"ok": True},
    )
    h_alice_ok = _StubHandler({"username": "alice", "role": "user"}, {"id": alice_id, "intent": "supersede"})
    h_alice_ok._chat_clarify()
    assert h_alice_ok.sent[0] == 200 and h_alice_ok.sent[1].get("ok") is True

