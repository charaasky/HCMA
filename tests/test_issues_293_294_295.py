# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""End-to-end regression tests for issues #293, #294, #295 and core TCB audit fixes (B4, B5, B7, O1)."""
from http.server import ThreadingHTTPServer
import json
import os
import socket
import sys
import tempfile
import threading
import urllib.error
import urllib.request
import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SCRIPTS = os.path.join(ROOT, "architecture", "scripts")
DASH = os.path.join(ROOT, "architecture", "dashboard")
for p in (ROOT, SCRIPTS, DASH):
    if p not in sys.path:
        sys.path.insert(0, p)

from hcma.memory import GovernedMemory, Operator  # noqa: E402
from hcma._core.sqlite_memory import HCMAMemorySQLite, claim_value_sha256  # noqa: E402
import hcma._core.hcma_recall as HR  # noqa: E402
import hcma_audit as HA  # noqa: E402
import memory_context as MC  # noqa: E402
import memory_soc as SOC  # noqa: E402
import monitor_channels as CH  # noqa: E402
import monitor_facade as MF  # noqa: E402
import monitor_ipc as IPC  # noqa: E402
import router_skills as RS  # noqa: E402
import skills as SK  # noqa: E402


def test_295_skill_ratification_governance_and_security(tmp_path):
    """#295: crear_skill creates unverified candidate; ratificar_skill promotes to canonical."""
    db = str(tmp_path / "skills.db")
    m = HCMAMemorySQLite(db, create_schema=True)
    mf = MF.MonitorFacade(m)

    # 1) Create candidate via governance op
    r_create = mf.request(
        {"tipo": "crear_skill", "contexto": "calcular hipotenusa", "valor": {"formula": "sqrt(a^2+b^2)"}},
        canal="gobernanza",
    )
    assert r_create["ok"] is True
    assert "ratificar_skill" in r_create["detalle"]
    sid = r_create["skill_id"]
    cand_ver = r_create["version"]

    # Candidate is NOT routable before human ratification
    assert RS._skill_ids(m) == []
    st_pre = SK.stats(m)
    assert st_pre["vigentes"] == 0 and st_pre["unverified"] == 1

    # 2) Agent and vsock channels CANNOT invoke ratificar_skill or ratify_skill
    assert "ratificar_skill" not in CH.AGENT_OPS
    assert "ratify_skill" not in CH.AGENT_OPS
    for ch in ("agente", "vsock"):
        for op_name in ("ratificar_skill", "ratify_skill"):
            r_denied = mf.request({"tipo": op_name, "skill_id": sid}, canal=ch)
            assert r_denied["ok"] is False
    gm = GovernedMemory(db)
    assert not hasattr(gm, "ratify_skill")
    gm.close()

    # 3) Wrong TOCTOU hash is rejected fail-closed
    bad_hash = "0" * 64
    r_bad = mf.request(
        {"tipo": "ratificar_skill", "skill_id": sid, "version": cand_ver, "expected_value_hash": bad_hash},
        canal="gobernanza",
    )
    assert r_bad["ok"] is False and "TOCTOU" in r_bad["detalle"]
    assert RS._skill_ids(m) == []

    # 4) BiDi/Cf spoofing candidate cannot be ratified
    v_spoof = m.write("skill:spoof_cand", "safe\u202eevil", source="modelo", verified=False)
    r_spoof = mf.request({"tipo": "ratificar_skill", "skill_id": "spoof_cand", "version": v_spoof},
                         canal="gobernanza")
    assert r_spoof["ok"] is False and "BiDi" in r_spoof["detalle"]

    # 5) Valid human ratification succeeds with lineage, routability, SOC & hcma_audit cleanliness
    cand_fact = m.get_version("skill:" + sid, cand_ver)
    good_hash = claim_value_sha256(cand_fact["value"])
    r_rat = mf.request(
        {
            "operation_type": "ratify_skill",
            "skill_id": sid,
            "version": cand_ver,
            "author": "mauro",
            "note": "revisada ok",
            "expected_value_hash": good_hash,
        },
        canal="gobernanza",
    )
    assert r_rat["ok"] is True
    rat_ver = r_rat["version"]
    cur = m.current("skill:" + sid)
    assert cur is not None
    assert cur["version"] == rat_ver
    assert cur["verified"] is True and cur["authority"] is True and cur["stale"] is False
    assert cur["fuente"] == "ratificacion:humano"
    assert cur["derived_from"] == {"skill:" + sid: cand_ver}
    assert cur["meta"]["ratificado_por"] == "mauro"
    assert cur["meta"]["claim_value_sha256"] == good_hash

    # Routable, cycle-free in skills tree, zero SOC flags, and independent hcma_audit PASS
    assert sid in RS._skill_ids(m)
    st_post = SK.stats(m)
    assert st_post["vigentes"] == 1 and st_post["stale"] == 0
    tree = SK.skills_tree(m)
    assert tree["analisis"]["ciclos"] == 0
    assert SOC.scan(cur) == []
    m.close()

    audit = HA.audit(db)
    assert audit["ok"] is True, audit


def test_294_scoped_deduplication_and_conflict_preservation(tmp_path):
    """#294: collapse identical private+public facts (preferring private) without hiding conflicts."""
    db = str(tmp_path / "dedupe.db")
    m = HCMAMemorySQLite(db, create_schema=True)

    # 1) Same key, same value in private and public (claimed)
    m.write("u:ana:caballo:color", "blanco", source="chat:ana", verified=False, meta={"usuario": "ana"})
    m.write("caballo:color", "blanco", source="chat:ana", verified=False, meta={"usuario": "ana"})

    claimed = m.search_claimed("color del caballo", top_k=5, user="ana")
    assert len(claimed) == 2  # underlying store keeps both distinct keys
    payload = MC.facts_payload(claimed)
    assert len(payload) == 1
    assert payload[0]["key"] == "caballo:color" and payload[0]["alcance"] == "privado"

    cb = MC.claimed_block(claimed, user="ana")
    assert cb.count("caballo:color = blanco") == 1
    assert "[scope:" not in cb

    dec_c = HR.resolve("color del caballo", m, user="ana")
    assert dec_c["tipo"] == "HIT_CLAIMED"
    assert len(dec_c["hechos"]) == 1
    assert dec_c["hechos"][0]["key"] == "u:ana:caballo:color"
    assert dec_c["evidencia"]["ambiguo"] is False
    txt_c = HR.render_claimed(dec_c, user="ana")
    assert txt_c.count("caballo:color = blanco") == 1

    # 2) Same key, same value in private and public (verified)
    m.write("u:ana:auto:marca", "toyota", source="usuario", verified=True)
    m.write("auto:marca", "toyota", source="usuario", verified=True)
    ver = m.search("marca del auto", top_k=5, user="ana")
    assert len(ver) == 2
    ctx = MC.context_block(ver)
    assert ctx.count("auto:marca = toyota") == 1
    sem = MC.semantic_block(ver)
    assert sem.count("auto:marca = toyota") == 1
    dec_v = HR.resolve("marca del auto", m, user="ana")
    assert dec_v["tipo"] == "RECALL_PURO"
    assert len(dec_v["hechos"]) == 1
    assert dec_v["hechos"][0]["key"] == "u:ana:auto:marca"

    # 3) Conflicting values between private and public are BOTH preserved and explicitly scope-tagged
    m.write("u:ana:perro:color", "negro", source="usuario", verified=True)
    m.write("perro:color", "gris", source="usuario", verified=True)
    conf = m.search("color del perro", top_k=5, user="ana")
    ctx_conf = MC.context_block(conf)
    assert "perro:color [scope: private] = negro" in ctx_conf
    assert "perro:color [scope: public] = gris" in ctx_conf
    dec_conf = HR.resolve("color del perro", m, user="ana")
    assert len(dec_conf["hechos"]) == 2
    assert dec_conf["evidencia"]["ambiguo"] is True
    rec_conf = HR.render_recall(dec_conf)
    assert "perro:color [scope: private] = negro" in rec_conf
    assert "perro:color [scope: public] = gris" in rec_conf
    m.close()


def test_core_promotion_owner_isolation_stale_guard_and_numeric_noop(tmp_path):
    """Verify B4 (cross-owner I9 guard), B7/B5 (stale claim rejection & newer_claims), and typed no-op."""
    db = str(tmp_path / "core_prom.db")
    m = HCMAMemorySQLite(db, create_schema=True)

    # B4: alice cannot promote bob's private claim unless admin_override=True
    vb = m.write("u:bob:pin", "4321", source="chat:bob", verified=False, meta={"usuario": "bob"})
    with pytest.raises(ValueError, match="cannot promote private claim"):
        m.promote_claim("u:bob:pin", vb, author="alice")
    vp_override = m.promote_claim("u:bob:pin", vb, author="admin_root", admin_override=True)
    assert m.get_version("u:bob:pin", vp_override)["meta"]["admin_override"] is True

    # B7 + B5: superseded claim by SAME author is marked stale=1 and rejected by promote_claim
    v1 = m.write("gato:color", "negro", source="chat:ana", verified=False, meta={"usuario": "ana"})
    v2 = m.write("gato:color", "gris", source="chat:ana", verified=False, meta={"usuario": "ana"})
    assert m.get_version("gato:color", v1)["stale"] is True
    with pytest.raises(ValueError, match="stale"):
        m.promote_claim("gato:color", v1, author="ana")
    assert m.promote_claim("gato:color", v2, author="ana") > v2

    # Concurrent active claims from DIFFERENT authors: promoting earlier records newer_claims
    va = m.write("sala:temp", 21, source="chat:ana", verified=False, meta={"usuario": "ana"})
    vc = m.write("sala:temp", 23, source="chat:carlos", verified=False, meta={"usuario": "carlos"})
    vp_sala = m.promote_claim("sala:temp", va, author="admin")
    assert m.get_version("sala:temp", vp_sala)["meta"]["newer_claims"] == [vc]

    # Numeric int vs float (100 vs 100.0) is an exact no-op and preserves derived lineage
    vx1 = m.write("motor:rpm", 100, source="chat:ana", verified=False, meta={"usuario": "ana"})
    vx2 = m.write("motor:rpm", 100.0, source="chat:bob", verified=False, meta={"usuario": "bob"})
    px1 = m.promote_claim("motor:rpm", vx1, author="ana")
    vd = m.write("motor:rpm_doble", 200, source="calculadora", verified=True, derived_from={"motor:rpm": px1})
    px2 = m.promote_claim("motor:rpm", vx2, author="ana")
    assert px2 == px1
    assert m.current("motor:rpm_doble")["version"] == vd
    m.close()


def test_293_dashboard_decisions_mutations_and_chain_watermark(tmp_path, monkeypatch):
    """#293 + O1: live HTTP test of /api/memory/decisions, /promote, /ratify_skill, /mutations."""
    import app as APP
    import auth as AUTH
    import _app_views as AV

    mem_db = str(tmp_path / "dash_mem.db")
    auth_db = str(tmp_path / "dash_auth.db")
    sock_path = f"/tmp/hcma_gov_{os.getpid()}.sock"
    if os.path.exists(sock_path):
        os.unlink(sock_path)

    m = HCMAMemorySQLite(mem_db, create_schema=True)
    # Seed: Carril 1 fact, public claim, alice private claim, bob private claim, skill candidate, staging
    v_seed = m.write("base:voltaje", 12, unit="V", source="ingeniero", verified=True)
    m.write("deriv:potencia", 24, unit="W", source="calculadora", verified=True,
            derived_from={"base:voltaje": v_seed})
    v_pub = m.write("oficina:piso", 3, source="chat:alice", verified=False, meta={"usuario": "alice"})
    v_alice = m.write("u:alice:nota", "secreto_alice", source="chat:alice", verified=False,
                      meta={"usuario": "alice"})
    v_bob = m.write("u:bob:nota", "secreto_bob", source="chat:bob", verified=False,
                    meta={"usuario": "bob"})
    m.enqueue_staging("mcp:srv:k", {"dato": 1}, source="mcp:srv", event_id="ev-stg-1")
    mf_seed = MF.MonitorFacade(m)
    r_sk = mf_seed.request({"tipo": "crear_skill", "contexto": "sumar vectores"}, canal="gobernanza")
    sid = r_sk["skill_id"]
    v_sk = r_sk["version"]
    m.close()

    # Unix socket single-writer monitor server (owns its SQLite connection in its own thread)
    stop_sock = threading.Event()
    srv_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv_sock.bind(sock_path)
    srv_sock.listen(8)
    srv_sock.settimeout(0.2)

    def _monitor_loop():
        m_mon = HCMAMemorySQLite(mem_db, create_schema=False)
        mf_mon = MF.MonitorFacade(m_mon)
        try:
            while not stop_sock.is_set():
                try:
                    conn, _ = srv_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with conn:
                    req = IPC.receive_frame(conn)
                    if isinstance(req, dict):
                        resp = mf_mon.request(req, canal="gobernanza")
                        IPC.send_frame(conn, resp)
        finally:
            m_mon.close()

    t_mon = threading.Thread(target=_monitor_loop, daemon=True)
    t_mon.start()

    monkeypatch.setattr(AUTH, "AUTH_DB", auth_db)
    monkeypatch.setattr(APP, "MEMORY_DB", mem_db)
    monkeypatch.setattr(APP, "MONITOR_SOCK", sock_path)
    with APP._TTL_LOCK:
        APP._TTL_CACHE.clear()

    AUTH.init()
    AUTH.create_user("admin1", "InitAdminPass123!", role="admin")
    AUTH.change_own_password("admin1", "InitAdminPass123!", "AdminPass123!")
    AUTH.create_user("alice", "InitAlicePass123!", role="user")
    AUTH.change_own_password("alice", "InitAlicePass123!", "AlicePass123!")
    tok_admin = AUTH.create_session("admin1")
    tok_alice = AUTH.create_session("alice")

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), APP.Handler)
    port = httpd.server_address[1]
    t_http = threading.Thread(target=httpd.serve_forever, daemon=True)
    t_http.start()

    def _req(method, path, token, payload=None):
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {
            "Cookie": f"{APP.COOKIE_NAME}={token}",
            "Origin": f"http://127.0.0.1:{port}",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data,
                                     headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    try:
        # 1) Non-admin alice sees ONLY her private claims + public claims, NEVER bob's private claim
        code, dec_alice = _req("GET", "/api/memory/decisions", tok_alice)
        assert code == 200 and dec_alice["available"] is True
        alice_keys = {c["key"] for c in dec_alice["claims"]}
        assert "oficina:piso" in alice_keys
        assert "u:alice:nota" in alice_keys
        assert "u:bob:nota" not in alice_keys
        assert dec_alice["staging_pending"] == []  # staging payload hidden from non-admin
        assert dec_alice["counts"]["staging_pending"] == 1
        assert dec_alice["skills"][0]["can_ratify"] is False

        # Non-admin alice cannot read /api/memory/mutations (403)
        code_mut_alice, _ = _req("GET", "/api/memory/mutations", tok_alice)
        assert code_mut_alice == 403

        # 2) HTTP /api/memory/promote requires expected_value_hash (B6), blocks cross-owner (B4),
        #    blocks TOCTOU mismatch, and promotes valid claims
        code_no_hash, _ = _req("POST", "/api/memory/promote", tok_alice,
                               {"key": "u:alice:nota", "version": v_alice})
        assert code_no_hash == 400

        code_bob, _ = _req("POST", "/api/memory/promote", tok_alice,
                           {"key": "u:bob:nota", "version": v_bob, "expected_value_hash": "a" * 64})
        assert code_bob == 403

        alice_claim = next(c for c in dec_alice["claims"] if c["key"] == "u:alice:nota")
        code_toctou, _ = _req("POST", "/api/memory/promote", tok_alice,
                              {"key": "u:alice:nota", "version": v_alice,
                               "expected_value_hash": "0" * 64})
        assert code_toctou == 400

        code_ok, res_prom = _req("POST", "/api/memory/promote", tok_alice,
                                 {"key": "u:alice:nota", "version": v_alice,
                                  "expected_value_hash": alice_claim["value_sha256"]})
        assert code_ok == 200 and res_prom["ok"] is True

        # 3) Non-admin cannot ratify skill (403); admin ratifies skill with TOCTOU hash (200)
        sk_entry = dec_alice["skills"][0]
        code_sk_alice, _ = _req("POST", "/api/memory/ratify_skill", tok_alice,
                                {"skill_id": sid, "version": v_sk,
                                 "expected_value_hash": sk_entry["value_sha256"]})
        assert code_sk_alice == 403

        code_sk_admin, res_sk = _req("POST", "/api/memory/ratify_skill", tok_admin,
                                     {"skill_id": sid, "version": v_sk,
                                      "expected_value_hash": sk_entry["value_sha256"]})
        assert code_sk_admin == 200 and res_sk["ok"] is True

        # 4) Admin reads full mutations ledger classified across lanes + staging
        code_mut, mut = _req("GET", "/api/memory/mutations", tok_admin)
        assert code_mut == 200 and mut["available"] is True
        lanes = set(mut["by_lane"].keys())
        assert {
            "canonico_semilla",
            "carril_1_verifier",
            "claim_chat",
            "candidato_modelo",
            "humano_promocion",
            "humano_ratificacion",
        }.issubset(lanes)
        assert len(mut["staging"]) == 1 and mut["staging"][0]["event_id"] == "ev-stg-1"

        # 5) Incremental _verify_chain watermark (O1): cold replay + O(delta) incremental check
        AV._CHAIN_WATERMARK.update(db_path=None, n_entries=0, last_seq=0, last_hash="")
        m_ro = HCMAMemorySQLite(mem_db, create_schema=False, read_only=True)
        try:
            c1 = AV._verify_chain(m_ro)
            assert c1["ok"] is True and c1["entries"] > 0
            wm_seq_1 = AV._CHAIN_WATERMARK["last_seq"]
            assert wm_seq_1 > 0
            # Write one more fact via monitor and verify incremental advance
            pub_claim = next(c for c in dec_alice["claims"] if c["key"] == "oficina:piso")
            c_ok2, _ = _req("POST", "/api/memory/promote", tok_admin,
                            {"key": "oficina:piso", "version": v_pub,
                             "expected_value_hash": pub_claim["value_sha256"]})
            assert c_ok2 == 200
            c2 = AV._verify_chain(m_ro)
            assert c2["ok"] is True and c2["entries"] == c1["entries"] + 1
            assert AV._CHAIN_WATERMARK["last_seq"] > wm_seq_1
        finally:
            m_ro.close()
    finally:
        httpd.shutdown()
        httpd.server_close()
        stop_sock.set()
        srv_sock.close()
        t_mon.join(timeout=2)
        if os.path.exists(sock_path):
            os.unlink(sock_path)
