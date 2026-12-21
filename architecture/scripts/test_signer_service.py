#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_signer_service.py — daemon hcma-signer (firma de validadores fuera del dashboard, #192).

Cubre:
  1) `generate` devuelve pública + privada CIFRADA (enc:v1:), sin PEM en claro.
  2) `sign` firma un voto que verifica contra la pública generada (round-trip).
  3) op desconocido => {ok:False}.
  4) peer no autorizado (SO_PEERCRED != dashboard) => {bloqueado:True}.
  5) `_resolve_peer_uid` fail-closed: sin env => None (nadie puede pedir).
"""
import os
import socket
import sys
import tempfile
import threading
import time

_TMP = tempfile.mkdtemp(prefix="hcma_signer_")
os.environ["HCMA_SIGNER_VALIDATORS_KEY"] = os.path.join(_TMP, "validators.key")
os.environ["HCMA_SIGNER_SOCK"] = os.path.join(_TMP, "sign.sock")
os.environ["HCMA_SIGNER_PEER_UID"] = str(os.getuid())
os.environ["HCMA_SIGNATURE_SCHEME"] = "ed25519"

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import signer_service as SS  # noqa: E402
import monitor_ipc as IPC  # noqa: E402
import multisignatures as FM  # noqa: E402

_sock = SS.create_socket()
_thread = threading.Thread(target=SS.serve_forever, args=(_sock, os.getuid()), daemon=True)
_thread.start()

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _request(op):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10.0)
    try:
        s.connect(os.environ["HCMA_SIGNER_SOCK"])
        IPC.send_frame(s, op)
        return IPC.receive_frame(s)
    finally:
        s.close()


def test_generate_returns_encrypted_key():
    r = _request({"op": "generate"})
    check("generate -> ok + pub_hex válida + privada cifrada (enc:v1:)",
          r.get("ok") is True and FM.pubkey_valid(r.get("pub_hex", ""))
          and r.get("encrypted_priv", "").startswith("enc:v1:")
          and "PRIVATE KEY" not in r.get("encrypted_priv", ""), r)


def test_sign_roundtrip_verifies():
    r = _request({"op": "generate"})
    pub, enc = r["pub_hex"], r["encrypted_priv"]
    hp = "a" * 64
    ts_exp = int(time.time()) + 300
    s = _request({"op": "sign", "encrypted_priv": enc, "domain": "voto_revocacion",
                  "proposal_hash": hp, "author": "u1", "ts_exp": ts_exp})
    check("sign -> ok", s.get("ok") is True, s)
    check("firma verifica contra la pública",
          FM.verify_vote("voto_revocacion", hp, "u1", ts_exp, s.get("signature"), pub), s)


def test_unknown_op_rejected():
    r = _request({"op": "nope"})
    check("op desconocido -> ok:False", r.get("ok") is False, r)


def test_peer_uid_mismatch_rejected():
    a, b = socket.socketpair()
    try:
        SS.serve_connection(b, os.getuid() + 99999)  # peer_uid que NO es este proceso
        resp = IPC.receive_frame(a)
        check("peer no autorizado -> blocked:True", resp.get("blocked") is True, resp)
    finally:
        a.close()
        b.close()


def test_sign_rejects_non_web_vote_domains():
    """(#205 Opción B) el signer web SOLO firma votos del quórum; rechaza 2B/rotación/raíces."""
    r = _request({"op": "generate"})
    enc = r["encrypted_priv"]
    hp = "a" * 64
    ts_exp = int(time.time()) + 300
    for domain in ("spec_ratificacion", "rotar_pubkey", "autorizacion", "manifiesto", "ancla", "attestacion"):
        s = _request({"op": "sign", "encrypted_priv": enc, "domain": domain,
                      "proposal_hash": hp, "author": "u1", "ts_exp": ts_exp})
        check(f"sign {domain} => rechazado (fail-closed)", s.get("ok") is False, s)
    # frame hostil con `domain` no-string (lista): rechazo limpio, sin TypeError unhashable.
    s_bad = _request({"op": "sign", "encrypted_priv": enc, "domain": ["voto_revocacion"],
                      "proposal_hash": hp, "author": "u1", "ts_exp": ts_exp})
    check("sign domain lista => rechazado sin TypeError",
          s_bad.get("ok") is False and "dominio no permitido" in str(s_bad.get("error")), s_bad)
    # los dominios de voto web SIGUEN firmando
    s_ok = _request({"op": "sign", "encrypted_priv": enc, "domain": "voto_cambio_quorum",
                     "proposal_hash": hp, "author": "u1", "ts_exp": ts_exp})
    check("sign voto_cambio_quorum => ok (allowlist web)", s_ok.get("ok") is True, s_ok)


def test_resolve_peer_uid_fail_closed():
    saved = dict(os.environ)
    for k in ("HCMA_SIGNER_PEER_USER", "HCMA_SIGNER_PEER_UID"):
        os.environ.pop(k, None)
    try:
        check("sin peer env => None (fail-closed, nadie consulta)",
              SS._resolve_peer_uid() is None)
    finally:
        os.environ.clear()
        os.environ.update(saved)


if __name__ == "__main__":
    test_generate_returns_encrypted_key()
    test_sign_roundtrip_verifies()
    test_sign_rejects_non_web_vote_domains()
    test_unknown_op_rejected()
    test_peer_uid_mismatch_rejected()
    test_resolve_peer_uid_fail_closed()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
