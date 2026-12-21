#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""signer_service.py — daemon (UID hcma-signer) que firma votos de validadores FUERA del dashboard.

Cierra el hallazgo #192: `dashboard/auth.py` descifraba las privadas de los validadores y firmaba
EN el proceso del dashboard, así que el quórum NO era de firmas independientes del runtime. Este
daemon corre con UID `hcma-signer`, es dueño de la master key (AES-256-GCM) de las privadas de los
validadores, y expone un Unix socket + SO_PEERCRED (solo el UID del dashboard puede pedir firmas).

Operaciones (framing monitor_ipc: uint32 BE + JSON):
  {"op": "generate"}                                        -> {ok, pub_hex, encrypted_priv}
  {"op": "sign", encrypted_priv, domain, proposal_hash,
                author, ts_exp}                             -> {ok, signature}

Fail-closed:
  - sin peer UID resuelto no arranca (nadie puede pedir).
  - peer no autorizado (SO_PEERCRED != dashboard) => rechazado.
  - la master key se crea 0600 en el HOME del signer si no existe.
"""
import base64
import os
import secrets
import socket
import struct
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import monitor_ipc as IPC  # noqa: E402
import multisignatures as FM  # noqa: E402

SOCK = os.environ.get("HCMA_SIGNER_SOCK", "/run/hcma-signer/sign.sock")
KEY_PATH = os.environ.get("HCMA_SIGNER_VALIDATORS_KEY",
                          "/var/lib/hcma-signer/hcma_validators.key")

ENC_PREFIX = "enc:v1:"
_AAD_VALIDATORS = b"hcma-validators-ed25519:v1"

# (#205, Opción B — frontera dividida) allowlist de dominios que el signer WEB (SO_PEERCRED ==
# hcma-dash) puede firmar: SOLO los votos del quórum operativo. Las raíces de confianza
# (`spec_ratificacion` = 2B, `rotar_pubkey`, y los dominios de `asymmetric_signature`:
# `autorizacion`/`manifiesto`/`ancla`/`attestacion`) se firman OFFLINE (CLI/TTY), nunca vía este daemon.
_WEB_VOTE_DOMAINS = frozenset({
    FM.DOMAIN_VOTE_REVOCATION,
    FM.DOMAIN_VOTE_CHANGE_QUORUM,
    FM.DOMAIN_VOTE_ACTION,
})


def _validators_key():
    """Master key de 32 bytes para cifrar/descifrar las privadas de validadores (0600)."""
    if os.path.exists(KEY_PATH):
        with open(KEY_PATH, "rb") as f:
            k = f.read()
        if len(k) == 32:
            return k
    os.makedirs(os.path.dirname(KEY_PATH), exist_ok=True)
    k = secrets.token_bytes(32)
    fd = os.open(KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(k)
    try:
        os.chmod(KEY_PATH, 0o600)
    except OSError:
        pass
    return k


def _encrypt_priv(priv_pem_bytes):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = secrets.token_bytes(12)
    ct = AESGCM(_validators_key()).encrypt(nonce, priv_pem_bytes, _AAD_VALIDATORS)
    return ENC_PREFIX + base64.b64encode(nonce + ct).decode("ascii")


def _decrypt_priv(stored):
    """Devuelve la privada (bytes). Soporta claves legacy en claro (migración perezosa)."""
    if stored.startswith(ENC_PREFIX):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        raw = base64.b64decode(stored[len(ENC_PREFIX):])
        nonce, ct = raw[:12], raw[12:]
        return AESGCM(_validators_key()).decrypt(nonce, ct, _AAD_VALIDATORS)
    return stored.encode("ascii")  # legacy plaintext (migración perezosa)


def handle(op):
    """Ejecuta una operación del dashboard y devuelve el resultado (dict)."""
    if not isinstance(op, dict):
        return {"ok": False, "error": "op inválido"}
    kind = op.get("op")
    if kind == "generate":
        priv_pem, pub_hex = FM.generate_key_pair()
        return {"ok": True, "pub_hex": pub_hex, "encrypted_priv": _encrypt_priv(priv_pem)}
    if kind == "sign":
        enc = op.get("encrypted_priv")
        domain = op.get("domain")
        proposal_hash = op.get("proposal_hash")
        author = op.get("author")
        ts_exp = op.get("ts_exp")
        if not isinstance(enc, str) or not enc:
            return {"ok": False, "error": "encrypted_priv faltante"}
        # (#205) fail-closed: el signer web solo firma votos del quórum; rechaza 2B/rotación/raíces.
        # `not isinstance(domain, str)` evita TypeError (unhashable) ante frames hostiles con
        # `domain` no-string (list/dict/None), rechazando limpio en vez de tirar excepción.
        if not isinstance(domain, str) or domain not in _WEB_VOTE_DOMAINS:
            return {"ok": False, "error": f"dominio no permitido para el signer web: {domain!r}"}
        try:
            priv = _decrypt_priv(enc)
        except Exception as e:
            return {"ok": False, "error": f"no se pudo descifrar la privada: {e}"}
        try:
            signature = FM.sign_vote(domain, proposal_hash, author, ts_exp, priv)
        except Exception as e:
            return {"ok": False, "error": f"firma falló: {e}"}
        return {"ok": True, "signature": signature}
    return {"ok": False, "error": f"op desconocido: {kind}"}


def _peer_uid(conn):
    """UID del proceso que conectó (SO_PEERCRED), o None si no se puede determinar."""
    try:
        SO_PEERCRED = 17  # linux/socket.h
        cred = conn.getsockopt(socket.SOL_SOCKET, SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", cred)
        return uid
    except Exception:
        return None


def _resolve_peer_uid():
    """UID del proceso que puede pedir firmas (el dashboard). Fail-closed: None si no resuelve."""
    user = os.environ.get("HCMA_SIGNER_PEER_USER", "").strip()
    if user:
        try:
            import pwd
            return pwd.getpwnam(user).pw_uid
        except KeyError:
            pass
    raw = os.environ.get("HCMA_SIGNER_PEER_UID", "").strip()
    if raw.isdigit():
        return int(raw)
    return None


def serve_connection(conn, peer_uid):
    """Atiende UNA conexión (SO_PEERCRED + un frame request -> un frame response)."""
    try:
        conn.settimeout(30.0)
        uid = _peer_uid(conn)
        if uid != peer_uid:
            try:
                IPC.send_frame(conn, {"ok": False, "blocked": True,
                                      "detail": f"par no autorizado (uid={uid})"})
            except (OSError, IPC.FrameError):
                pass
            return
        try:
            op = IPC.receive_frame(conn)
        except IPC.FrameError:
            return
        try:
            result = handle(op)
            IPC.send_frame(conn, result)
        except Exception as e:
            try:
                IPC.send_frame(conn, {"ok": False, "error": f"error interno: {e}"})
            except (OSError, IPC.FrameError):
                pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def create_socket(sock_path=SOCK):
    """Crea y escucha el Unix socket (fail-closed)."""
    if os.path.exists(sock_path):
        try:
            os.unlink(sock_path)
        except OSError:
            pass
    d = os.path.dirname(sock_path)
    if d and not os.path.isdir(d):
        os.makedirs(d, mode=0o750, exist_ok=True)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(sock_path)
    # 0660 + grupo hcma-audit (doble control, como hcma-dense): solo el dashboard (en hcma-audit)
    # puede CONECTAR; además SO_PEERCRED == dashboard autentica el par en cada conexión.
    try:
        os.chmod(sock_path, 0o660)
    except OSError:
        pass
    s.listen(16)
    return s


def serve_forever(sock, peer_uid):
    """Bucle accept -> serve_connection."""
    while True:
        conn, _ = sock.accept()
        serve_connection(conn, peer_uid)


def main():
    peer_uid = _resolve_peer_uid()
    if peer_uid is None:
        print("SIGNER-SERVICE MUERE: HCMA_SIGNER_PEER_USER/UID no resuelto (fail-closed)",
              file=sys.stderr)
        sys.exit(1)
    try:
        _validators_key()  # asegura la master key (o la genera) antes de servir
    except Exception as e:
        print(f"SIGNER-SERVICE MUERE: no se pudo preparar la master key: {e}", file=sys.stderr)
        sys.exit(1)
    try:
        s = create_socket()
    except Exception as e:
        print(f"SIGNER-SERVICE MUERE: no se pudo crear el socket: {e}", file=sys.stderr)
        sys.exit(1)
    print(f"signer_service: {SOCK} (peer_uid={peer_uid}, key={KEY_PATH})", flush=True)
    serve_forever(s, peer_uid)


if __name__ == "__main__":
    main()
