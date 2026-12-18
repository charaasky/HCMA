#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_auth_ed25519.py — integración de firmas por usuario del DASHBOARD con la memoria (P0 A5).

Cierra el lazo del "multi-firma real" a nivel de módulos (sin server/socket):
  1. auth.ensure_ed25519 genera/almacena un par Ed25519 por usuario.
  2. auth.sign_voto firma con la privada del usuario autenticado.
  3. La pública se registra en la MEMORIA (register_pubkey) y el voto firmado verifica contra
     ella (vote_revocation), ejecutando el borrado al quorum.
"""
import os
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
DASH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "dashboard")
if DASH not in sys.path:
    sys.path.insert(0, DASH)

_TMP = tempfile.mkdtemp(prefix="hcma_auth_")
# auth.py lee HCMA_DASH_AUTH_DB al import: hay que setearlo ANTES de importar.
os.environ["HCMA_DASH_AUTH_DB"] = os.path.join(_TMP, "auth.db")
# Este test ejercita el camino ED25519 (nombre + tamaño de clave 64 B); el default global es ahora
# mldsa44, así que lo fijamos explícito para que ensure_ed25519/sign_vote sigan siendo ed25519.
os.environ["HCMA_SIGNATURE_SCHEME"] = "ed25519"
# (#192) la firma ahora va al daemon hcma-signer: lo levantamos en un hilo sobre un socket temporal.
os.environ["HCMA_SIGNER_SOCK"] = os.path.join(_TMP, "sign.sock")
os.environ["HCMA_SIGNER_VALIDATORS_KEY"] = os.path.join(_TMP, "validators.key")
os.environ["HCMA_SIGNER_PEER_UID"] = str(os.getuid())

import signer_service as _SS  # noqa: E402
import auth  # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402

_signer_sock = _SS.create_socket()
_signer_thread = threading.Thread(target=_SS.serve_forever,
                                  args=(_signer_sock, os.getuid()), daemon=True)
_signer_thread.start()


def test_ed25519_user_dashboard_signature_y_vota():
    auth.init()
    auth.create_user("usuario1", "password123", role="usuario")

    pub = auth.ensure_ed25519("usuario1")
    assert len(pub) == 64

    m = HCMAMemorySQLite(":memory:")
    m.write("k", 1, source="usuario", verified=True)
    m.propose_revocation("k", author="admin", reason="m")

    # el dashboard registra la pública del validador y firma el voto
    m.register_pubkey("usuario1", pub, author="admin")
    hp = m._pending_revocation("k")["value"]["hash_propuesta"]
    ts_exp = int(time.time()) + 300
    signature = auth.sign_vote("usuario1", "voto_revocacion", hp, ts_exp)

    r = m.vote_revocation("k", author="usuario1", signature_hex=signature, ts_exp=ts_exp)
    assert r["ejecutada"] is True, r
    assert m.is_revoked("k")
    m.close()
    print("  ✔ clave por usuario del dashboard -> registro -> voto firmado -> borrado")


def test_signature_from_other_user_is_invalid():
    auth.init()
    auth.create_user("a", "password123", role="usuario")
    auth.create_user("b", "password123", role="usuario")
    pub_a = auth.ensure_ed25519("a")
    pub_b = auth.ensure_ed25519("b")

    m = HCMAMemorySQLite(":memory:")
    m.write("k", 1, source="usuario", verified=True)
    m.propose_revocation("k", author="admin", reason="m")
    # la pública registrada es la de "a"; "b" intenta votar firmando con SU clave
    m.register_pubkey("a", pub_a, author="admin")
    hp = m._pending_revocation("k")["value"]["hash_propuesta"]
    ts_exp = int(time.time()) + 300
    signature_b = auth.sign_vote("b", "voto_revocacion", hp, ts_exp)
    try:
        m.vote_revocation("k", author="a", signature_hex=signature_b, ts_exp=ts_exp)
        assert False, "firma del usuario equivocado no debería validar"
    except ValueError as e:
        assert "invalid signature" in str(e), str(e)
    assert pub_b != pub_a
    m.close()
    print("  ✔ firma de otro usuario (pubkey distinta) rechazada")


if __name__ == "__main__":
    test_ed25519_user_dashboard_signature_y_vota()
    test_signature_from_other_user_is_invalid()
    print("\nTODOS LOS TESTS DE AUTH ED25519 (A5) PASARON")
