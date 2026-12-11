#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Tests de firmas del esquema activo por validador (P0 A5): multi-firma REAL, no multi-fila.

Invariantes cubiertos:
  1. Voto sin pubkey registrada => rechazado (fail-closed).
  2. Voto sin firma => rechazado.
  3. Firma forjada => rechazado.
  4. Voto expirado => rechazado.
  5. Firma sobre OTRA propuesta (hash distinto) => rechazado.
  6. Voto firmado válido alcanza quorum y ejecuta el borrado.
  7. Separación de dominio: firma de cambio_quorum NO sirve como voto de revocación (y viceversa).
"""
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import multisignatures as FM  # noqa: E402


def _tmp():
    return os.path.join(tempfile.mkdtemp(), "hcma.db")


def _register(m, user):
    """Registra una clave nueva para `usuario` y devuelve (priv_pem, pub_hex)."""
    priv, pub = FM.generate_key_pair()
    m.register_pubkey(user, pub, author="admin")
    return priv, pub


def _signature_revocation(m, key, user, priv):
    pend = m._pending_revocation(key)
    assert pend is not None, "no hay propuesta pendiente"
    hp = pend["value"]["hash_propuesta"]
    ts_exp = int(time.time()) + FM.EXPIRATION_VOTE_SEG
    signature = FM.sign_vote(FM.DOMAIN_VOTE_REVOCATION, hp, user, ts_exp, priv)
    return signature, ts_exp


def test_vote_without_public_key_rejected():
    m = HCMAMemorySQLite(_tmp())
    m.write("x", 1, source="usuario", verified=True)
    m.propose_revocation("x", author="admin", reason="m")
    try:
        m.vote_revocation("x", author="fantasma", signature_hex="0" * 128, ts_exp=int(time.time()) + 60)
        assert False, "voto sin pubkey registrada no debería permitirse"
    except ValueError as e:
        assert "no registered public key" in str(e), str(e)
    m.close()
    print("  ✔ voto sin pubkey registrada rechazado (fail-closed)")


def test_vote_without_signature_and_forged_signature_rejected():
    m = HCMAMemorySQLite(_tmp())
    m.write("x", 1, source="usuario", verified=True)
    m.propose_revocation("x", author="admin", reason="m")
    _register(m, "usuario1")
    # sin firma
    try:
        m.vote_revocation("x", author="usuario1", signature_hex=None, ts_exp=int(time.time()) + 60)
        assert False, "voto sin firma no debería permitirse"
    except ValueError as e:
        assert "no signature" in str(e), str(e)
    # firma forjada
    try:
        m.vote_revocation("x", author="usuario1", signature_hex="0" * 128, ts_exp=int(time.time()) + 60)
        assert False, "firma forjada no debería permitirse"
    except ValueError as e:
        assert "invalid signature" in str(e), str(e)
    assert m.current("x") is not None  # nada se ejecutó
    m.close()
    print("  ✔ voto sin firma y firma forjada rechazados")


def test_expired_vote_rejected():
    m = HCMAMemorySQLite(_tmp())
    m.write("x", 1, source="usuario", verified=True)
    m.propose_revocation("x", author="admin", reason="m")
    priv, _ = _register(m, "usuario1")
    pend = m._pending_revocation("x")
    hp = pend["value"]["hash_propuesta"]
    ts_exp = int(time.time()) - 10  # ya expiró
    signature = FM.sign_vote(FM.DOMAIN_VOTE_REVOCATION, hp, "usuario1", ts_exp, priv)
    try:
        m.vote_revocation("x", author="usuario1", signature_hex=signature, ts_exp=ts_exp)
        assert False, "voto expirado no debería permitirse"
    except ValueError as e:
        assert "expired" in str(e), str(e)
    m.close()
    print("  ✔ voto expirado rechazado")


def test_signature_for_other_proposal_rejected():
    m = HCMAMemorySQLite(_tmp())
    m.write("a", 1, source="usuario", verified=True)
    m.write("b", 2, source="usuario", verified=True)
    m.propose_revocation("a", author="admin", reason="ma")
    m.propose_revocation("b", author="admin", reason="mb")
    priv, _ = _register(m, "usuario1")
    # firma para la propuesta de "a", pero intenta votar "b" (hash distinto)
    hp_a = m._pending_revocation("a")["value"]["hash_propuesta"]
    ts_exp = int(time.time()) + 60
    signature = FM.sign_vote(FM.DOMAIN_VOTE_REVOCATION, hp_a, "usuario1", ts_exp, priv)
    try:
        m.vote_revocation("b", author="usuario1", signature_hex=signature, ts_exp=ts_exp)
        assert False, "firma de otra propuesta no debería validar"
    except ValueError as e:
        assert "invalid signature" in str(e), str(e)
    m.close()
    print("  ✔ firma sobre otra propuesta (hash distinto) rechazada")


def test_separacion_de_domain():
    m = HCMAMemorySQLite(_tmp())
    m.write("x", 1, source="usuario", verified=True)
    m.propose_revocation("x", author="admin", reason="m")
    priv, _ = _register(m, "usuario1")
    hp = m._pending_revocation("x")["value"]["hash_propuesta"]
    ts_exp = int(time.time()) + 60
    # firma como cambio_quorum (dominio equivocado) sobre el mismo hash
    signature = FM.sign_vote(FM.DOMAIN_VOTE_CHANGE_QUORUM, hp, "usuario1", ts_exp, priv)
    try:
        m.vote_revocation("x", author="usuario1", signature_hex=signature, ts_exp=ts_exp)
        assert False, "firma de otro dominio no debería validar"
    except ValueError as e:
        assert "invalid signature" in str(e), str(e)
    m.close()
    print("  ✔ separación de dominio (cambio_quorum ≠ revocación)")


def test_complete_signed_flow_executes():
    m = HCMAMemorySQLite(_tmp())
    priv1, _ = _register(m, "usuario1")
    priv2, _ = _register(m, "usuario2")
    m.set_revocation_quorum(2, author="admin")
    m.write("color", "gris", source="usuario", verified=True)
    m.propose_revocation("color", author="admin", reason="dato malo")
    # voto 1 firmado (no alcanza quorum=2)
    f1, t1 = _signature_revocation(m, "color", "usuario1", priv1)
    r1 = m.vote_revocation("color", author="usuario1", signature_hex=f1, ts_exp=t1)
    assert r1["ejecutada"] is False and r1["n_votos"] == 1, r1
    assert m.current("color") is not None
    f2, t2 = _signature_revocation(m, "color", "usuario2", priv2)
    r2 = m.vote_revocation("color", author="usuario2", signature_hex=f2, ts_exp=t2)
    assert r2["ejecutada"] is True and r2["n_votos"] == 2, r2
    assert m.is_revoked("color")
    assert m.current("color") is None
    m.close()
    print("  ✔ flujo firmado completo (quorum=2) ejecuta tombstone")


def test_vote_change_quorum_signed():
    m = HCMAMemorySQLite(_tmp())
    priv1, _ = _register(m, "usuario1")
    priv2, _ = _register(m, "usuario2")
    _register(m, "usuario3")  # 3 validadores para que el nuevo quorum 3 sea alcanzable
    m.set_revocation_quorum(2, author="admin")
    m.propose_quorum_change(3, author="admin")
    pend = m.current_raw("quorum_cambio_pendiente")
    hp = pend["value"]["hash_propuesta"]
    ts_exp = int(time.time()) + 60
    f1 = FM.sign_vote(FM.DOMAIN_VOTE_CHANGE_QUORUM, hp, "usuario1", ts_exp, priv1)
    r1 = m.vote_quorum_change(author="usuario1", signature_hex=f1, ts_exp=ts_exp)
    assert r1["ejecutado"] is False and r1["n_votos"] == 1, r1
    f2 = FM.sign_vote(FM.DOMAIN_VOTE_CHANGE_QUORUM, hp, "usuario2", ts_exp, priv2)
    r2 = m.vote_quorum_change(author="usuario2", signature_hex=f2, ts_exp=ts_exp)
    assert r2["ejecutado"] is True and r2["n"] == 3, r2
    assert m.revocation_quorum() == 3
    m.close()
    print("  ✔ cambio de quorum con votos firmados")


if __name__ == "__main__":
    test_vote_without_public_key_rejected()
    test_vote_without_signature_and_forged_signature_rejected()
    test_expired_vote_rejected()
    test_signature_for_other_proposal_rejected()
    test_separacion_de_domain()
    test_complete_signed_flow_executes()
    test_vote_change_quorum_signed()
    print("\nTODOS LOS TESTS DE FIRMAS MULTI-FIRMA (A5) PASARON")
