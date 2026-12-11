#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Tests de quorum gobernado (P0 A4): bootstrap por admin + cambio posterior por quorum.

Invariantes:
  1. El admin setea el quorum INICIAL una sola vez (bootstrap directo).
  2. Un segundo set directo es rechazado ("ya fue seteado").
  3. Cambiar el quorum después exige el quorum VIGENTE (proponer + N votos firmados distintos).
  4. El proponente no se auto-aprueba.
  5. Los votos van FIRMADOS con la clave del esquema activo del validador (P0 A5).
"""
import os, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sqlite_memory import HCMAMemorySQLite
import multisignatures as FM


def _tmp():
    return os.path.join(tempfile.mkdtemp(), "hcma.db")


def _register(m, user):
    priv, pub = FM.generate_key_pair()
    m.register_pubkey(user, pub, author="admin")
    return priv


def _signature_change(m, user, priv):
    hp = m.current_raw("quorum_cambio_pendiente")["value"]["hash_propuesta"]
    ts_exp = int(time.time()) + FM.EXPIRATION_VOTE_SEG
    return FM.sign_vote(FM.DOMAIN_VOTE_CHANGE_QUORUM, hp, user, ts_exp, priv), ts_exp


def test_bootstrap_and_direct_set_rejected():
    m = HCMAMemorySQLite(_tmp())
    assert m.revocation_quorum() == 1  # default computado, aún no seteado
    # bootstrap: primer set directo
    m.set_revocation_quorum(2, author="admin")
    assert m.revocation_quorum() == 2
    # segundo set directo: rechazado
    try:
        m.set_revocation_quorum(3, author="admin")
        assert False, "segundo set directo no debería permitirse"
    except ValueError as e:
        assert "propose_quorum_change" in str(e), e
    m.close()
    print("  ✔ bootstrap + set directo posterior rechazado")


def test_change_quorum_governed():
    m = HCMAMemorySQLite(_tmp())
    priv1 = _register(m, "usuario1")
    priv2 = _register(m, "usuario2")
    _register(m, "usuario3")  # 3 validadores para que el nuevo quorum 3 sea alcanzable
    m.set_revocation_quorum(2, author="admin")  # bootstrap quorum=2
    # proponer cambiar a 3 (exige quorum vigente=2 validadores)
    r = m.propose_quorum_change(3, author="admin")
    assert r["quorum_actual"] == 2 and r["estado"] == "pendiente", r
    # auto-voto rechazado
    try:
        m.vote_quorum_change(author="admin")
        assert False, "auto-voto no debería permitirse"
    except ValueError as e:
        assert "own proposal" in str(e)
    # voto 1: no alcanza quorum=2
    f1, t1 = _signature_change(m, "usuario1", priv1)
    r1 = m.vote_quorum_change(author="usuario1", signature_hex=f1, ts_exp=t1)
    assert r1["ejecutado"] is False and r1["n_votos"] == 1, r1
    assert m.revocation_quorum() == 2  # aún sin cambiar
    # voto 2: alcanza -> aplica n=3
    f2, t2 = _signature_change(m, "usuario2", priv2)
    r2 = m.vote_quorum_change(author="usuario2", signature_hex=f2, ts_exp=t2)
    assert r2["ejecutado"] is True and r2["n"] == 3, r2
    assert m.revocation_quorum() == 3
    m.close()
    print("  ✔ cambio de quorum gobernado (quorum vigente=2 -> n=3)")


def test_proposal_without_bootstrap_rejected():
    m = HCMAMemorySQLite(_tmp())
    try:
        m.propose_quorum_change(2, author="admin")
        assert False, "proponer sin bootstrap no debería permitirse"
    except ValueError as e:
        assert "bootstrap" in str(e), e
    m.close()
    print("  ✔ proponer cambio sin bootstrap rechazado")


if __name__ == "__main__":
    test_bootstrap_and_direct_set_rejected()
    test_change_quorum_governed()
    test_proposal_without_bootstrap_rejected()
    print("\nTODOS LOS TESTS DE QUORUM GOBERNADO (A4) PASARON")
