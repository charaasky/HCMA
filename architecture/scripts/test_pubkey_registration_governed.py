#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Regresión del quórum de revocación: el registro/rotación de claves de validador
post-bootstrap NO debe permitir que un actor comprometido (sin las claves privadas de
los validadores) reemplace o agregue validadores para forjar quórum.

Escenario del hallazgo (Claude): quorum=2, validadores legítimos alice y bob; un llamador
del canal de gobernanza rota las claves de alice/bob a las suyas (o agrega validadores
falsos) y vota "como" ellos. Debe ser rechazado.
"""
import os, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sqlite_memory import HCMAMemorySQLite
import multisignatures as FM


def _tmp():
    return os.path.join(tempfile.mkdtemp(), "hcma.db")


def test_rotation_requires_current_key_signature():
    m = HCMAMemorySQLite(_tmp())
    priv_alice, pub_alice = FM.generate_key_pair()
    priv_bob, pub_bob = FM.generate_key_pair()
    m.register_pubkey("alice", pub_alice, author="admin")
    m.register_pubkey("bob", pub_bob, author="admin")
    m.set_revocation_quorum(2, author="admin")
    m.write("dato_critico", {"x": 1}, source="usuario", verified=True)

    # atacante: rota la clave de alice a la suya sin la firma de la clave actual
    _, pub_mallory = FM.generate_key_pair()
    try:
        m.register_pubkey("alice", pub_mallory, author="admin")
        assert False, "rotar la clave de alice sin su firma no debería permitirse"
    except ValueError as e:
        assert "signature" in str(e) or "current key" in str(e), e

    # la clave de alice sigue siendo la legítima y el hecho sigue vigente
    assert m.public_key_for("alice") == pub_alice, m.public_key_for("alice")
    assert m.current("dato_critico") is not None
    m.close()
    print("  ✔ rotación de clave ajena (sin firma de la clave actual) rechazada")


def test_addition_requires_endorsement():
    m = HCMAMemorySQLite(_tmp())
    priv_alice, pub_alice = FM.generate_key_pair()
    m.register_pubkey("alice", pub_alice, author="admin")
    m.set_revocation_quorum(1, author="admin")  # alcanzable con 1 validador

    # atacante: agrega un validador falso (mallory) sin endorsement de un validador existente
    priv_m, pub_m = FM.generate_key_pair()
    ts_exp = int(time.time()) + FM.EXPIRATION_VOTE_SEG
    hp = FM.hash_pubkey_rotation("mallory", pub_m, ts_exp)
    # firma con SU propia clave, pero no hay ningún validador que la respalde
    sig = FM.sign_vote(FM.DOMAIN_ROTATE_PUBKEY, hp, "admin", ts_exp, priv_m)
    try:
        m.register_pubkey("mallory", pub_m, author="admin", signature_hex=sig, ts_exp=ts_exp)
        assert False, "agregar validador sin endorsement no debería permitirse"
    except ValueError as e:
        assert "endorsement" in str(e) or "signature" in str(e), e

    assert m.public_key_for("mallory") is None
    m.close()
    print("  ✔ agregar validador sin endorsement de un validador existente rechazado")


def test_legit_rotation_and_addition():
    m = HCMAMemorySQLite(_tmp())
    priv_alice, pub_alice = FM.generate_key_pair()
    m.register_pubkey("alice", pub_alice, author="admin")
    m.set_revocation_quorum(1, author="admin")

    # rotación legítima: alice firma su nueva clave con la actual
    priv_new, pub_new = FM.generate_key_pair()
    ts_exp = int(time.time()) + FM.EXPIRATION_VOTE_SEG
    hp = FM.hash_pubkey_rotation("alice", pub_new, ts_exp)
    sig = FM.sign_vote(FM.DOMAIN_ROTATE_PUBKEY, hp, "alice", ts_exp, priv_alice)
    m.register_pubkey("alice", pub_new, author="admin", signature_hex=sig, ts_exp=ts_exp)
    assert m.public_key_for("alice") == pub_new

    # alta legítima: bob es respaldado por alice (con su clave actual)
    priv_bob, pub_bob = FM.generate_key_pair()
    ts_exp2 = int(time.time()) + FM.EXPIRATION_VOTE_SEG
    hp2 = FM.hash_pubkey_rotation("bob", pub_bob, ts_exp2)
    sig2 = FM.sign_vote(FM.DOMAIN_ROTATE_PUBKEY, hp2, "alice", ts_exp2, priv_new)
    m.register_pubkey("bob", pub_bob, author="admin", signature_hex=sig2, ts_exp=ts_exp2,
                      endorser="alice")
    assert m.public_key_for("bob") == pub_bob
    m.close()
    print("  ✔ rotación con firma de la clave actual y alta con endorsement aceptadas")


if __name__ == "__main__":
    test_rotation_requires_current_key_signature()
    test_addition_requires_endorsement()
    test_legit_rotation_and_addition()
    print("\nTODOS LOS TESTS DE REGISTRO GOBERNADO DE PUBKEY PASARON")
