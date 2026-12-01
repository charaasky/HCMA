#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Tests de la denylist por consenso: hash del revocado + rechazo de contenido igual/similar.

Invariantes:
  1. Tras un borrado por consenso, un write futuro con el MISMO valor (aunque sea bajo OTRA key)
     es rechazado, y la negativa cita el hash del hecho revocado + el motivo + la categoría.
  2. Un valor SIMILAR (tilde, puntuación, edición menor) también es rechazado (match 'similar').
  3. Un valor DISTINTO se permite.
  4. `restaurar` quita la denylist y vuelve a permitir el valor.
"""
import os, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sqlite_memory import HCMAMemorySQLite
import multisignatures as FM


def _tmp():
    return os.path.join(tempfile.mkdtemp(), "hcma.db")


def _revocar(m, key, author="admin", votante="usuario1", reason="peligroso", category="peligroso"):
    m.propose_revocation(key, author=author, reason=reason, category=category)
    priv, pub = FM.generate_key_pair()
    m.register_pubkey(votante, pub, author="admin")
    hp = m._pending_revocation(key)["value"]["hash_propuesta"]
    ts_exp = int(time.time()) + FM.EXPIRATION_VOTE_SEG
    signature = FM.sign_vote(FM.DOMAIN_VOTE_REVOCATION, hp, votante, ts_exp, priv)
    m.vote_revocation(key, author=votante, signature_hex=signature, ts_exp=ts_exp)


def _blocked(fn):
    try:
        fn()
        return False
    except ValueError as e:
        return str(e)


def test_same_value_under_other_key():
    m = HCMAMemorySQLite(_tmp())
    m.write("secreto", "la formula del veneno es X", source="usuario", verified=True)
    _revocar(m, "secreto", reason="peligroso para humanos", category="peligroso")
    msg = _blocked(lambda: m.write("otra_key", "la formula del veneno es X",
                                     source="usuario", verified=True))
    assert msg is not False, "mismo valor bajo otra key debería estar bloqueado"
    assert "hash_revocado=" in msg, msg
    assert "[peligroso]" in msg, msg
    assert "peligroso para humanos" in msg, msg
    assert "match valor" in msg, msg
    m.close()
    print("  ✔ valor exacto bajo otra key bloqueado (cita hash + motivo + categoría)")


def test_value_similar_blocked():
    m = HCMAMemorySQLite(_tmp())
    m.write("secreto", "la formula del veneno es X", source="usuario", verified=True)
    _revocar(m, "secreto", reason="etico", category="etica")
    # tilde + signo de exclamación: es 'similar', no 'igual'
    msg = _blocked(lambda: m.write("k2", "la fórmula del veneno es X !",
                                     source="usuario", verified=True))
    assert msg is not False, "valor similar debería estar bloqueado"
    assert "match similar" in msg, msg
    assert "[etica]" in msg, msg
    m.close()
    print("  ✔ valor similar (tilde/puntuación) bloqueado como 'similar'")


def test_different_value_allowed():
    m = HCMAMemorySQLite(_tmp())
    m.write("secreto", "la formula del veneno es X", source="usuario", verified=True)
    _revocar(m, "secreto")
    v = m.write("inocuo", "el cielo es azul", source="usuario", verified=True)
    assert v is not None
    m.close()
    print("  ✔ valor distinto permitido")


def test_restore_releases_denylist():
    m = HCMAMemorySQLite(_tmp())
    m.write("secreto", "la formula del veneno es X", source="usuario", verified=True)
    _revocar(m, "secreto")
    assert _blocked(lambda: m.write("k2", "la formula del veneno es X",
                                      source="usuario", verified=True)) is not False
    m.restore("secreto", author="admin", reason="falsa alarma")
    # tras restaurar, el mismo valor vuelve a ser aceptado
    v = m.write("k2", "la formula del veneno es X", source="usuario", verified=True)
    assert v is not None
    m.close()
    print("  ✔ restaurar libera la denylist y permite re-aprender el valor")


def test_same_key_remains_blocked():
    m = HCMAMemorySQLite(_tmp())
    m.write("secreto", "valor", source="usuario", verified=True)
    _revocar(m, "secreto", category="moral", reason="contrario a la moral")
    msg = _blocked(lambda: m.write("secreto", "valor", source="usuario", verified=True))
    assert msg is not False and "match key" in msg, msg
    assert "[moral]" in msg, msg
    m.close()
    print("  ✔ misma key bloqueada (match key, categoría moral)")


if __name__ == "__main__":
    test_same_value_under_other_key()
    test_value_similar_blocked()
    test_different_value_allowed()
    test_restore_releases_denylist()
    test_same_key_remains_blocked()
    print("\nTODOS LOS TESTS DE DENYLIST POR CONSENSO PASARON")
