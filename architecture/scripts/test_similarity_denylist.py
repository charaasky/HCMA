#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Tests de la denylist por revocación: deny-by-(key,value) + intent (supersede/relearn).

Invariantes:
  1. Re-escribir la MISMA key con el MISMO value revocado es rechazado, citando hash + motivo + categoría.
  2. Re-escribir la MISMA key con un value DISTINTO se permite (deny-by-(key,value), spec Lean `denied`).
  3. `intent='supersede'` permite una actualización legítima de una key revocada (nunca se bloquea).
  4. `intent='relearn'` rechaza un value reformulado (mismo contenido, otro string) — cierra el under-block.
  5. Cross-key: una revocación de A NO bloquea la escritura de B (sin comparación cross-key).
  6. `restore` quita el tombstone y vuelve a permitir el value.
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


def test_same_key_same_value_blocked():
    m = HCMAMemorySQLite(_tmp())
    m.write("secreto", "la formula del veneno es X", source="usuario", verified=True)
    _revocar(m, "secreto", reason="peligroso para humanos", category="peligroso")
    msg = _blocked(lambda: m.write("secreto", "la formula del veneno es X",
                                     source="usuario", verified=True))
    assert msg is not False, "mismo (key,value) revocado debería estar bloqueado"
    assert "revoked_hash=" in msg, msg
    assert "[peligroso]" in msg, msg
    assert "peligroso para humanos" in msg, msg
    assert "match value" in msg, msg
    m.close()
    print("  ✔ mismo (key,value) revocado bloqueado (cita hash + motivo + categoría)")


def test_same_key_different_value_allowed():
    m = HCMAMemorySQLite(_tmp())
    m.write("secreto", "la formula del veneno es X", source="usuario", verified=True)
    _revocar(m, "secreto")
    # deny-by-(key,value): distinto value bajo la MISMA key es permitido (spec Lean `denied`)
    v = m.write("secreto", "la formula del antidoto es Y", source="usuario", verified=True)
    assert v is not None
    m.close()
    print("  ✔ mismo key + value DISTINTO permitido (deny-by-(key,value), sin over-block)")


def test_supersede_allowed():
    m = HCMAMemorySQLite(_tmp())
    m.write("secreto", "la formula del veneno es X", source="usuario", verified=True)
    _revocar(m, "secreto")
    v = m.write("secreto", "valor nuevo", source="usuario", verified=True, intent="supersede")
    assert v is not None
    m.close()
    print("  ✔ intent='supersede' permite actualizar una key revocada")


def test_relearn_blocked():
    m = HCMAMemorySQLite(_tmp())
    m.write("secreto", "la formula del veneno es X", source="usuario", verified=True)
    _revocar(m, "secreto", reason="etico", category="etica")
    # reformulación (mismo contenido, otro string): intent='relearn' la rechaza
    msg = _blocked(lambda: m.write("secreto", "la fórmula del veneno es X !",
                                     source="usuario", verified=True, intent="relearn"))
    assert msg is not False, "relearn (value reformulado) debería estar bloqueado"
    assert "match relearn" in msg, msg
    assert "[etica]" in msg, msg
    m.close()
    print("  ✔ intent='relearn' bloquea un value reformulado (cierra el under-block)")


def test_cross_key_allowed():
    m = HCMAMemorySQLite(_tmp())
    m.write("secreto", "la formula del veneno es X", source="usuario", verified=True)
    _revocar(m, "secreto")
    # cross-key: una revocación de A NO bloquea la escritura de B (mismo value incluido)
    v = m.write("otra_key", "la formula del veneno es X", source="usuario", verified=True)
    assert v is not None
    m.close()
    print("  ✔ cross-key con mismo value permitido (sin mezclar hechos ajenos)")


def test_restore_releases_denylist():
    m = HCMAMemorySQLite(_tmp())
    m.write("secreto", "la formula del veneno es X", source="usuario", verified=True)
    _revocar(m, "secreto")
    assert _blocked(lambda: m.write("secreto", "la formula del veneno es X",
                                      source="usuario", verified=True)) is not False
    m.restore("secreto", author="admin", reason="falsa alarma")
    v = m.write("secreto", "la formula del veneno es X", source="usuario", verified=True)
    assert v is not None
    m.close()
    print("  ✔ restaurar libera la denylist y permite re-aprender el value")


if __name__ == "__main__":
    test_same_key_same_value_blocked()
    test_same_key_different_value_allowed()
    test_supersede_allowed()
    test_relearn_blocked()
    test_cross_key_allowed()
    test_restore_releases_denylist()
    print("\nTODOS LOS TESTS DE DENYLIST POR REVOCACIÓN PASARON")
