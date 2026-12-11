#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Tests del borrado multi-firma (quorum de validadores + firmas del esquema activo) de HCMAMemorySQLite.

Invariantes cubiertos:
  1. Un borrado NO se ejecuta con un solo humano: propone -> N validadores distintos -> ejecuta.
  2. El proponente nunca se auto-aprueba.
  3. El quorum es configurable y auditado (hash chain).
  4. La denylist resultante sigue siendo fail-closed (write rechazado).
  5. El flujo es recoverable/idempotente (quorum alcanzado sin ejecutar => re-intenta).
  6. Cada voto va FIRMADO con la clave del esquema activo del validador (P0 A5).
"""
import os, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sqlite_memory import HCMAMemorySQLite
import multisignatures as FM


def _tmp():
    return os.path.join(tempfile.mkdtemp(), "hcma.db")


def _register(m, user):
    """Registra una clave del esquema activo para `usuario` y devuelve la privada (para firmar)."""
    priv, pub = FM.generate_key_pair()
    m.register_pubkey(user, pub, author="admin")
    return priv


def _signature_revocation(m, key, user, priv):
    """Devuelve (firma_hex, ts_exp) para el voto de `usuario` sobre la propuesta de `key`."""
    hp = m._pending_revocation(key)["value"]["hash_propuesta"]
    ts_exp = int(time.time()) + FM.EXPIRATION_VOTE_SEG
    return FM.sign_vote(FM.DOMAIN_VOTE_REVOCATION, hp, user, ts_exp, priv), ts_exp


def test_quorum_default_y_configurable():
    m = HCMAMemorySQLite(_tmp())
    assert m.revocation_quorum() == 1, m.revocation_quorum()
    m.set_revocation_quorum(3, author="admin")
    assert m.revocation_quorum() == 3
    try:
        m.set_revocation_quorum(0, author="admin")
        assert False, "quorum 0 no debería aceptarse"
    except ValueError:
        pass
    try:
        m.set_revocation_quorum(None, author="admin")
        assert False, "quorum None no debería aceptarse"
    except ValueError:
        pass
    # el set queda auditado en la hash chain
    ops = [r["op"] for r in m.conn.execute("SELECT op FROM facts_log").fetchall()]
    assert "set_revocation_quorum" in ops, ops
    m.close()
    print("  ✔ quorum default 1 + configurable y auditado")


def test_proposal_and_unique_vote_execute():
    m = HCMAMemorySQLite(_tmp())
    m.write("color", "gris", source="usuario", verified=True)
    r = m.propose_revocation("color", author="admin", reason="dato malo")
    assert r["estado"] == "pendiente" and r["n_votos"] == 0
    # auto-voto rechazado
    try:
        m.vote_revocation("color", author="admin")
        assert False, "auto-voto no debería permitirse"
    except ValueError as e:
        assert "own proposal" in str(e)
    # con quorum=1, un validador distinto (firmado) ejecuta
    priv = _register(m, "usuario1")
    f, t = _signature_revocation(m, "color", "usuario1", priv)
    r = m.vote_revocation("color", author="usuario1", signature_hex=f, ts_exp=t)
    assert r["ejecutada"] is True and r["n_votos"] == 1, r
    assert m.is_revoked("color")
    assert m.current("color") is None
    assert m.pending_revocations() == [], m.pending_revocations()
    m.close()
    print("  ✔ proponer + voto único firmado (quorum=1) ejecuta tombstone")


def test_quorum_two_requires_two_distinct_validators():
    m = HCMAMemorySQLite(_tmp())
    priv1 = _register(m, "usuario1")
    priv2 = _register(m, "usuario2")
    m.set_revocation_quorum(2, author="admin")
    m.write("peso", 5, source="usuario", verified=True)
    m.propose_revocation("peso", author="admin", reason="error")
    # voto 1: no alcanza quorum
    f1, t1 = _signature_revocation(m, "peso", "usuario1", priv1)
    r1 = m.vote_revocation("peso", author="usuario1", signature_hex=f1, ts_exp=t1)
    assert r1["ejecutada"] is False and r1["n_votos"] == 1
    assert m.current("peso") is not None  # sigue vigente
    # voto repetido del mismo usuario: rechazado
    try:
        m.vote_revocation("peso", author="usuario1", signature_hex=f1, ts_exp=t1)
        assert False, "voto duplicado no debería permitirse"
    except ValueError as e:
        assert "already voted" in str(e)
    # voto 2 (distinto): ejecuta
    f2, t2 = _signature_revocation(m, "peso", "usuario2", priv2)
    r2 = m.vote_revocation("peso", author="usuario2", signature_hex=f2, ts_exp=t2)
    assert r2["ejecutada"] is True and r2["n_votos"] == 2, r2
    assert m.is_revoked("peso")
    # la denylist sigue fail-closed: re-aprender el MISMO (key, value) revocado => bloqueado;
    # un valor NUEVO (supersede) => permitido (deny-by-(key,value), derecho al olvido).
    try:
        m.write("peso", 5, source="usuario", verified=True)
        assert False, "re-aprender el mismo (key, value) revocado no debería permitirse"
    except ValueError as e:
        assert "blocked" in str(e) and "revoked_hash" in str(e), str(e)
    # supersede: valor nuevo no re-aprende el conocimiento borrado
    m.write("peso", 6, source="usuario", verified=True)
    assert m.current("peso")["value"] == 6
    m.close()
    print("  ✔ quorum=2 exige 2 validadores distintos + denylist fail-closed")


def test_duplicate_proposal_and_missing_proposal():
    m = HCMAMemorySQLite(_tmp())
    m.write("x", 1, source="usuario", verified=True)
    m.propose_revocation("x", author="admin", reason="m")
    try:
        m.propose_revocation("x", author="admin", reason="otra")
        assert False, "propuesta duplicada no debería permitirse"
    except ValueError as e:
        assert "pending" in str(e)
    # votar sin propuesta previa
    m2 = HCMAMemorySQLite(_tmp())
    m2.write("y", 2, source="usuario", verified=True)
    try:
        m2.vote_revocation("y", author="admin")
        assert False, "voto sin propuesta no debería permitirse"
    except ValueError as e:
        assert "no revocation is pending" in str(e)
    m.close()
    m2.close()
    print("  ✔ propuesta duplicada y voto sin propuesta rechazados")


def test_restore_removes_denylist():
    m = HCMAMemorySQLite(_tmp())
    m.write("z", 3, source="usuario", verified=True)
    m.propose_revocation("z", author="admin", reason="falsa alarma")
    priv = _register(m, "usuario1")
    f, t = _signature_revocation(m, "z", "usuario1", priv)
    m.vote_revocation("z", author="usuario1", signature_hex=f, ts_exp=t)
    assert m.is_revoked("z")
    m.restore("z", author="admin", reason="falsa alarma")
    assert not m.is_revoked("z")
    # ahora se puede re-aprender
    m.write("z", 4, source="usuario", verified=True)
    assert m.current("z")["value"] == 4
    m.close()
    print("  ✔ restaurar quita denylist y permite re-aprender")


def test_facade_multisignature_operations():
    """El flujo también debe servir por la fachada del monitor (ops de gobernanza)."""
    from monitor_facade import MonitorFacade
    m = HCMAMemorySQLite(_tmp())
    f = MonitorFacade(m)
    f.request({"tipo": "propuesta_write", "key": "k", "value": 1}, session_id="s")
    # registrar pubkey del validador
    priv, pub = FM.generate_key_pair()
    r = f.request({"tipo": "registrar_pubkey_hecho", "usuario": "usuario1",
                 "pubkey_hex": pub, "autor": "admin"})
    assert r["ok"] is True, r
    # proponer por la fachada
    r = f.request({"tipo": "proponer_revocacion_hecho", "key": "k", "autor": "admin",
                 "motivo": "m"})
    assert r["ok"] is True and r["estado"] == "pendiente", r
    # auto-voto (mismo autor) denegado
    r = f.request({"tipo": "votar_revocacion_hecho", "key": "k", "autor": "admin"})
    assert r["ok"] is False and "own proposal" in r["detalle"], r
    # voto distinto firmado ejecuta
    hp = m._pending_revocation("k")["value"]["hash_propuesta"]
    ts_exp = int(time.time()) + FM.EXPIRATION_VOTE_SEG
    signature = FM.sign_vote(FM.DOMAIN_VOTE_REVOCATION, hp, "usuario1", ts_exp, priv)
    r = f.request({"tipo": "votar_revocacion_hecho", "key": "k", "autor": "usuario1",
                 "firma_hex": signature, "ts_exp": ts_exp})
    assert r["ok"] is True and r["ejecutada"] is True, r
    # listar pendientes: vacío (ya ejecutado)
    r = f.request({"tipo": "listar_revocaciones_hecho"})
    assert r["ok"] is True and r["pendientes"] == [], r
    # set quorum (alcanzable: 1 validador registrado, quorum 1)
    r = f.request({"tipo": "set_quorum_revocacion_hecho", "quorum": 1, "autor": "admin"})
    assert r["ok"] is True and r["quorum"] == 1, r
    m.close()
    print("  ✔ fachada: proponer/votar firmado/listar/set-quorum/registrar-pubkey")


def test_proposal_bound_to_governed_quorum():
    """(issue #111) la propuesta queda SIEMPRE atada al quorum gobernado; un solo voto NO ejecuta.

    Antes `propose_revocation` aceptaba un parámetro `quorum` que permitía fijar quorum=1 y borrar
    con un solo voto pese al quorum global=2. El parámetro se eliminó."""
    m = HCMAMemorySQLite(_tmp())
    priv1 = _register(m, "usuario1")
    priv2 = _register(m, "usuario2")
    m.set_revocation_quorum(2, author="admin")
    m.write("dato_critico", {"x": 1}, source="usuario", verified=True)
    r = m.propose_revocation("dato_critico", author="admin", reason="borrar")
    assert r["quorum"] == 2 and r["n_votos"] == 0, r
    # un solo voto NO ejecuta (quorum gobernado=2)
    f1, t1 = _signature_revocation(m, "dato_critico", "usuario1", priv1)
    r1 = m.vote_revocation("dato_critico", author="usuario1", signature_hex=f1, ts_exp=t1)
    assert r1["ejecutada"] is False and r1["n_votos"] == 1, r1
    assert m.is_revoked("dato_critico") is False
    # el segundo voto ejecuta
    f2, t2 = _signature_revocation(m, "dato_critico", "usuario2", priv2)
    r2 = m.vote_revocation("dato_critico", author="usuario2", signature_hex=f2, ts_exp=t2)
    assert r2["ejecutada"] is True and r2["n_votos"] == 2, r2
    assert m.is_revoked("dato_critico") is True
    m.close()
    print("  ✔ propuesta atada al quorum gobernado (quorum=2 => 2 votos, sin override)")


if __name__ == "__main__":
    test_quorum_default_y_configurable()
    test_proposal_and_unique_vote_execute()
    test_quorum_two_requires_two_distinct_validators()
    test_duplicate_proposal_and_missing_proposal()
    test_restore_removes_denylist()
    test_proposal_bound_to_governed_quorum()
    test_facade_multisignature_operations()
    print("\nTODOS LOS TESTS DE REVOCACIÓN MULTI-FIRMA PASARON")
