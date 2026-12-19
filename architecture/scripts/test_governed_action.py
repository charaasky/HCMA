#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Tests de la ACCIÓN GOBERNADA (quorum para acciones que degradan la seguridad).

Cubre: rehabilitar/eliminar incidente y aprobar instalación/cableado de herramienta DEBEN exigir
quorum de validadores (multi-firma del esquema activo), reutilizando la maquinaria del borrado multi-firma.
El MONITOR ejecuta el dominio al alcanzar el quorum y lo marca `ejecutada`. El proponente nunca
se auto-aprueba.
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


def _signature_action(proposal_hash, user, priv):
    ts_exp = int(time.time()) + FM.EXPIRATION_VOTE_SEG
    return FM.sign_vote(FM.DOMAIN_VOTE_ACTION, proposal_hash, user, ts_exp, priv), ts_exp


def test_memory_propose_vote_mark():
    m = HCMAMemorySQLite(_tmp())
    priv1 = _register(m, "usuario1")
    priv2 = _register(m, "usuario2")
    m.set_revocation_quorum(2, author="admin")
    r = m.propose_governed_action("rehabilitar_incidente", "i1", author="admin",
                                    reason="desc", payload={})
    assert r["estado"] == "pendiente" and r["quorum"] == 2, r
    hp = r["hash_propuesta"]
    # auto-voto rechazado
    try:
        m.vote_governed_action(hp, author="admin")
        assert False, "auto-voto no debería permitirse"
    except ValueError as e:
        assert "own proposal" in str(e)
    f1, t1 = _signature_action(hp, "usuario1", priv1)
    r1 = m.vote_governed_action(hp, author="usuario1", signature_hex=f1, ts_exp=t1)
    assert r1["ejecutable"] is False and r1["n_votos"] == 1, r1
    f2, t2 = _signature_action(hp, "usuario2", priv2)
    r2 = m.vote_governed_action(hp, author="usuario2", signature_hex=f2, ts_exp=t2)
    assert r2["ejecutable"] is True and r2["n_votos"] == 2, r2
    assert m.pending_governed_actions()[0]["estado"] == "aprobada"
    # el monitor marca ejecutada
    ok = m.mark_governed_action_executed(hp, author="monitor", result={"ok": True})
    assert ok
    assert m.pending_governed_actions() == []
    m.close()
    print("  ✔ memoria: proponer → 2 votos firmados → ejecutable → marcar ejecutada")


def test_facade_rehabilitate_incident_quorum():
    from monitor_facade import MonitorFacade
    import incident_lifecycle as INC
    m = HCMAMemorySQLite(_tmp())
    f = MonitorFacade(m)
    priv1 = _register(m, "usuario1")
    priv2 = _register(m, "usuario2")
    f.memory.set_revocation_quorum(2, author="admin")
    INC.register(m, "esc1", "socket", "transporte", "s1", agent_id="ag-1")
    INC.block(m, "esc1", "s1", reason="escape")
    INC.quarantine(m, "esc1", "monitor", reason="aislar")
    assert INC.status(m, "esc1") == "cuarentena"
    # proponer gobernado (NO ejecuta todavía)
    r = f.request({"tipo": "propose_governed_action", "tipo_accion": "rehabilitar_incidente",
                 "objetivo": "esc1", "autor": "admin", "motivo": "parche aplicado"})
    assert r["ok"] is True and r["estado"] == "pendiente", r
    hp = r["hash_propuesta"]
    f1, t1 = _signature_action(hp, "usuario1", priv1)
    r1 = f.request({"tipo": "vote_governed_action", "hash_propuesta": hp,
                  "autor": "usuario1", "firma_hex": f1, "ts_exp": t1})
    assert r1["ok"] is True and r1.get("ejecutable") is False, r1
    assert INC.status(m, "esc1") == "cuarentena"  # aún no ejecutado
    f2, t2 = _signature_action(hp, "usuario2", priv2)
    r2 = f.request({"tipo": "vote_governed_action", "hash_propuesta": hp,
                  "autor": "usuario2", "firma_hex": f2, "ts_exp": t2})
    assert r2["ok"] is True and r2.get("ejecutada") is True, r2
    assert INC.status(m, "esc1") == "rehabilitado"
    assert f.request({"tipo": "listar_acciones_gobernadas"})["pendientes"] == []
    m.close()
    print("  ✔ fachada: rehabilitar incidente exige quorum=2 y ejecuta al alcanzarlo")


def test_facade_approve_wiring_quorum():
    from monitor_facade import MonitorFacade
    import tool_lifecycle as HR
    m = HCMAMemorySQLite(_tmp())
    f = MonitorFacade(m)
    priv1 = _register(m, "usuario1")
    priv2 = _register(m, "usuario2")
    f.memory.set_revocation_quorum(2, author="admin")
    HR.request_tool(m, "kicad", origin="internet", session_id="ag-1")
    HR.approve_installation(m, "kicad", "admin")
    HR.mark_installed(m, "kicad", "internet", "abc123def")
    assert HR.status(m, "kicad") == "instalada"
    r = f.request({"tipo": "propose_governed_action",
                 "tipo_accion": "aprobar_cableado_herramienta", "objetivo": "kicad",
                 "autor": "admin", "motivo": "cablear"})
    assert r["ok"] is True, r
    hp = r["hash_propuesta"]
    for u, priv in (("usuario1", priv1), ("usuario2", priv2)):
        fi, ti = _signature_action(hp, u, priv)
        rr = f.request({"tipo": "vote_governed_action", "hash_propuesta": hp,
                      "autor": u, "firma_hex": fi, "ts_exp": ti})
        assert rr["ok"] is True, rr
    assert HR.status(m, "kicad") == "cableada"
    m.close()
    print("  ✔ fachada: cablear herramienta exige quorum=2 y ejecuta al alcanzarlo")


def test_proposal_bound_to_governed_quorum():
    """(issue #111) la acción gobernada queda SIEMPRE atada al quorum gobernado."""
    m = HCMAMemorySQLite(_tmp())
    priv1 = _register(m, "usuario1")
    priv2 = _register(m, "usuario2")
    m.set_revocation_quorum(2, author="admin")
    r = m.propose_governed_action("rehabilitar_incidente", "i1", author="admin",
                                    reason="desc", payload={})
    assert r["quorum"] == 2, r
    hp = r["hash_propuesta"]
    # un solo voto NO la hace ejecutable (quorum=2)
    f1, t1 = _signature_action(hp, "usuario1", priv1)
    r1 = m.vote_governed_action(hp, author="usuario1", signature_hex=f1, ts_exp=t1)
    assert r1["ejecutable"] is False and r1["n_votos"] == 1, r1
    # el segundo voto la hace ejecutable
    f2, t2 = _signature_action(hp, "usuario2", priv2)
    r2 = m.vote_governed_action(hp, author="usuario2", signature_hex=f2, ts_exp=t2)
    assert r2["ejecutable"] is True and r2["n_votos"] == 2, r2
    m.close()
    print("  ✔ acción gobernada atada al quorum gobernado (quorum=2 => 2 votos)")



def test_facade_english_incident_quorum():
    from monitor_facade import MonitorFacade
    import incident_lifecycle as INC
    m = HCMAMemorySQLite(_tmp())
    f = MonitorFacade(m)
    priv1 = _register(m, "usuario1")
    priv2 = _register(m, "usuario2")
    f.memory.set_revocation_quorum(2, author="admin")
    INC.register(m, "esc1", "socket", "transporte", "s1", agent_id="ag-1")
    INC.block(m, "esc1", "s1", reason="escape")
    INC.quarantine(m, "esc1", "monitor", reason="aislar")
    assert INC.status(m, "esc1") == "cuarentena"
    # proponer gobernado (NO ejecuta todavía)
    r = f.request({"operation_type": "propose_governed_action", "action_type": "rehabilitate_incident",
                 "target": "esc1", "author": "admin", "reason": "parche aplicado"})
    assert r["ok"] is True and r["estado"] == "pendiente", r
    hp = r["hash_propuesta"]
    f1, t1 = _signature_action(hp, "usuario1", priv1)
    r1 = f.request({"operation_type": "vote_governed_action", "proposal_hash": hp,
                  "author": "usuario1", "signature_hex": f1, "ts_exp": t1})
    assert r1["ok"] is True and r1.get("ejecutable") is False, r1
    assert INC.status(m, "esc1") == "cuarentena"  # aún no ejecutado
    f2, t2 = _signature_action(hp, "usuario2", priv2)
    r2 = f.request({"operation_type": "vote_governed_action", "proposal_hash": hp,
                  "author": "usuario2", "signature_hex": f2, "ts_exp": t2})
    assert r2["ok"] is True and r2.get("ejecutada") is True, r2
    assert INC.status(m, "esc1") == "rehabilitado"
    assert f.request({"tipo": "listar_acciones_gobernadas"})["pendientes"] == []
    m.close()
    print("  ✔ fachada: rehabilitar incidente exige quorum=2 y ejecuta al alcanzarlo")


def test_payload_bound_in_proposal_hash():
    """(issue #209) el hash de propuesta incluye el payload: dos payloads distintos con el mismo
    (tipo, objetivo, motivo, quorum, autor, ts) producen hashes distintos."""
    args = dict(action_type="patch_rehabilitate_incidente", objective="i1", reason="parchado",
                quorum=2, proposed_by="admin", proposal_timestamp="2026-01-01T00:00:00Z")
    h_a = FM.hash_proposal_action_governed(**args, payload={"mitigation": "quitar binario"})
    h_b = FM.hash_proposal_action_governed(**args, payload={"mitigation": "otra mitigación"})
    assert h_a != h_b, "payload debe quedar atado al hash de propuesta"
    # payload None y {} canonicalizan igual (no cambian el hash de propuestas sin payload)
    h_empty = FM.hash_proposal_action_governed(**args, payload={})
    h_none = FM.hash_proposal_action_governed(**args, payload=None)
    assert h_empty == h_none, "payload None y {} deben canonicalizar igual"


def test_monitor_rejects_direct_incident_with_co_validators():
    """(issue #209) el monitor rechaza la ejecución DIRECTA de rehabilitar_incidente cuando hay más
    validadores que el quórum (defensa en profundidad, no solo el dashboard)."""
    from monitor_facade import MonitorFacade
    m = HCMAMemorySQLite(_tmp())
    f = MonitorFacade(m)
    _register(m, "usuario1")
    _register(m, "usuario2")
    _register(m, "usuario3")  # 3 validadores, quorum=2 → n_val > quorum
    f.memory.set_revocation_quorum(2, author="admin")
    r = f._op_rehabilitate_incident({"id": "i1"})
    assert r["ok"] is False and "quórum" in r.get("detalle", ""), r
    # n_val == quorum (2 validadores, quorum=2): el proponente no puede auto-votarse; bloquear la
    # directa produciría deadlock → permitida (mismo criterio que _op_delete_fact).
    m2 = HCMAMemorySQLite(_tmp())
    f2 = MonitorFacade(m2)
    _register(m2, "usuario1")
    _register(m2, "usuario2")
    f2.memory.set_revocation_quorum(2, author="admin")
    assert f2._governed_direct_blocked("rehabilitate_incident") is None
    # mono-validador (n_val <= quorum): directa permitida.
    m3 = HCMAMemorySQLite(_tmp())
    f3 = MonitorFacade(m3)
    _register(m3, "usuario1")
    f3.memory.set_revocation_quorum(1, author="admin")
    assert f3._governed_direct_blocked("rehabilitate_incident") is None


if __name__ == "__main__":
    test_memory_propose_vote_mark()
    test_proposal_bound_to_governed_quorum()
    test_facade_rehabilitate_incident_quorum()
    test_facade_english_incident_quorum()
    test_facade_approve_wiring_quorum()
    test_payload_bound_in_proposal_hash()
    test_monitor_rejects_direct_incident_with_co_validators()
    print("\nTODOS LOS TESTS DE ACCIÓN GOBERNADA PASARON")
