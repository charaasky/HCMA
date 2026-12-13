#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_privacy_fable12.py — regresión de los 12 hallazgos de privacidad (dictamen Fable 5.2).

Cubre: #1 gateway sin usuario, #2 entidad u/u:*, #3 tombstone con alcance + HMAC sin shingles +
buscar sin tombstones, #4 denylist por dueño (sin oráculo), #5 agente no lee privados, #6 cálculo
con alcance, #7 binding de skill sin privados, #8 namespace u: reservado, #9a alias público ajeno
no bloquea write privado, #9b bloque de entidad vacío, #10 claim sin autor neutro, #11 autor ~anon.

Exit 0 = OK, 1 = FAIL.
"""
import hashlib
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
for p in (HERE, SCRIPTS):
    if p not in sys.path:
        sys.path.insert(0, p)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import sqlite_memory as SM  # noqa: E402
from monitor_facade import MonitorFacade  # noqa: E402
import hcma_recall as HR  # noqa: E402
import memory_context as MC  # noqa: E402
import llm_gateway as LG  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _tmp():
    return os.path.join(tempfile.mkdtemp(), "hcma.db")


def _priv(m, key, value, user):
    return m.write("u:%s:%s" % (user, key), value, source="usuario", verified=True)


# ── #2: facts_entidad no vuelca el namespace u: ─────────────────────────────
def test_entity_rejects_u_namespace():
    m = HCMAMemorySQLite(_tmp())
    _priv(m, "banco:pin", "1234", "alice")
    check("facts_entidad('u') vacío", m.entity_facts("u") == [])
    check("facts_entidad('u:alice') vacío", m.entity_facts("u:alice") == [])
    check("facts_entidad('banco') ve lo propio", any(f["key"] == "u:alice:banco:pin"
          for f in m.entity_facts("banco", usuario="alice")))


# ── #3: tombstone con alcance + HMAC sin shingles + buscar sin tombstones ──
def test_tombstone_scope_and_search():
    m = HCMAMemorySQLite(_tmp())
    _priv(m, "banco:pin", "1234", "alice")
    m.write("publico:nota", "reunion a las 5", source="usuario", verified=True)
    m.delete("u:alice:banco:pin", author="alice", reason="pii", category="pii")
    m.delete("publico:nota", author="alice", reason="otro", category="otro")
    check("tombstone privado bajo u:alice:revocado:",
          m.current("u:alice:revocado:banco:pin") is not None)
    check("no hay tombstone PÚBLICO del privado",
          m.current("revocado:banco:pin") is None and m.current("revocado:u:alice:banco:pin") is None)
    check("tombstone público sigue revocado:<key>", m.current("revocado:publico:nota") is not None)
    tv = m.current("u:alice:revocado:banco:pin")["value"]
    check("tombstone SIN shingles (no filtra 4-gramas)", "shingles" not in tv, str(list(tv.keys())))
    check("value_hash es HMAC (no SHA-256 plano de '1234')",
          tv.get("value_hash") and tv["value_hash"] != hashlib.sha256(b"1234").hexdigest(),
          tv.get("value_hash"))
    check("sin '1234' en claro", "1234" not in json.dumps(tv))
    keys = {f["key"] for f in m.search("banco", top_k=20, usuario="alice")}
    check("buscar excluye tombstones", not any("revocado" in k for k in keys), str(keys))


# ── #4: denylist por dueño (sin oráculo ni bloqueo cross-user) ──────────────
def test_denylist_by_owner():
    m = HCMAMemorySQLite(_tmp())
    _priv(m, "banco:pin", "1234", "alice")
    m.delete("u:alice:banco:pin", author="alice", reason="pii", category="pii")
    ok_bob = True
    try:
        _priv(m, "banco:pin", "1234", "bob")
    except ValueError:
        ok_bob = False
    check("bob escribe el MISMO valor en SU key (sin bloqueo cross-user)", ok_bob)
    ok_alice = True
    try:
        _priv(m, "banco:pin", "1234", "alice")  # mismo valor revocado -> bloqueado
    except ValueError:
        ok_alice = False
    check("alice NO re-escribe el MISMO valor revocado", not ok_alice)
    # deny-by-(key,value): un valor DISTINTO bajo la key revocada se permite (pide clarificación).
    new_value_allowed = True
    try:
        _priv(m, "banco:pin", "9999", "alice")
    except ValueError:
        new_value_allowed = False
    check("alice SÍ escribe un valor NUEVO (deny-by-(key,value))", new_value_allowed)


# ── #5: el agente no lee privados (leer_clave / estado) ─────────────────────
def test_agent_cannot_read_private():
    m = HCMAMemorySQLite(_tmp())
    mf = MonitorFacade(m)
    mf.request({"tipo": "escribir_hecho", "key": "banco:pin", "value": "1234",
              "usuario": "alice", "alcance": "privado"})
    v = m.conn.execute("SELECT version FROM facts WHERE key='u:alice:banco:pin'").fetchone()[0]
    m.promote_claim("u:alice:banco:pin", v, "alice")
    r = mf.request({"tipo": "leer_clave", "key": "u:alice:banco:pin"})
    check("leer_clave rechaza key privada", r.get("ok") is False, r.get("detalle", "")[:50])
    st = mf.request({"tipo": "estado"})["estado"]
    check("estado no expone privados", not any(k.startswith("u:") for k in st), str(list(st)[:5]))


# ── gap 1: el agente no lee inventario:* (SBOM/versiones) ────────────────────
def test_agent_cannot_read_inventory():
    m = HCMAMemorySQLite(_tmp())
    mf = MonitorFacade(m)
    # como inventory.register: source=calculadora, verified=True (authority=1)
    m.write("inventario:binario:firecracker", {"version": "v1.18.0"},
            source="calculadora", verified=True)
    r = mf.request({"tipo": "leer_clave", "key": "inventario:binario:firecracker"})
    check("leer_clave rechaza key de inventario", r.get("ok") is False, r.get("detalle", "")[:60])
    st = mf.request({"tipo": "estado"})["estado"]
    check("estado no expone inventario", not any(k.startswith("inventario:") for k in st),
          str(list(st)[:5]))
    hits = {f["key"] for f in m.search("firecracker", top_k=10)}
    check("search excluye inventario", not any(k.startswith("inventario:") for k in hits), str(hits))
    check("current_raw (auditoría) sigue viendo inventario",
          m.current_raw("inventario:binario:firecracker") is not None)


# ── #6: cálculo con alcance (privado antepone u:<dueño>:) ───────────────────
def test_write_calculation_scope():
    m = HCMAMemorySQLite(_tmp())
    mf = MonitorFacade(m)
    m.write("u:mauro:calc:x:in:a", 2, source="usuario", verified=True)
    r = mf.request({"tipo": "escribir_calculo", "key": "calc:x:res", "value": 4.0, "unit": "",
                  "usuario": "mauro", "alcance": "privado",
                  "derived_from": {"u:mauro:calc:x:in:a": 1}})
    check("escribir_calculo privado => u:mauro:calc:x:res",
          r.get("ok") is True and (r.get("key") or "") == "u:mauro:calc:x:res", str(r.get("key")))
    r2 = mf.request({"tipo": "escribir_calculo", "key": "calc:y:res", "value": 1.0, "unit": "",
                   "alcance": "privado", "derived_from": {"u:mauro:calc:x:in:a": 1}})
    check("escribir_calculo privado sin usuario => rechazado (fail-closed)", r2.get("ok") is False)


# ── #7: binding de skill rechaza key privada ────────────────────────────────
def test_skill_binding_rejects_private():
    m = HCMAMemorySQLite(_tmp())
    _priv(m, "banco:pin", "1234", "alice")
    spec = {"inputs": {"pin": {"key": "u:alice:banco:pin"}},
            "formulas": [{"name": "x", "expr": "pin", "unit": ""}]}
    r = LG.execute_skill("s", spec, memory=m)
    check("skill binding rechaza key privada",
          r.get("ok") is False and "private" in (r.get("razon") or ""), str(r))


# ── #8: propuesta_write rechaza namespace u: ────────────────────────────────
def test_proposed_write_rejects_u():
    m = HCMAMemorySQLite(_tmp())
    mf = MonitorFacade(m)
    r = mf.request({"tipo": "propuesta_write", "key": "u:ana:banco:pin", "value": "1234"})
    check("propuesta_write rechaza namespace u:", r.get("ok") is False, r.get("detalle", "")[:60])


# ── #9a: alias público ajeno no bloquea write privado ───────────────────────
def test_other_public_alias_does_not_block_private():
    m = HCMAMemorySQLite(_tmp())
    mf = MonitorFacade(m)
    m.create_alias("perro", "ana_perro", source="chat:usuario", verified=False,
                  meta_extra={"usuario": "ana"})
    r = mf.request({"tipo": "escribir_hecho", "key": "perro:color", "value": "negro",
                  "usuario": "mauro", "alcance": "privado"})
    check("write privado de mauro no bloqueado por alias público ajeno",
          r.get("ok") is True, r.get("detalle", "")[:70])
    check("se guardó bajo u:mauro:perro:color", r.get("key") == "u:mauro:perro:color", str(r.get("key")))


# ── #9b: bloque de entidad vacío (el caller lo debe saltear) ────────────────
def test_empty_entity_block():
    m = HCMAMemorySQLite(_tmp())
    mf = MonitorFacade(m)
    mf.request({"tipo": "escribir_hecho", "key": "mascota:apodo", "value": "nina",
              "usuario": "ana", "alcance": "publico"})
    MC.MEMORY_DB = m.path
    res = MC.resolve_alias("de que color es nina", None, usuario="mauro")
    check("resolve_alias con entidad sin hechos devuelve facts vacío",
          res is not None and res.get("facts") == [], str((res or {}).get("facts")))


# ── #10: claim sin autor no rinde "You told me" ──────────────────────────────
def test_claim_without_author_is_neutral():
    m = HCMAMemorySQLite(_tmp())
    m.write("perra:nombre", "luna", source="chat:usuario", meta={"tipo": "claimed"})
    d = HR.resolve("como se llama mi perra", m, usuario="mauro")
    txt = HR.render_claimed(d, usuario="mauro")
    check("claim sin autor no rinde 'Me dijiste'", "You told me" not in txt, txt[:70])
    check("atribución neutra ('un usuario')", "a user" in txt, txt[:70])


# ── #11: write público sin usuario => autor centinela ~anon ────────────────
def test_anonymous_author():
    m = HCMAMemorySQLite(_tmp())
    mf = MonitorFacade(m)
    r = mf.request({"tipo": "escribir_hecho", "key": "publico:nota", "value": "x",
                  "alcance": "publico"})
    claim = r.get("claim") or {}
    author = (claim.get("meta") or {}).get("usuario")
    check("write público sin usuario => autor ~anon", author == "~anon", str(author))


# ── #1: gateway sin usuario (helper) ────────────────────────────────────────
def test_no_user_gateway():
    check("no_user_gateway fuerza usuario=''",
          LG.no_user_gateway({"usuario": "mauro", "x": 1}) == {"usuario": "", "x": 1})
    check("no_user_gateway con body vacío",
          LG.no_user_gateway(None) == {"usuario": ""})


if __name__ == "__main__":
    test_entity_rejects_u_namespace()
    test_tombstone_scope_and_search()
    test_denylist_by_owner()
    test_agent_cannot_read_private()
    test_agent_cannot_read_inventory()
    test_write_calculation_scope()
    test_skill_binding_rejects_private()
    test_proposed_write_rejects_u()
    test_other_public_alias_does_not_block_private()
    test_empty_entity_block()
    test_claim_without_author_is_neutral()
    test_anonymous_author()
    test_no_user_gateway()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
