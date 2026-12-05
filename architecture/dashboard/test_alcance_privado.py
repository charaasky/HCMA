#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_alcance_privado.py — tilde "información pública": alcance privado/público por usuario.

Tests CANARIO (dictamen Fable): un hecho privado de A consultado por B, probado POR CADA VÍA de
lectura (buscar, search_claimed, resolve/gate, alias + bloque de entidad, render). Además: el
extractor no puede escribir `u:*`, el writeback separa turnos por alcance, la marca `publico` no
viaja al proveedor, y la atribución es correcta. Exit 0 = OK, 1 = FAIL.
"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
for p in (HERE, SCRIPTS):
    if p not in sys.path:
        sys.path.insert(0, p)

DB = os.path.join(tempfile.mkdtemp(), "hcma.db")
os.environ["HCMA_DASH_MEMORY_DB"] = DB

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import sqlite_memory as SM  # noqa: E402
from monitor_facade import MonitorFacade  # noqa: E402
import hcma_recall as HR  # noqa: E402
import memory_context as MC  # noqa: E402
import writeback_queue as WB  # noqa: E402

FAIL = []


def check(nombre, cond, detalle=""):
    print(("  ✅ " if cond else "  ❌ ") + nombre + (("  " + str(detalle)) if detalle else ""))
    if not cond:
        FAIL.append(nombre)


m = HCMAMemorySQLite(DB)
mf = MonitorFacade(m)


def hecho(key, value, usuario, alcance):
    return mf.request({"tipo": "escribir_hecho", "key": key, "value": value,
                     "usuario": usuario, "alcance": alcance})


def test_escritura():
    r = hecho("perra:color", "negra", "mauro", "privado")
    check("privado se guarda bajo u:mauro:", r.get("ok") and r.get("key") == "u:mauro:perra:color", str(r.get("key")))
    r = hecho("perra:color", "marrón", "ana", "privado")
    check("misma key privada de otro usuario no colisiona", r.get("ok") and r.get("key") == "u:ana:perra:color")
    r = hecho("oficina:horario", "abre a las 9", "mauro", "publico")
    check("público se guarda sin prefijo", r.get("ok") and r.get("key") == "oficina:horario")
    r = hecho("u:ana:perra:color", "blanca", "mauro", "publico")
    check("namespace u: reservado (no se escribe a mano)", r.get("ok") is False, r.get("detalle", "")[:60])
    r = hecho("U:ana:perra:color", "blanca", "mauro", "privado")
    check("namespace u: reservado (case-insensitive)", r.get("ok") is False)
    r = mf.request({"tipo": "escribir_hecho", "key": "x:y", "value": "z", "alcance": "privado"})
    check("privado sin usuario autenticado => rechazado (fail-closed)", r.get("ok") is False)
    r = hecho("x:y", "z", "mauro", "secreto")
    check("alcance inválido => rechazado", r.get("ok") is False)


def test_lectura_store():
    vis = lambda u: {f["key"] for f in m.search_claimed("perra color", top_k=20, usuario=u)}
    check("canario search_claimed: mauro ve SOLO su privado", vis("mauro") == {"u:mauro:perra:color"}, str(vis("mauro")))
    check("canario search_claimed: ana ve SOLO su privado", vis("ana") == {"u:ana:perra:color"}, str(vis("ana")))
    check("canario search_claimed: sin usuario no ve privados", vis(None) == set(), str(vis(None)))
    # verified privado (promovido) — canario buscar
    v = m.conn.execute("SELECT version FROM facts WHERE key='u:mauro:perra:color'").fetchone()[0]
    m.promote_claim("u:mauro:perra:color", v, "mauro")
    vb = lambda u: {f["key"] for f in m.search("perra color", top_k=20, usuario=u)}
    check("canario buscar (verified): mauro ve su privado verificado", "u:mauro:perra:color" in vb("mauro"))
    check("canario buscar (verified): ana NO lo ve", "u:mauro:perra:color" not in vb("ana"), str(vb("ana")))
    check("canario buscar (verified): sin usuario NO lo ve", "u:mauro:perra:color" not in vb(None))


def test_gate_y_atribucion():
    d = HR.resolve("de que color es mi perra", m, usuario="mauro")
    keys = [f["key"] for f in d.get("hechos", [])]
    check("gate: mauro recupera su perra (prefijo no baja la cobertura)", keys == ["u:mauro:perra:color"], "%s %s" % (d.get("tipo"), keys))
    check("gate: RECALL_PURO con key privada", d.get("tipo") == "RECALL_PURO", d.get("tipo"))
    check("render verified sin prefijo", "u:mauro" not in HR.render_recall(d) and "perra:color" in HR.render_recall(d))
    d = HR.resolve("de que color es mi perra", m, usuario="ana")
    check("gate: ana recupera la SUYA, nunca la de mauro", [f["key"] for f in d.get("hechos", [])] == ["u:ana:perra:color"])
    txt = HR.render_claimed(d, usuario="ana")
    check("render claim propio: 'Me dijiste'", txt.startswith("You told me") and "u:ana" not in txt, txt[:60])
    # público de mauro consultado por ana => atribuido
    d = HR.resolve("horario oficina", m, usuario="ana")
    txt = HR.render_claimed(d, usuario="ana")
    check("público de otro: 'Según mauro'", "According to mauro" in txt and "You told me" not in txt, txt[:70])
    d = HR.resolve("horario oficina", m, usuario="mauro")
    check("público propio: 'Me dijiste'", HR.render_claimed(d, usuario="mauro").startswith("You told me"))


def test_alias_y_entidad():
    # `perra:apodo = guiya` tiene forma de alias => arista PRIVADA u:mauro:alias:guiya -> perra
    r2 = mf.request({"tipo": "escribir_hecho", "key": "perra:apodo", "value": "guiya",
                   "usuario": "mauro", "alcance": "privado"})
    ok_alias = m.alias_target("guiya", usuario="mauro")
    check("alias privado resuelve para su dueño", ok_alias is not None and ok_alias[0] == "perra", str(ok_alias))
    check("la arista vive bajo u:mauro:alias:", m.current_raw("u:mauro:alias:guiya") is not None)
    check("canario alias: ana NO resuelve el alias privado de mauro", m.alias_target("guiya", usuario="ana") is None)
    check("canario alias: sin usuario NO lo resuelve", m.alias_target("guiya") is None)
    res = MC.resolve_alias("de que color es mi guiya", None, usuario="mauro")
    keys = [f["key"] for f in (res or {}).get("facts", [])]
    check("bloque de entidad: mauro ve su perra privada (verified)", "u:mauro:perra:color" in keys, str(keys))
    check("canario bloque de entidad: ana no resuelve 'guiya'",
          MC.resolve_alias("de que color es mi guiya", None, usuario="ana") is None)
    fe = {f["key"] for f in m.facts_entidad("perra", usuario="ana")}
    check("canario facts_entidad: ana nunca ve u:mauro:*", not any(k.startswith("u:mauro:") for k in fe), str(fe))
    blk = MC.entity_block(res)
    check("bloque inyectado sin prefijo de dueño", "u:mauro" not in blk, blk[:80])


def test_writeback_por_alcance():
    msgs = [{"role": "user", "content": "mi perra es negra", "publico": False},
            {"role": "assistant", "content": "ok"},
            {"role": "user", "content": "la oficina abre a las 9", "publico": True},
            {"role": "user", "content": "sin marca"}]
    g = WB.grupos_por_alcance(msgs)
    check("writeback: turno privado solo en pasada privada",
          [x["content"] for x in g["privado"]] == ["mi perra es negra", "sin marca"], str(g["privado"]))
    check("writeback: pasada pública ve SOLO turnos públicos",
          [x["content"] for x in g["publico"]] == ["la oficina abre a las 9"], str(g["publico"]))
    check("writeback: 'publico' truthy no-bool => privado",
          WB.grupos_por_alcance([{"role": "user", "content": "x", "publico": "yes"}])["publico"] == [])
    check("writeback: la marca no viaja al extractor",
          all(set(x) == {"role", "content"} for x in g["privado"] + g["publico"]))


if __name__ == "__main__":
    test_escritura()
    test_lectura_store()
    test_gate_y_atribucion()
    test_alias_y_entidad()
    test_writeback_por_alcance()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
