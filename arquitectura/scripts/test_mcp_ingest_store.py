#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_mcp_ingest_store.py — M0 (dictamen Fable): cierre de 3 huecos del store para ingesta MCP.

1) Trigger `fuente LIKE 'mcp:%'` (defense in depth): un hecho MCP jamás verified/authority.
2) `write()` rama mcp: dedup por contenido + stale + tier 'observed' (no duplica re-ingesta).
3) `buscar_claimed` con allowlist `fuente LIKE 'chat:%'`: un hecho MCP 0/0 NO aparece como claim
   del usuario.

Exit 0 = OK, 1 = FAIL.
"""
import os
import sqlite3
import sys
import tempfile

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from memoria_sqlite import HCMAMemoriaSQLite, _enc  # noqa: E402

FAIL = []


def check(nombre, cond, detalle=""):
    print(("  ✅ " if cond else "  ❌ ") + nombre + (("  " + detalle) if detalle else ""))
    if not cond:
        FAIL.append(nombre)


def _tmp():
    return os.path.join(tempfile.mkdtemp(), "hcma.db")


def test_trigger_mcp_no_verified():
    m = HCMAMemoriaSQLite(_tmp())
    # INSERT directo con verified=1/authority=1 y fuente mcp:* => el trigger aborta
    v = m.conn.execute("SELECT COALESCE(MAX(version),0)+1 FROM facts").fetchone()[0]
    try:
        m.conn.execute(
            "INSERT INTO facts(version,key,value,unit,verified,authority,stale,fuente,meta,derived_from) "
            "VALUES(?,?,?,?,1,1,0,?,?,?)",
            (v, "mcp_direct", _enc({"x": 1}), "", "mcp:p:t", "{}", "{}"))
        m.conn.commit()
        check("trigger bloquea INSERT mcp verified", False)
    except sqlite3.IntegrityError as e:
        m.conn.rollback()
        check("trigger bloquea INSERT mcp verified", "mcp fact must stay observed" in str(e))
    # UPDATE a verified=1 sobre un hecho mcp existente (0/0) => el trigger aborta
    ver = m.write("mcp:p:t:rec", {"x": 1}, fuente="mcp:p:t")
    try:
        m.conn.execute("UPDATE facts SET verified=1, authority=1 WHERE version=?", (ver,))
        m.conn.commit()
        check("trigger bloquea UPDATE mcp -> verified", False)
    except sqlite3.IntegrityError as e:
        m.conn.rollback()
        check("trigger bloquea UPDATE mcp -> verified", "mcp fact cannot become verified" in str(e))
    m.close()


def test_write_mcp_forces_observed():
    m = HCMAMemoriaSQLite(_tmp())
    # write con verified=True pero fuente mcp:* => la rama mcp fuerza 0/0 (tier observed)
    v = m.write("mcp:p:t:rec", {"x": 1}, fuente="mcp:p:t", verified=True)
    f = m.current_raw("mcp:p:t:rec")
    check("fuente mcp queda verified=0", f["verified"] is False and f["authority"] is False)
    check("fuente mcp queda tier observed", (f.get("meta") or {}).get("tipo") == "observed")
    check("fuente mcp NO es canónico (current=None)", m.current("mcp:p:t:rec") is None)
    m.close()


def test_mcp_idempotente_y_versionado():
    m = HCMAMemoriaSQLite(_tmp())
    v1 = m.write("mcp:p:t:rec", {"q": "a"}, fuente="mcp:p:t")
    v2 = m.write("mcp:p:t:rec", {"q": "a"}, fuente="mcp:p:t")
    check("re-ingesta idéntica NO crea fila (misma versión)", v1 == v2)
    n = m.conn.execute("SELECT COUNT(*) c FROM facts WHERE key='mcp:p:t:rec'").fetchone()["c"]
    check("re-ingesta idéntica => 1 sola fila", n == 1)
    v3 = m.write("mcp:p:t:rec", {"q": "b"}, fuente="mcp:p:t")
    check("contenido distinto => versión nueva", v3 > v1)
    check("la versión previa queda stale", m.get_version("mcp:p:t:rec", v1)["stale"] is True)
    n2 = m.conn.execute("SELECT COUNT(*) c FROM facts WHERE key='mcp:p:t:rec' AND stale=0").fetchone()["c"]
    check("solo la última está vigente (stale=0)", n2 == 1)
    m.close()


def test_buscar_claimed_excluye_mcp():
    m = HCMAMemoriaSQLite(_tmp())
    # un hecho MCP 0/0 con término distintivo
    m.write("mcp:p:t:rec", "zafiro_mcp_valor", fuente="mcp:p:t")
    # un claim del chat con término distintivo
    m.write("color_gema", "zafiro_chat_valor", fuente="chat:usuario")
    res = m.buscar_claimed("zafiro")
    keys = [r["key"] for r in res]
    check("buscar_claimed devuelve el claim del chat", "color_gema" in keys)
    check("buscar_claimed NO devuelve el hecho MCP", "mcp:p:t:rec" not in keys, str(keys))
    m.close()


def test_promover_claim_rechaza_mcp():
    m = HCMAMemoriaSQLite(_tmp())
    v = m.write("mcp:p:t:rec", {"q": "a"}, fuente="mcp:p:t")
    try:
        m.promover_claim("mcp:p:t:rec", v, "humano")
        check("promover_claim rechaza hecho mcp", False)
    except ValueError as e:
        check("promover_claim rechaza hecho mcp", "fuente chat:*" in str(e))
    m.close()


if __name__ == "__main__":
    test_trigger_mcp_no_verified()
    test_write_mcp_forces_observed()
    test_mcp_idempotente_y_versionado()
    test_buscar_claimed_excluye_mcp()
    test_promover_claim_rechaza_mcp()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
