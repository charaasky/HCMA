#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_mcp_ingestor.py — M3: proyección + dos capas + idempotencia + cascada de revocación.

Exit 0 = OK, 1 = FAIL.
"""
import copy
import os
import sys
import tempfile

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from memoria_sqlite import HCMAMemoriaSQLite  # noqa: E402
import mcp_ingestor as MI  # noqa: E402
import mcp_catalog as MC  # noqa: E402

FAIL = []


def check(nombre, cond, detalle=""):
    print(("  ✅ " if cond else "  ❌ ") + nombre + (("  " + detalle) if detalle else ""))
    if not cond:
        FAIL.append(nombre)


def _tmp():
    return HCMAMemoriaSQLite(os.path.join(tempfile.mkdtemp(), "hcma.db"))


RECETAS = {"proveedor-docs": {"search_docs": {
    "args": {"q": "x"},
    "proyeccion": {"campo_lista": "structuredContent.resultados", "id_campo": "id",
                   "campos": ["nombre", "precio", "activo"]}}}}

RESULT = {"structuredContent": {"resultados": [
    {"id": "doc-1", "nombre": "Manual", "precio": 12.5, "activo": True}]}}


def _contenido(result=None):
    return [{"server_id": "proveedor-docs", "tool": "search_docs",
             "result": result if result is not None else RESULT}]


def test_proyeccion_basica():
    m = _tmp()
    r = MI.ingestar(m, _contenido(), RECETAS)
    check("ingesta ok + 1 registro", r["ok"] and r["escritos"] == 1)
    reg = m.current_raw("mcp:proveedor-docs:search_docs:doc-1")
    check("registro con proyección tipada", reg is not None and reg["value"] ==
          {"nombre": "Manual", "precio": 12.5, "activo": True})
    check("fuente observada", reg["fuente"] == "mcp:proveedor-docs:search_docs")
    check("verified=0/authority=0", reg["verified"] is False and reg["authority"] is False)
    check("derived_from apunta a snapshot", list(reg["derived_from"].keys())[0].startswith("mcp_obs:"))
    # snapshot content-addressed
    snaps = m.keys_crudas("mcp_obs:")
    check("snapshot escrito", len(snaps) == 1)
    snap = m.current_raw(snaps[0])
    check("snapshot con payload_hash + n_bytes", "payload_hash" in snap["value"] and "n_bytes" in snap["value"])


def test_record_id_hash():
    m = _tmp()
    rec = copy.deepcopy(RECETAS)
    rec["proveedor-docs"]["search_docs"]["proyeccion"] = {"campo_lista": "structuredContent.resultados",
                                                           "campos": ["nombre"]}  # sin id_campo
    MI.ingestar(m, _contenido(), rec)
    keys = m.keys_crudas("mcp:proveedor-docs:search_docs:")
    check("record_id = hash del registro (32 hex)", len(keys) == 1 and len(keys[0].rsplit(":", 1)[1]) == 32)


def test_rechaza_estructura():
    for nombre, contenido in [
        ("result no dict", _contenido("no-dict")),
        ("campo_lista no array", _contenido({"structuredContent": {"resultados": "no-array"}})),
        ("campo_lista ausente", _contenido({"structuredContent": {}})),
        ("registro no dict", [{"server_id": "proveedor-docs", "tool": "search_docs",
                               "result": {"structuredContent": {"resultados": ["x"]}}}]),
    ]:
        m = _tmp()
        try:
            MI.ingestar(m, contenido, RECETAS)
            check("rechaza estructura inválida: %s" % nombre, False)
        except ValueError:
            check("rechaza estructura inválida: %s" % nombre, True)


def test_rechaza_tipos():
    malos = [
        ("precio NaN", {"structuredContent": {"resultados": [{"id": "a", "precio": float("nan")}]}}),
        ("campo anidado", {"structuredContent": {"resultados": [{"id": "a", "nombre": {"x": 1}}]}}),
        ("string larga", {"structuredContent": {"resultados": [{"id": "a", "nombre": "x" * 300}]}}),
        ("valor None", {"structuredContent": {"resultados": [{"id": "a", "nombre": None}]}}),
        ("id_campo inválido", {"structuredContent": {"resultados": [{"id": "doc con espacio", "nombre": "a"}]}}),
    ]
    for nombre, result in malos:
        m = _tmp()
        try:
            MI.ingestar(m, _contenido(result), RECETAS)
            check("rechaza tipo inválido: %s" % nombre, False)
        except ValueError:
            check("rechaza tipo inválido: %s" % nombre, True)


def test_idempotencia():
    m = _tmp()
    MI.ingestar(m, _contenido(), RECETAS)
    MI.ingestar(m, _contenido(), RECETAS)  # re-ingesta idéntica
    n = m.conn.execute("SELECT COUNT(*) c FROM facts WHERE key LIKE 'mcp:%'").fetchone()["c"]
    check("re-ingesta idéntica => sin filas nuevas (M0 dedup)", n == 1)
    # contenido distinto => nueva versión (previa stale)
    MI.ingestar(m, _contenido({"structuredContent": {"resultados": [{"id": "doc-1", "nombre": "Manual v2", "precio": 12.5, "activo": True}]}}), RECETAS)
    n2 = m.conn.execute("SELECT COUNT(*) c FROM facts WHERE key='mcp:proveedor-docs:search_docs:doc-1' AND stale=0").fetchone()["c"]
    check("contenido distinto => solo la última vigente", n2 == 1)


def test_revocacion_cascada():
    m = _tmp()
    MI.ingestar(m, _contenido(), RECETAS)
    MC.descubrir_server(m, "proveedor-docs", session_id="op")
    MC.pinear_server(m, "proveedor-docs", "humano")
    ok = MC.revocar_server(m, "proveedor-docs", "humano", "off")
    check("revocar server ok", ok is True)
    reg = m.current_raw("mcp:proveedor-docs:search_docs:doc-1")
    check("registro stale tras revocar server", reg["stale"] is True)
    snaps = m.keys_crudas("mcp_obs:")
    check("snapshot stale tras revocar server", all(m.current_raw(k)["stale"] is True for k in snaps))


if __name__ == "__main__":
    test_proyeccion_basica()
    test_record_id_hash()
    test_rechaza_estructura()
    test_rechaza_tipos()
    test_idempotencia()
    test_revocacion_cascada()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
