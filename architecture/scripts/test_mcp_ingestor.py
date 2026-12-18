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

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import mcp_ingestor as MI  # noqa: E402
import mcp_catalog as MC  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _tmp():
    return HCMAMemorySQLite(os.path.join(tempfile.mkdtemp(), "hcma.db"))


FIXTURE_RECIPES = {"proveedor-docs": {"search_docs": {
    "args": {"q": "x"},
    "proyeccion": {"campo_lista": "structuredContent.resultados", "id_campo": "id",
                   "campos": ["nombre", "precio", "activo"]}}}}

RESULT = {"structuredContent": {"resultados": [
    {"id": "doc-1", "nombre": "Manual", "precio": 12.5, "activo": True}]}}


def _content(result=None):
    return [{"server_id": "proveedor-docs", "tool": "search_docs",
             "result": result if result is not None else RESULT}]


def test_proyeccion_basica():
    m = _tmp()
    r = MI.ingest(m, _content(), FIXTURE_RECIPES)
    check("ingesta ok + 1 registro", r["ok"] and r["escritos"] == 1)
    reg = m.current_raw("mcp:proveedor-docs:search_docs:doc-1")
    check("registro con proyección tipada", reg is not None and reg["value"] ==
          {"nombre": "Manual", "precio": 12.5, "activo": True})
    check("fuente observada", reg["fuente"] == "mcp:proveedor-docs:search_docs")
    check("verified=0/authority=0", reg["verified"] is False and reg["authority"] is False)
    check("derived_from apunta a snapshot", list(reg["derived_from"].keys())[0].startswith("mcp_obs:"))
    # snapshot content-addressed
    snaps = m.raw_keys("mcp_obs:")
    check("snapshot escrito", len(snaps) == 1)
    snap = m.current_raw(snaps[0])
    check("snapshot con payload_hash + n_bytes", "payload_hash" in snap["value"] and "n_bytes" in snap["value"])


def test_record_id_hash():
    m = _tmp()
    rec = copy.deepcopy(FIXTURE_RECIPES)
    rec["proveedor-docs"]["search_docs"]["proyeccion"] = {"campo_lista": "structuredContent.resultados",
                                                           "campos": ["nombre"]}  # sin id_campo
    MI.ingest(m, _content(), rec)
    keys = m.raw_keys("mcp:proveedor-docs:search_docs:")
    check("record_id = hash del registro (32 hex)", len(keys) == 1 and len(keys[0].rsplit(":", 1)[1]) == 32)


def test_rejects_structure():
    for name, content in [
        ("result no dict", _content("no-dict")),
        ("campo_lista no array", _content({"structuredContent": {"resultados": "no-array"}})),
        ("campo_lista ausente", _content({"structuredContent": {}})),
        ("registro no dict", [{"server_id": "proveedor-docs", "tool": "search_docs",
                               "result": {"structuredContent": {"resultados": ["x"]}}}]),
    ]:
        m = _tmp()
        try:
            MI.ingest(m, content, FIXTURE_RECIPES)
            check("rechaza estructura inválida: %s" % name, False)
        except ValueError:
            check("rechaza estructura inválida: %s" % name, True)


def test_rejects_types():
    malos = [
        ("precio NaN", {"structuredContent": {"resultados": [{"id": "a", "precio": float("nan")}]}}),
        ("campo anidado", {"structuredContent": {"resultados": [{"id": "a", "nombre": {"x": 1}}]}}),
        ("string larga", {"structuredContent": {"resultados": [{"id": "a", "nombre": "x" * 300}]}}),
        ("valor None", {"structuredContent": {"resultados": [{"id": "a", "nombre": None}]}}),
        ("id_campo inválido", {"structuredContent": {"resultados": [{"id": "doc con espacio", "nombre": "a"}]}}),
    ]
    for name, result in malos:
        m = _tmp()
        try:
            MI.ingest(m, _content(result), FIXTURE_RECIPES)
            check("rechaza tipo inválido: %s" % name, False)
        except ValueError:
            check("rechaza tipo inválido: %s" % name, True)


def test_no_partial_write():
    # Contrato: un registro inválido rechaza la corrida ENTERA, sin escritura parcial
    # (ni el snapshot, ni los registros ya procesados de la misma corrida).
    bad = {"structuredContent": {"resultados": [
        {"id": "doc-ok", "nombre": "Manual", "precio": 12.5, "activo": True},
        {"id": "doc-bad", "nombre": None},  # inválido: campo None
    ]}}
    m = _tmp()
    try:
        MI.ingest(m, _content(bad), FIXTURE_RECIPES)
        check("registro inválido => rechaza la corrida", False)
    except ValueError:
        check("registro inválido => rechaza la corrida", True)
    check("sin escritura parcial de registros", m.raw_keys("mcp:") == [])
    check("sin escritura parcial del snapshot", m.raw_keys("mcp_obs:") == [])

    # Mismo invariante con múltiples items: el primero válido no debe quedar escrito si el segundo falla.
    multi = [{"server_id": "proveedor-docs", "tool": "search_docs", "result": RESULT},
             {"server_id": "proveedor-docs", "tool": "search_docs",
              "result": {"structuredContent": {"resultados": [{"id": "doc-bad", "nombre": {"x": 1}}]}}}]
    m2 = _tmp()
    try:
        MI.ingest(m2, multi, FIXTURE_RECIPES)
        check("multi-item: 2do inválido => rechaza la corrida", False)
    except ValueError:
        check("multi-item: 2do inválido => rechaza la corrida", True)
    check("multi-item: sin escritura parcial",
          m2.raw_keys("mcp:") == [] and m2.raw_keys("mcp_obs:") == [])


def test_idempotencia():
    m = _tmp()
    MI.ingest(m, _content(), FIXTURE_RECIPES)
    MI.ingest(m, _content(), FIXTURE_RECIPES)  # re-ingesta idéntica
    n = m.conn.execute("SELECT COUNT(*) c FROM facts WHERE key LIKE 'mcp:%'").fetchone()["c"]
    check("re-ingesta idéntica => sin filas nuevas (M0 dedup)", n == 1)
    # contenido distinto => nueva versión (previa stale)
    MI.ingest(m, _content({"structuredContent": {"resultados": [{"id": "doc-1", "nombre": "Manual v2", "precio": 12.5, "activo": True}]}}), FIXTURE_RECIPES)
    n2 = m.conn.execute("SELECT COUNT(*) c FROM facts WHERE key='mcp:proveedor-docs:search_docs:doc-1' AND stale=0").fetchone()["c"]
    check("contenido distinto => solo la última vigente", n2 == 1)


def test_cascading_revocation():
    m = _tmp()
    MI.ingest(m, _content(), FIXTURE_RECIPES)
    MC.discover_server(m, "proveedor-docs", session_id="op")
    MC.pin_server(m, "proveedor-docs", "humano")
    ok = MC.revoke_server(m, "proveedor-docs", "humano", "off")
    check("revocar server ok", ok is True)
    reg = m.current_raw("mcp:proveedor-docs:search_docs:doc-1")
    check("registro stale tras revocar server", reg["stale"] is True)
    snaps = m.raw_keys("mcp_obs:")
    check("snapshot stale tras revocar server", all(m.current_raw(k)["stale"] is True for k in snaps))


if __name__ == "__main__":
    test_proyeccion_basica()
    test_record_id_hash()
    test_rejects_structure()
    test_rejects_types()
    test_no_partial_write()
    test_idempotencia()
    test_cascading_revocation()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
