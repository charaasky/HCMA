#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_mcp_catalog.py — catálogo gobernado MCP (sin red): ciclo de vida + fail-closed + hash.

Exit 0 = OK, 1 = FAIL.
"""
import os
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import mcp_catalog as MC  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


SCHEMA = {"type": "object", "properties": {"q": {"type": "string"}}}


def new_catalog_fixture():
    m = HCMAMemorySQLite(":memory:")
    MC.discover_server(m, "proveedor-docs", session_id="op")
    MC.pin_server(m, "proveedor-docs", "humano")
    MC.register_tool(m, "proveedor-docs", "search_docs", SCHEMA, descripcion="busca docs", session_id="op")
    return m


def test_server_lifecycle():
    m = HCMAMemorySQLite(":memory:")
    MC.discover_server(m, "s1", session_id="op")
    check("server descubierto no pineado", not MC.is_server_pinned(m, "s1"))
    check("server revocado no pineado (fail-closed)", not MC.is_server_pinned(m, "no-existe"))
    check("pinear server ok", MC.pin_server(m, "s1", "humano") is True)
    check("server pineado", MC.is_server_pinned(m, "s1"))
    # transición ilegal: pineado -> descubierto
    check("transición ilegal server rechazada", MC._transition(
        m, MC._server_key("s1"), MC.SERVER_DISCOVERED, "humano", {}, "x", MC.S_TRANS) is False)
    check("revocar server ok", MC.revoke_server(m, "s1", "humano", "off") is True)
    check("server revocado no pineado", not MC.is_server_pinned(m, "s1"))


def test_tool_lifecycle_y_hash():
    m = new_catalog_fixture()
    check("tool descubierta no pineada", not MC.is_tool_pinned(m, "proveedor-docs", "search_docs"))
    check("tool inexistente no pineada (fail-closed)", not MC.is_tool_pinned(m, "proveedor-docs", "nope"))
    h1 = MC.hash_tool("search_docs", "busca docs", SCHEMA)
    h2 = MC.hash_tool("search_docs", "busca docs EDITADA", SCHEMA)
    check("la descripción entra al hash (vector de inyección)", h1 != h2)
    check("pinear tool ok", MC.pin_tool(m, "proveedor-docs", "search_docs", SCHEMA,
                                           descripcion="busca docs", autor_humano="humano") is True)
    check("tool pineada", MC.is_tool_pinned(m, "proveedor-docs", "search_docs"))
    val = MC._read(m, MC._tool_key("proveedor-docs", "search_docs"))
    check("hash_schema pineado = hash determinista", val["hash_schema"] == h1)
    check("deriva ok", MC.mark_drift(m, "proveedor-docs", "search_docs", motivo="hash difiere") is True)
    check("tool en deriva no pineada", not MC.is_tool_pinned(m, "proveedor-docs", "search_docs"))
    # re-pinear desde deriva
    check("re-pinear desde deriva ok", MC.pin_tool(m, "proveedor-docs", "search_docs", SCHEMA,
                                                      descripcion="busca docs", autor_humano="humano") is True)
    check("tool re-pineada", MC.is_tool_pinned(m, "proveedor-docs", "search_docs"))
    check("revocar tool ok", MC.revoke_tool(m, "proveedor-docs", "search_docs", "humano", "off") is True)
    check("tool revocada no pineada", not MC.is_tool_pinned(m, "proveedor-docs", "search_docs"))


def test_snapshot_only_pinned():
    m = new_catalog_fixture()
    # registrar una segunda tool SIN pinear
    MC.register_tool(m, "proveedor-docs", "secret_tool", SCHEMA, session_id="op")
    snap = MC.snapshot_pinned(m)
    check("snapshot: server pineado presente", "proveedor-docs" in snap["servers"])
    check("snapshot: tools vacías (nada pineado aún)", snap["tools"] == {})
    MC.pin_tool(m, "proveedor-docs", "search_docs", SCHEMA, descripcion="busca docs", autor_humano="humano")
    snap = MC.snapshot_pinned(m)
    check("snapshot: tool pineada presente", "search_docs" in snap["tools"].get("proveedor-docs", {}))
    check("snapshot: tool NO pineada ausente", "secret_tool" not in snap["tools"].get("proveedor-docs", {}))


def test_validaciones():
    m = HCMAMemorySQLite(":memory:")
    for bad_sid in ["Proveedor", "proveedor:443", "proveedor@x", ""]:
        try:
            MC.discover_server(m, bad_sid, session_id="op")
            check("rechaza server_id inválido %r" % bad_sid, False)
        except ValueError:
            check("rechaza server_id inválido %r" % bad_sid, True)
    MC.discover_server(m, "ok", session_id="op")
    try:
        MC.register_tool(m, "ok", "bad tool", SCHEMA, session_id="op")
        check("rechaza tool con espacio", False)
    except ValueError:
        check("rechaza tool con espacio", True)
    try:
        MC.register_tool(m, "ok", "t", SCHEMA, riesgo=9, session_id="op")
        check("rechaza riesgo 9", False)
    except ValueError:
        check("rechaza riesgo 9", True)
    try:
        MC.register_tool(m, "ok", "t", "no-dict", session_id="op")
        check("rechaza input_schema no-dict", False)
    except ValueError:
        check("rechaza input_schema no-dict", True)


INP = {"type": "object", "properties": {"q": {"type": "string"}}, "required": ["q"]}
OUT = {"type": "object", "properties": {"resultados": {"type": "array"}}}


def test_recipes():
    """M1 (dictamen Fable): receta de ingesta con outputSchema en el hash + ciclo de vida."""
    m = new_catalog_fixture()
    # hash de receta cubre outputSchema => cambio de salida => deriva
    h1 = MC.hash_recipe("search_docs", "busca", INP, OUT)
    h2 = MC.hash_recipe("search_docs", "busca", INP, {"type": "object"})
    check("hash_receta cubre outputSchema", h1 != h2)
    # registrar (descubierta) -> no pineada
    MC.register_recipe(m, "proveedor-docs", "search_docs", INP, OUT, {"q": "{{q}}"},
                        proyeccion={"resultados": "docs"},
                        plantilla_key="mcp:proveedor-docs:doc:{}", descripcion="busca", session_id="op")
    check("receta descubierta no pineada", not MC.is_recipe_pinned(m, "proveedor-docs", "search_docs"))
    check("receta inexistente no pineada (fail-closed)", not MC.is_recipe_pinned(m, "proveedor-docs", "nope"))
    # pinear
    check("pinear receta ok", MC.pin_recipe(m, "proveedor-docs", "search_docs", INP, OUT, {"q": "{{q}}"},
                                               proyeccion={"resultados": "docs"},
                                               plantilla_key="mcp:proveedor-docs:doc:{}",
                                               descripcion="busca", autor_humano="humano") is True)
    check("receta pineada", MC.is_recipe_pinned(m, "proveedor-docs", "search_docs"))
    val = MC._read(m, MC._recipe_key("proveedor-docs", "search_docs"))
    check("hash pineado = hash_receta", val["hash_schema"] == h1)
    # snapshot solo pineadas
    snap = MC.snapshot_recipes(m)
    check("snapshot receta pineada presente", "search_docs" in snap.get("proveedor-docs", {}))
    # deriva (output cambió) => no pineada
    check("deriva receta ok", MC.mark_recipe_drift(m, "proveedor-docs", "search_docs", motivo="output cambió") is True)
    check("receta en deriva no pineada", not MC.is_recipe_pinned(m, "proveedor-docs", "search_docs"))
    # re-pinear y revocar
    check("re-pinear receta ok", MC.pin_recipe(m, "proveedor-docs", "search_docs", INP, OUT, {"q": "{{q}}"},
                                                  descripcion="busca", autor_humano="humano") is True)
    check("revocar receta ok", MC.revoke_recipe(m, "proveedor-docs", "search_docs", "humano", "off") is True)
    check("receta revocada no pineada", not MC.is_recipe_pinned(m, "proveedor-docs", "search_docs"))


def test_recipe_validation():
    m = new_catalog_fixture()
    for name, kw in [
        ("ttl 0", {"ttl": 0}),
        ("args no-dict", {"args": "x"}),
        ("output_schema no-dict", {"output_schema": "x"}),
        ("tope negativo", {"topes": {"max_bytes": -1}}),
    ]:
        base = {"input_schema": INP, "output_schema": OUT, "args": {"q": "x"}}
        base.update(kw)
        try:
            MC.register_recipe(m, "proveedor-docs", "search_docs", **base, session_id="op")
            check("rechaza receta inválida: %s" % name, False)
        except ValueError:
            check("rechaza receta inválida: %s" % name, True)


if __name__ == "__main__":
    test_server_lifecycle()
    test_tool_lifecycle_y_hash()
    test_snapshot_only_pinned()
    test_validaciones()
    test_recipes()
    test_recipe_validation()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
