#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Tests for canonical intents and governed HTTP/MCP connectors.

Covers execution by reconstruction: every field is executable, unknown fields are
rejected, and the agent cannot lower the risk.
Run with: python3 architecture/scripts/test_canonical_intent.py
Exit 0 = all checks passed, 1 = failure.
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import canonical_intent as IC  # noqa: E402
import connectors as CNX  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + detail) if detail else ""))
    if not cond:
        FAIL.append(name)


HTTP_OK = {
    "schema": 1, "tipo": "http", "metodo": "GET", "scheme": "https",
    "host": "api.example.com", "puerto": 443, "path": "/v1/data",
    "query": [{"clave": "q", "valor": "texto", "tipo": "string", "max_len": 256}],
}
MCP_OK = {
    "schema": 1, "tipo": "mcp", "server_id": "proveedor-docs",
    "tool": "search_docs", "hash_schema": "sha256:" + "0" * 64,
    "args": {"q": "hola"},
}


def test_http_valid():
    r = IC.validate_http(HTTP_OK)
    check("valid HTTP normalizes host to lowercase", r["host"] == "api.example.com")
    check("valid HTTP preserves typed query", len(r["query"]) == 1 and r["query"][0]["tipo"] == "string")


def test_rejects_field_descriptive():
    mal = dict(HTTP_OK, resumen="solo consulta")
    try:
        IC.validate_http(mal)
        check("rejects descriptive field", False)
    except IC.InvalidIntentError:
        check("rejects descriptive field", True)


def test_rejects_url_destination():
    mal = {"schema": 1, "tipo": "http", "metodo": "GET", "scheme": "https",
           "url": "https://x.com/", "destino": "x.com"}
    try:
        IC.validate_http(mal)
        check("rejects url/destino (two sources of truth)", False)
    except IC.InvalidIntentError:
        check("rejects url/destino (two sources of truth)", True)


def test_rejects_post_and_plain_http():
    for mal in [
        dict(HTTP_OK, metodo="POST"),
        dict(HTTP_OK, scheme="http"),
        dict(HTTP_OK, puerto=80),
    ]:
        try:
            IC.validate_http(mal)
            check(f"rejects invalid method/scheme/port: {mal.get('metodo', mal.get('scheme', mal.get('puerto')))}", False)
        except IC.InvalidIntentError:
            check(f"rejects invalid method/scheme/port: {mal.get('metodo', mal.get('scheme', mal.get('puerto')))}", True)


def test_rejects_host_invalid():
    for host in ["x.com/evil", "user:pass@x.com", "x y.com"]:
        try:
            IC.validate_http(dict(HTTP_OK, host=host))
            check(f"rejects invalid host {host!r}", False)
        except IC.InvalidIntentError:
            check(f"rejects invalid host {host!r}", True)


def test_canon_determinista():
    c1 = IC.canon_intent(HTTP_OK)
    c2 = IC.canon_intent(HTTP_OK)
    check("deterministic canon_intent", c1 == c2)


def test_http_connector_does_not_access_network():
    r = CNX.connector_http(HTTP_OK)
    check("HTTP connector succeeds without executing", r["ok"] is True and "http" in r["herramienta"])
    # bloquea intent inválido (campo descriptivo)
    r2 = CNX.connector_http(dict(HTTP_OK, resumen="x"))
    check("HTTP connector blocks invalid intent", r2["ok"] is False)


def test_risk_cannot_be_lowered():
    # el agente declara riesgo 0, pero el conector http tiene piso 1 => efectivo 1
    eff = CNX.effective_risk("http", HTTP_OK, declared_risk=0)
    check("declared risk cannot lower HTTP risk (effective=1)", eff == 1)
    # mcp igual
    eff2 = CNX.effective_risk("mcp", MCP_OK, declared_risk=0)
    check("declared risk cannot lower MCP risk (effective=1)", eff2 == 1)
    # unknown connector => default-deny (2)
    eff3 = CNX.effective_risk("herramienta_inexistente", {})
    check("unknown connector => default-deny (2)", eff3 == 2)


def test_strict_path_and_key():
    """(hallazgo 9) el path no admite '?','#',espacios ni dot-segments; la clave no inyecta '&'/'='."""
    for path in ["/v1/x?injected=1", "/v1/x#frag", "/v1/x y", "/v1/../etc", "/v1/./x"]:
        try:
            IC.validate_http(dict(HTTP_OK, path=path))
            check(f"path rejected: {path!r}", False)
        except IC.InvalidIntentError:
            check(f"path rejected: {path!r}", True)
    for key in ["a=1&b", "a b", "a?x", "a#frag"]:
        try:
            IC.validate_http(dict(HTTP_OK, query=[{"clave": key, "valor": "1",
                                                   "tipo": "string", "max_len": 256}]))
            check(f"key rejected: {key!r}", False)
        except IC.InvalidIntentError:
            check(f"key rejected: {key!r}", True)
    # path/clave legítimos siguen pasando
    check("valid path and key accepted", IC.validate_http(HTTP_OK)["path"] == "/v1/data")


def test_valid_mcp_and_rejection():
    r = IC.validate_mcp(MCP_OK)
    check("valid MCP normalizes", r["server_id"] == "proveedor-docs")
    # args no-dict => rechazo
    try:
        IC.validate_mcp(dict(MCP_OK, args="resumen"))
        check("MCP rejects non-dict args", False)
    except IC.InvalidIntentError:
        check("MCP rejects non-dict args", True)
    # hash_schema sin prefijo => rechazo
    try:
        IC.validate_mcp(dict(MCP_OK, hash_schema="0" * 64))
        check("MCP rejects hash_schema without sha256:", False)
    except IC.InvalidIntentError:
        check("MCP rejects hash_schema without sha256:", True)


def test_mcp_endurecido():
    """(Fable M0) server_id/tool/hash_schema con allowlist POSITIVA (no denylist)."""
    # casos que DEBEN rechazarse
    malos = [
        dict(MCP_OK, server_id="Proveedor-Docs"),       # mayúsculas
        dict(MCP_OK, server_id="proveedor:8080"),       # metadato de red
        dict(MCP_OK, server_id="proveedor@host"),       # userinfo
        dict(MCP_OK, server_id="proveedor docs"),       # espacio
        dict(MCP_OK, server_id=""),                     # vacío
        dict(MCP_OK, server_id="x" * 65),               # excede longitud
        dict(MCP_OK, tool="search docs"),               # espacio
        dict(MCP_OK, tool="search/docs"),               # '/' metadato
        dict(MCP_OK, tool=""),                          # vacío
        dict(MCP_OK, hash_schema="sha256:" + "g" * 64), # hex inválido
        dict(MCP_OK, hash_schema="sha256:" + "a" * 63), # largo incorrecto
        dict(MCP_OK, hash_schema="sha256:" + "A" * 64), # mayúsculas en hex
        dict(MCP_OK, hash_schema="0" * 64),             # sin prefijo
    ]
    for mal in malos:
        try:
            IC.validate_mcp(mal)
            check(f"hardened MCP rejects {mal.get('server_id', mal.get('tool', mal.get('hash_schema')))!r}", False)
        except IC.InvalidIntentError:
            check(f"hardened MCP rejects {mal.get('server_id', mal.get('tool', mal.get('hash_schema')))!r}", True)
    # el legítimo sigue pasando
    r = IC.validate_mcp(MCP_OK)
    check("hardened MCP still accepts valid input", r["hash_schema"] == MCP_OK["hash_schema"])


if __name__ == "__main__":
    test_http_valid()
    test_rejects_field_descriptive()
    test_rejects_url_destination()
    test_rejects_post_and_plain_http()
    test_rejects_host_invalid()
    test_canon_determinista()
    test_http_connector_does_not_access_network()
    test_risk_cannot_be_lowered()
    test_valid_mcp_and_rejection()
    test_strict_path_and_key()
    test_mcp_endurecido()
    print("\nRESULT: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
