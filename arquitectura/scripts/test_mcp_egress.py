#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_mcp_egress.py — daemon hcma-mcp-egress sin red real.

Cubre la lógica de DECISIÓN (fail-closed: deriva de hash_schema, server/tool no pineada, args
incompletas, intent inválido) y la ORQUESTACIÓN tools/call (initialize -> tools/call -> ledger)
inyectando un JSON-RPC falso. No se toca la red ni TLS.
Exit 0 = OK, 1 = FAIL.
"""
import hashlib
import json
import os
import sys
import tempfile

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import mcp_egress_daemon as MD  # noqa: E402
import mcp_catalog as MC  # noqa: E402  (para reusar hash_herramienta)

FAIL = []


def check(nombre, cond, detalle=""):
    print(("  ✅ " if cond else "  ❌ ") + nombre + (("  " + detalle) if detalle else ""))
    if not cond:
        FAIL.append(nombre)


SCHEMA = {"type": "object", "properties": {"q": {"type": "string"}}, "required": ["q"]}
HS = MC.hash_herramienta("search_docs", "busca docs", SCHEMA)


def _cfg():
    return MD._compilar_config({
        "servers": {"proveedor-docs": {"host": "mcp.example.com", "port": 443,
                                       "path": "/mcp", "auth": "bearer"}},
        "tools": {"proveedor-docs": {"search_docs": {"hash_schema": HS,
                                                     "input_schema": SCHEMA,
                                                     "descripcion": "busca docs", "riesgo": 1}}},
    })


def _intent(hs=HS, args=None):
    return {"schema": 1, "tipo": "mcp", "server_id": "proveedor-docs",
            "tool": "search_docs", "hash_schema": hs,
            "args": args if args is not None else {"q": "hola"}}


class _NoRed(Exception):
    pass


def _resolver_que_falla(host, port):
    raise _NoRed("no debería llegar a la red")


def test_config():
    check("config válida compila", MD._compilar_config({
        "servers": {"a": {"host": "mcp.a.com", "port": 443, "path": "/mcp", "auth": "none"}},
        "tools": {"a": {}}}) is not None)
    check("config con servers vacío compila (deploy limpio)", MD._compilar_config(
        {"servers": {}, "tools": {}}) is not None)
    for nombre, mal in [
        ("sin servers", {"tools": {}}),
        ("server_id inválido", {"servers": {"A:b": {"host": "x.com"}}, "tools": {}}),
        ("host inválido", {"servers": {"a": {"host": "x y.com"}}, "tools": {"a": {}}}),
        ("auth inválido", {"servers": {"a": {"host": "x.com", "auth": "basic"}}, "tools": {"a": {}}}),
        ("tool sin server", {"servers": {"a": {"host": "x.com"}}, "tools": {"b": {}}}),
        ("hash_schema inválido", {"servers": {"a": {"host": "x.com"}},
                                  "tools": {"a": {"t": {"hash_schema": "sha256:zz",
                                                         "input_schema": {}}}}}),
    ]:
        try:
            MD._compilar_config(mal)
            check("rechaza config inválida: %s" % nombre, False)
        except ValueError:
            check("rechaza config inválida: %s" % nombre, True)


def test_decision_no_red():
    cfg = _cfg()
    with tempfile.TemporaryDirectory() as d:
        audit = os.path.join(d, "audit.jsonl")
        # deriva de hash_schema => bloqueado SIN red
        r, _ = MD.atender({"v": 1, "op": "tools/call",
                           "intent": _intent(hs="sha256:" + "f" * 64)},
                          cfg=cfg, resolver=_resolver_que_falla, audit_path=audit)
        check("deriva hash_schema => bloqueado", r.get("ok") is False and r.get("stage") == "bloqueado")
        # tool no pineada => bloqueado
        r, _ = MD.atender({"v": 1, "op": "tools/call",
                           "intent": _intent(HS, {"q": "x"}) and dict(_intent(HS, {"q": "x"}), tool="otra")},
                          cfg=cfg, resolver=_resolver_que_falla, audit_path=audit)
        check("tool no pineada => bloqueado", r.get("ok") is False and r.get("stage") == "bloqueado")
        # server no pineado => bloqueado
        r, _ = MD.atender({"v": 1, "op": "tools/call",
                           "intent": dict(_intent(HS, {"q": "x"}), server_id="otro-server")},
                          cfg=cfg, resolver=_resolver_que_falla, audit_path=audit)
        check("server no pineado => bloqueado", r.get("ok") is False and r.get("stage") == "bloqueado")
        # args incompletas (falta required) => bloqueado SIN red
        r, _ = MD.atender({"v": 1, "op": "tools/call", "intent": _intent(HS, {})},
                          cfg=cfg, resolver=_resolver_que_falla, audit_path=audit)
        check("args incompletas => bloqueado", r.get("ok") is False and r.get("stage") == "bloqueado")
        # intent inválido => bloqueado
        r, _ = MD.atender({"v": 1, "op": "tools/call", "intent": {"schema": 1, "tipo": "mcp"}},
                          cfg=cfg, resolver=_resolver_que_falla, audit_path=audit)
        check("intent inválido => bloqueado", r.get("ok") is False)
        # op desconocida
        r, _ = MD.atender({"v": 1, "op": "nope"}, cfg=cfg, resolver=_resolver_que_falla, audit_path=audit)
        check("op desconocida => bloqueado", r.get("ok") is False)
        # auditoría registró los bloqueos (con arg_keys, sin valores)
        with open(audit, encoding="utf-8") as f:
            lineas = f.read().strip().splitlines()
        check("auditoría registró eventos", len(lineas) >= 6)
        deriva = json.loads([l for l in lineas if '"hash_schema"' in l and 'deriva' not in l][0])
        check("auditoría registra arg_keys (no valores)", deriva.get("arg_keys") == ["q"])


def test_tools_call_ok_y_ledger():
    cfg = _cfg()
    llamadas = []
    ledger = {}

    def fake_post(server, payload, session_id=None, resolver=None, ssl_context=None):
        llamadas.append((payload.get("method"), session_id))
        if payload.get("method") == "initialize":
            return 200, {"Mcp-Session-Id": "sess-1"}, b'{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26"}}'
        if payload.get("method") == "tools/call":
            return 200, {}, b'{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"ok"}]}}'
        return 500, {}, b'{}'

    def fake_ledger(intent, nonce, epoca, hash_accion):
        ledger["hash_accion"] = hash_accion
        ledger["nonce"] = nonce
        ledger["epoca"] = epoca

    orig_post, orig_ledger = MD._post_jsonrpc, MD._registrar_ledger
    MD._post_jsonrpc, MD._registrar_ledger = fake_post, fake_ledger
    try:
        with tempfile.TemporaryDirectory() as d:
            r, body = MD.atender({"v": 1, "op": "tools/call",
                                  "intent": _intent(HS, {"q": "hola"}),
                                  "nonce": "n1", "epoca": 3, "hash_accion": "ha1"},
                                 cfg=cfg, audit_path=os.path.join(d, "audit.jsonl"))
    finally:
        MD._post_jsonrpc, MD._registrar_ledger = orig_post, orig_ledger

    check("tools/call ok", r.get("ok") is True)
    check("flujo initialize -> tools/call", [c[0] for c in llamadas] == ["initialize", "tools/call"])
    check("session id capturado y reenviado", llamadas[1][1] == "sess-1")
    check("contenido devuelto", b"ok" in body)
    check("ledger registra hash_accion/nonce/epoca", ledger == {"hash_accion": "ha1", "nonce": "n1", "epoca": 3})


def test_parse_jsonrpc():
    ok, err = MD._jsonrpc_result(MD._parse_jsonrpc(b'{"jsonrpc":"2.0","id":1,"result":{"a":1}}'))
    check("parse json result", ok == {"a": 1} and err is None)
    # SSE
    ok, err = MD._jsonrpc_result(MD._parse_jsonrpc(b'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{"b":2}}\n\n'))
    check("parse SSE result", ok == {"b": 2})
    # error
    ok, err = MD._jsonrpc_result(MD._parse_jsonrpc(b'{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"x"}}'))
    check("parse jsonrpc error", ok is None and isinstance(err, dict))


if __name__ == "__main__":
    test_config()
    test_decision_no_red()
    test_tools_call_ok_y_ledger()
    test_parse_jsonrpc()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
