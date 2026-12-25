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
import mcp_catalog as MC  # noqa: E402  (para reusar hash_tool)

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


SCHEMA = {"type": "object", "properties": {"q": {"type": "string"}}, "required": ["q"]}
HS = MC.hash_tool("search_docs", "busca docs", SCHEMA)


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


def _failing_resolver(host, port):
    raise _NoRed("no debería llegar a la red")


OUT_SCHEMA = {"type": "object", "properties": {"resultados": {"type": "array"}}}
ARGS_R = {"q": "hola"}
HS_R = MC.hash_recipe("search_docs", "busca docs", SCHEMA, OUT_SCHEMA)


def _recipe_config():
    return MD._compilar_config({
        "servers": {"proveedor-docs": {"host": "mcp.example.com", "port": 443,
                                       "path": "/mcp", "auth": "bearer"}},
        "tools": {"proveedor-docs": {"search_docs": {"hash_schema": HS,
                                                     "input_schema": SCHEMA,
                                                     "descripcion": "busca docs", "riesgo": 1}}},
        "recetas": {"proveedor-docs": {"search_docs": {"hash_schema": HS_R,
                                                       "args": ARGS_R,
                                                       "input_schema": SCHEMA,
                                                       "output_schema": OUT_SCHEMA}}},
    })


def _recipe(hs=HS_R, args=None):
    return {"server_id": "proveedor-docs", "tool": "search_docs",
            "hash_schema": hs, "args": args if args is not None else ARGS_R}


def test_config():
    check("config válida compila", MD._compilar_config({
        "servers": {"a": {"host": "mcp.a.com", "port": 443, "path": "/mcp", "auth": "none"}},
        "tools": {"a": {}}}) is not None)
    check("config con servers vacío compila (deploy limpio)", MD._compilar_config(
        {"servers": {}, "tools": {}}) is not None)
    for name, mal in [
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
            check("rechaza config inválida: %s" % name, False)
        except ValueError:
            check("rechaza config inválida: %s" % name, True)


def test_decision_without_network():
    cfg = _cfg()
    with tempfile.TemporaryDirectory() as d:
        audit = os.path.join(d, "audit.jsonl")
        # deriva de hash_schema => bloqueado SIN red
        r, _ = MD.atender({"v": 1, "op": "tools/call",
                           "intent": _intent(hs="sha256:" + "f" * 64)},
                          cfg=cfg, resolver=_failing_resolver, audit_path=audit)
        check("deriva hash_schema => bloqueado", r.get("ok") is False and r.get("stage") == "bloqueado")
        # tool no pineada => bloqueado
        r, _ = MD.atender({"v": 1, "op": "tools/call",
                           "intent": _intent(HS, {"q": "x"}) and dict(_intent(HS, {"q": "x"}), tool="otra")},
                          cfg=cfg, resolver=_failing_resolver, audit_path=audit)
        check("tool no pineada => bloqueado", r.get("ok") is False and r.get("stage") == "bloqueado")
        # server no pineado => bloqueado
        r, _ = MD.atender({"v": 1, "op": "tools/call",
                           "intent": dict(_intent(HS, {"q": "x"}), server_id="otro-server")},
                          cfg=cfg, resolver=_failing_resolver, audit_path=audit)
        check("server no pineado => bloqueado", r.get("ok") is False and r.get("stage") == "bloqueado")
        # args incompletas (falta required) => bloqueado SIN red
        r, _ = MD.atender({"v": 1, "op": "tools/call", "intent": _intent(HS, {})},
                          cfg=cfg, resolver=_failing_resolver, audit_path=audit)
        check("args incompletas => bloqueado", r.get("ok") is False and r.get("stage") == "bloqueado")
        # intent inválido => bloqueado
        r, _ = MD.atender({"v": 1, "op": "tools/call", "intent": {"schema": 1, "tipo": "mcp"}},
                          cfg=cfg, resolver=_failing_resolver, audit_path=audit)
        check("intent inválido => bloqueado", r.get("ok") is False)
        # op desconocida
        r, _ = MD.atender({"v": 1, "op": "nope"}, cfg=cfg, resolver=_failing_resolver, audit_path=audit)
        check("op desconocida => bloqueado", r.get("ok") is False)
        # auditoría registró los bloqueos (con arg_keys, sin valores)
        with open(audit, encoding="utf-8") as f:
            lineas = f.read().strip().splitlines()
        check("auditoría registró eventos", len(lineas) >= 6)
        deriva = json.loads([l for l in lineas if '"hash_schema"' in l and 'deriva' not in l][0])
        check("auditoría registra arg_keys (no valores)", deriva.get("arg_keys") == ["q"])


def test_tools_call_ok_y_ledger():
    cfg = _cfg()
    calls = []
    ledger = {}

    def fake_post(server, payload, session_id=None, resolver=None, ssl_context=None, keys_dir=None):
        calls.append((payload.get("method"), session_id))
        if payload.get("method") == "initialize":
            return 200, {"Mcp-Session-Id": "sess-1"}, b'{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26"}}'
        if payload.get("method") == "tools/call":
            return 200, {}, b'{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"ok"}]}}'
        return 500, {}, b'{}'

    def fake_ledger(intent, nonce, epoch, action_hash):
        ledger["hash_accion"] = action_hash
        ledger["nonce"] = nonce
        ledger["epoca"] = epoch

    orig_post, orig_ledger = MD._post_jsonrpc, MD._register_ledger
    MD._post_jsonrpc, MD._register_ledger = fake_post, fake_ledger
    try:
        with tempfile.TemporaryDirectory() as d:
            r, body = MD.atender({"v": 1, "op": "tools/call",
                                  "intent": _intent(HS, {"q": "hola"}),
                                  "nonce": "n1", "epoca": 3, "hash_accion": "ha1"},
                                 cfg=cfg, audit_path=os.path.join(d, "audit.jsonl"))
    finally:
        MD._post_jsonrpc, MD._register_ledger = orig_post, orig_ledger

    check("tools/call ok", r.get("ok") is True)
    check("flujo initialize -> tools/call", [c[0] for c in calls] == ["initialize", "tools/call"])
    check("session id capturado y reenviado", calls[1][1] == "sess-1")
    check("contenido devuelto", b"ok" in body)
    check("ledger registra hash_accion/nonce/epoca", ledger == {"hash_accion": "ha1", "nonce": "n1", "epoca": 3})


def test_recipe_configuration():
    check("config con recetas válida compila", "recetas" in _recipe_config())
    for name, mal in [
        ("receta hash inválido", {"servers": {"a": {"host": "x.com"}}, "tools": {"a": {}},
                                   "recetas": {"a": {"t": {"hash_schema": "sha256:zz", "args": {}}}}}),
        ("receta args no-dict", {"servers": {"a": {"host": "x.com"}}, "tools": {"a": {}},
                                  "recetas": {"a": {"t": {"hash_schema": HS_R, "args": "x"}}}}),
        ("receta sin server", {"servers": {"a": {"host": "x.com"}}, "tools": {"a": {}},
                               "recetas": {"b": {"t": {"hash_schema": HS_R, "args": {}}}}}),
    ]:
        try:
            MD._compilar_config(mal)
            check("rechaza config receta inválida: %s" % name, False)
        except ValueError:
            check("rechaza config receta inválida: %s" % name, True)


def test_ingest_ok_y_ledger():
    cfg = _recipe_config()
    calls = []
    ledger = {}

    def fake_post(server, payload, session_id=None, resolver=None, ssl_context=None, keys_dir=None):
        calls.append(payload.get("method"))
        if payload.get("method") == "initialize":
            return 200, {"Mcp-Session-Id": "sess-1"}, b'{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"x"}}'
        if payload.get("method") == "tools/call":
            return 200, {}, b'{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"ok"}]}}'
        return 500, {}, b'{}'

    def fake_ledger(nonce, epoch, action_hash):
        ledger.update(nonce=nonce, epoca=epoch, hash_accion=action_hash)

    orig_post, orig_ledger = MD._post_jsonrpc, MD._register_ledger_ingest
    MD._post_jsonrpc, MD._register_ledger_ingest = fake_post, fake_ledger
    try:
        with tempfile.TemporaryDirectory() as d:
            r, _ = MD.atender({"v": 1, "op": "ingest", "recetas": [_recipe()],
                               "nonce": "n1", "epoca": 3, "hash_accion": "ha1"},
                              cfg=cfg, audit_path=os.path.join(d, "audit.jsonl"))
    finally:
        MD._post_jsonrpc, MD._register_ledger_ingest = orig_post, orig_ledger

    check("ingest ok", r.get("ok") is True)
    check("ingest flujo initialize->tools/call por receta", calls == ["initialize", "tools/call"])
    check("ingest devuelve snapshot content-addressed", r["resultados"][0]["sha256_result"]
          == hashlib.sha256(b'{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"ok"}]}}').hexdigest())
    check("ingest ledger tool_id implícito (hash_accion del manifiesto)",
          ledger == {"nonce": "n1", "epoca": 3, "hash_accion": "ha1"})


def test_ingest_drift_and_args_blocked():
    cfg = _recipe_config()
    with tempfile.TemporaryDirectory() as d:
        audit = os.path.join(d, "audit.jsonl")
        # deriva (hash distinto) => bloqueado SIN red
        r, _ = MD.atender({"v": 1, "op": "ingest", "recetas": [_recipe(hs="sha256:" + "f" * 64)]},
                          cfg=cfg, resolver=_failing_resolver, audit_path=audit)
        check("ingest deriva hash => bloqueado", r.get("ok") is False and r.get("stage") == "bloqueado")
        # args distintas al pineado => bloqueado
        r, _ = MD.atender({"v": 1, "op": "ingest", "recetas": [_recipe(args={"q": "OTRA"})]},
                          cfg=cfg, resolver=_failing_resolver, audit_path=audit)
        check("ingest args difieren => bloqueado", r.get("ok") is False and r.get("stage") == "bloqueado")
        # receta no pineada => bloqueado
        r, _ = MD.atender({"v": 1, "op": "ingest", "recetas": [_recipe() and dict(_recipe(), tool="otra")]},
                          cfg=cfg, resolver=_failing_resolver, audit_path=audit)
        check("ingest receta no pineada => bloqueado", r.get("ok") is False and r.get("stage") == "bloqueado")


def test_ledger_real_registra():
    """(regresión) el daemon escribe en el ledger REAL (register_if_configured), no en un nombre
    legado de la migración ES→EN. `registrar_si_configurado` no existía y su AttributeError se
    convertía en {'ok': False, 'stage': 'interno'} DESPUÉS de ejecutar el efecto (nonce ya
    consumido, sin registro en el ledger)."""
    import execution_ledger as LE
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "ejecucion.log")
        prev = os.environ.get("HCMA_EJECUCION_LEDGER")
        os.environ["HCMA_EJECUCION_LEDGER"] = path
        try:
            MD._register_ledger(_intent(), "n1", 3, "ha1")
            MD._register_ledger_ingest("n2", 4, "ha2")
        finally:
            if prev is None:
                os.environ.pop("HCMA_EJECUCION_LEDGER", None)
            else:
                os.environ["HCMA_EJECUCION_LEDGER"] = prev
        entries, integra = LE.ExecutionLedger(path).read()
        check("ledger REAL: 2 entradas y cadena íntegra",
              len(entries) == 2 and integra, (len(entries), integra))
        check("ledger REAL: tool_id mcp y mcp_ingesta",
              [e["tool_id"] for e in entries] == ["mcp", "mcp_ingesta"],
              [e["tool_id"] for e in entries])
        check("ledger REAL: nonces presentes",
              [e["nonce"] for e in entries] == ["n1", "n2"], [e["nonce"] for e in entries])


def test_parse_jsonrpc():
    ok, err = MD._jsonrpc_result(MD._parse_jsonrpc(b'{"jsonrpc":"2.0","id":1,"result":{"a":1}}'))
    check("parse json result", ok == {"a": 1} and err is None)
    # SSE
    ok, err = MD._jsonrpc_result(MD._parse_jsonrpc(b'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{"b":2}}\n\n'))
    check("parse SSE result", ok == {"b": 2})
    # error
    ok, err = MD._jsonrpc_result(MD._parse_jsonrpc(b'{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"x"}}'))
    check("parse jsonrpc error", ok is None and isinstance(err, dict))


def test_credencial_keyfile_confined():
    """(issue #224) _credencial solo acepta key_file dentro de keys_dir (bloquea ../ y symlinks)."""
    with tempfile.TemporaryDirectory() as d:
        keys_dir = os.path.join(d, "mcp-keys")
        os.makedirs(keys_dir)
        ok_key = os.path.join(keys_dir, "api.key")
        with open(ok_key, "w", encoding="utf-8") as f:
            f.write("SECRETO\n")

        k, kind = MD._credencial({"host": "mcp.example.com", "key_file": ok_key}, keys_dir=keys_dir)
        check("key_file dentro de keys_dir => credencial", k == "SECRETO" and kind == "custodia")

        outside = os.path.join(d, "fuera.key")
        with open(outside, "w", encoding="utf-8") as f:
            f.write("X\n")

        try:
            MD._credencial({"host": "h", "key_file": os.path.join(keys_dir, "..", "fuera.key")},
                           keys_dir=keys_dir)
            check("key_file ../ fuera de keys_dir => Blocked", False, "no lanzó")
        except MD.Blocked:
            check("key_file ../ fuera de keys_dir => Blocked", True)

        link = os.path.join(keys_dir, "link.key")
        os.symlink(outside, link)
        try:
            MD._credencial({"host": "h", "key_file": link}, keys_dir=keys_dir)
            check("key_file symlink fuera de keys_dir => Blocked", False, "no lanzó")
        except MD.Blocked:
            check("key_file symlink fuera de keys_dir => Blocked", True)

        try:
            MD._credencial({"host": "h", "key_file": keys_dir}, keys_dir=keys_dir)
            check("key_file == keys_dir => Blocked", False, "no lanzó")
        except MD.Blocked:
            check("key_file == keys_dir => Blocked", True)


if __name__ == "__main__":
    test_config()
    test_decision_without_network()
    test_tools_call_ok_y_ledger()
    test_recipe_configuration()
    test_ingest_ok_y_ledger()
    test_ingest_drift_and_args_blocked()
    test_ledger_real_registra()
    test_parse_jsonrpc()
    test_credencial_keyfile_confined()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
