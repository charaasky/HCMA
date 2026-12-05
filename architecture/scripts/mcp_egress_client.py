#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""mcp_egress_client.py — cliente del daemon hcma-mcp-egress (lo usa el monitor/dashboard).

Fail-closed: si el daemon no responde NO hay fallback directo. El intent MCP viaja en `meta`
(JSON, con sus args canónicas); el body de request queda b''. El contenido tools/call vuelve en
`body` (bytes). nonce/época/hash_accion viajan SEPARADOS del intent (como en proxy_client), para
que el daemon registre el egreso REAL en su ledger externo.
"""
import os
import socket
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)
import mcp_egress_proto as P  # noqa: E402

SOCK = os.environ.get("HCMA_MCP_EGRESS_SOCK", "/run/hcma-mcp-egress/mcp.sock")


class McpEgressError(Exception):
    def __init__(self, stage, msg):
        super().__init__(msg)
        self.stage = stage


def _connect(sock_path, timeout):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(sock_path)
    except OSError as e:
        s.close()
        raise McpEgressError("proxy_down", "hcma-mcp-egress inalcanzable (%s): %s" % (sock_path, e))
    return s


def _request(meta, body=b"", sock_path=None, timeout=60.0):
    s = _connect(sock_path or SOCK, 5.0)
    try:
        s.settimeout(float(timeout) + 15.0)
        P.send(s, meta, body, max_body=P.MAX_REQ_BODY)
        rmeta, rbody = P.receive(s, max_body=P.MAX_RESP_BODY)
    except (OSError, P.ProtoError) as e:
        raise McpEgressError("proxy_down", "canal con hcma-mcp-egress roto: %s: %s" % (type(e).__name__, e))
    finally:
        s.close()
    if not rmeta.get("ok"):
        raise McpEgressError(rmeta.get("stage") or "io", rmeta.get("error") or "error de egreso MCP")
    return rmeta, rbody


def ping(sock_path=None, timeout=3.0):
    """{ok, version, servers, tools} o {ok:False, error}. Nunca lanza."""
    try:
        s = _connect(sock_path or SOCK, timeout)
    except McpEgressError as e:
        return {"ok": False, "error": str(e)}
    try:
        P.send(s, {"v": 1, "op": "ping"})
        meta, _ = P.receive(s, max_body=P.MAX_RESP_BODY)
        return meta
    except (OSError, P.ProtoError) as e:
        return {"ok": False, "error": "%s: %s" % (type(e).__name__, e)}
    finally:
        s.close()


def request_mcp(intent, sock_path=None, timeout=60.0, nonce=None, epoca=None, hash_accion=None):
    """Envía un tools/call MCP ya decidido al daemon. Devuelve (meta, body bytes).

    El intent canónico (con args) viaja en meta; nonce/época/hash_accion SEPARADOS (el intent no
    admite campos extra). Lanza McpEgressError si el daemon bloquea o no está."""
    meta = {"v": 1, "op": "tools/call", "intent": intent}
    if nonce is not None:
        meta["nonce"] = nonce
    if epoca is not None:
        meta["epoca"] = epoca
    if hash_accion is not None:
        meta["hash_accion"] = hash_accion
    return _request(meta, b"", sock_path=sock_path, timeout=timeout)


def ingestar_mcp(recetas, sock_path=None, timeout=120.0, nonce=None, epoca=None, hash_accion=None):
    """Envía un MANIFIESTO de ingesta (lista de recetas pineadas) al daemon. Devuelve (meta, body).

    El manifiesto viaja en meta.recetas; nonce/época/hash_accion SEPARADOS. El daemon valida cada
    receta (hash_schema + args pineadas) y devuelve snapshots content-addressed."""
    meta = {"v": 1, "op": "ingest", "recetas": recetas}
    if nonce is not None:
        meta["nonce"] = nonce
    if epoca is not None:
        meta["epoca"] = epoca
    if hash_accion is not None:
        meta["hash_accion"] = hash_accion
    return _request(meta, b"", sock_path=sock_path, timeout=timeout)


def list_tools(sock_path=None, timeout=30.0):
    """Devuelve (meta {ok, tools}, body b''). Tools PINEADAS que el daemon conoce."""
    return _request({"v": 1, "op": "tools/list"}, b"", sock_path=sock_path, timeout=timeout)


def initialize(server_id, sock_path=None, timeout=30.0):
    """Test connection: initialize contra un server (sin tools/call). Devuelve (meta, body)."""
    return _request({"v": 1, "op": "initialize", "server_id": server_id}, b"",
                  sock_path=sock_path, timeout=timeout)


if __name__ == "__main__":
    import json
    print(json.dumps(ping(), ensure_ascii=False, default=str))
