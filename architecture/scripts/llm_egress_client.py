#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""llm_egress_client.py — cliente del daemon hcma-llm-egress (lo usa el gateway del dashboard).

Fail-closed: si el daemon no responde NO hay fallback directo; el llamador recibe EgressError con
stage='proxy_down' y decide (el gateway lo convierte en un error explícito para la UI).
"""
import os
import socket
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)
import llm_egress_proto as P  # noqa: E402

SOCK = os.environ.get("HCMA_LLM_EGRESS_SOCK", "/run/hcma-llm-egress/llm.sock")


class EgressError(Exception):
    """Fallo del egreso. `stage`: proxy_down|bloqueado|dns|connect|tls|timeout|io|protocolo|..."""

    def __init__(self, stage, msg, timings=None):
        super().__init__(msg)
        self.stage = stage
        self.timings = timings or {}


def _connect(sock_path, timeout):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(sock_path)
    except OSError as e:
        s.close()
        raise EgressError("proxy_down", "hcma-llm-egress inalcanzable (%s): %s" % (sock_path, e))
    return s


def ping(sock_path=None, timeout=2.0):
    """{ok, version, hosts, custodia} o {ok:False, error}. Nunca lanza."""
    try:
        s = _connect(sock_path or SOCK, timeout)
    except EgressError as e:
        return {"ok": False, "error": str(e)}
    try:
        P.send_frame(s, {"v": 1, "op": "ping"})
        meta, _ = P.receive_frame(s, max_body=P.MAX_RESP_BODY)
        return meta
    except (OSError, P.ProtoError) as e:
        return {"ok": False, "error": "%s: %s" % (type(e).__name__, e)}
    finally:
        s.close()


def solicitar(method, host, path, headers=None, body=b"", key=None, trace_id=None,
              timeout_s=60, sock_path=None):
    """Envía un request al daemon. Devuelve (status, body_bytes, meta). Lanza EgressError."""
    meta = {"v": 1, "op": "request", "method": method, "host": host, "path": path,
            "headers": headers or {}, "timeout_s": timeout_s}
    if trace_id:
        meta["trace_id"] = trace_id
    if key:
        meta["key"] = key
    s = _connect(sock_path or SOCK, 5.0)
    try:
        s.settimeout(float(timeout_s) + 15.0)   # el daemon aplica su propio deadline
        try:
            P.send_frame(s, meta, body, max_body=P.MAX_REQ_BODY)
            rmeta, rbody = P.receive_frame(s, max_body=P.MAX_RESP_BODY)
        except socket.timeout:
            raise EgressError("timeout", "timeout esperando al daemon de egreso")
        except (OSError, P.ProtoError) as e:
            raise EgressError("proxy_down", "canal con hcma-llm-egress roto: %s: %s"
                              % (type(e).__name__, e))
    finally:
        s.close()
    if not rmeta.get("ok"):
        raise EgressError(rmeta.get("stage") or "io", rmeta.get("error") or "error de egreso",
                          rmeta.get("timings"))
    return rmeta["status"], rbody, rmeta
