#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""mcp_egress_proto.py — framing del canal monitor/gateway <-> hcma-mcp-egress (unix socket).

Frame: [u32 BE len(meta)] [u32 BE len(body)] [meta JSON utf-8] [body bytes]

Igual que llm_egress_proto, pero para MCP: el body es el CONTENIDO devuelto por tools/call
(JSON-RPC result, hasta 2 MiB). El intent canónico (con args) viaja en `meta` (JSON), porque las
args ya son parte del intent firmado/validado; el body de request no se usa (se deja b'').
Los topes se validan ANTES de leer el payload (un peer no puede hacernos reservar memoria).
"""
import json
import struct

MAX_META_BYTES = 64 * 1024
MAX_REQ_BODY = 256 * 1024   # args JSON (defensa en profundidad; hoy viajan en meta)
MAX_RESP_BODY = 2 << 20     # 2 MiB: contenido tools/call


class ProtoError(ValueError):
    """Framing inválido o peer cerrado."""


def _recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(min(65536, n - len(buf)))
        if not chunk:
            raise ProtoError("el peer cerró antes de completar el frame")
        buf.extend(chunk)
    return bytes(buf)


def send(sock, meta, body=b"", max_body=MAX_RESP_BODY):
    if not isinstance(meta, dict):
        raise ProtoError("meta debe ser dict")
    m = json.dumps(meta, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(m) > MAX_META_BYTES:
        raise ProtoError("meta excede tope")
    if len(body) > max_body:
        raise ProtoError("body excede tope")
    sock.sendall(struct.pack(">II", len(m), len(body)) + m)
    if body:
        sock.sendall(body)


def receive(sock, max_body=MAX_REQ_BODY):
    """Devuelve (meta: dict, body: bytes). Valida longitudes antes de leer el payload."""
    mlen, blen = struct.unpack(">II", _recv_exact(sock, 8))
    if mlen == 0 or mlen > MAX_META_BYTES:
        raise ProtoError("longitud de meta inválida: %d" % mlen)
    if blen > max_body:
        raise ProtoError("longitud de body excede tope: %d" % blen)
    try:
        meta = json.loads(_recv_exact(sock, mlen).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError) as e:
        # RecursionError: JSON profundamente anidado (DoS de parser), tratado como frame inválido.
        raise ProtoError("meta no es JSON válido: %s" % e)
    if not isinstance(meta, dict):
        raise ProtoError("meta no es un objeto")
    body = _recv_exact(sock, blen) if blen else b""
    return meta, body
