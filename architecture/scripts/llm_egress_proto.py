#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""llm_egress_proto.py — framing del canal gateway <-> hcma-llm-egress (unix socket).

Frame:  [u32 BE len(meta)] [u32 BE len(body)] [meta JSON utf-8] [body bytes]

A diferencia de monitor_ipc (1 MiB, solo JSON), este canal lleva el body de un chat (prompt de
decenas de KB) y la respuesta del proveedor (hasta varios MB) como BYTES, sin base64 ni re-parseo.
Los topes se validan ANTES de leer el payload (un peer no puede hacernos reservar memoria).
"""
import json
import struct

MAX_META_BYTES = 64 * 1024
MAX_REQ_BODY = 2 << 20      # 2 MiB: prompt
MAX_RESP_BODY = 16 << 20    # 16 MiB: respuesta del proveedor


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


def send_frame(sock, meta, body=b"", max_body=MAX_RESP_BODY):
    if not isinstance(meta, dict):
        raise ProtoError("meta debe ser dict")
    m = json.dumps(meta, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(m) > MAX_META_BYTES:
        raise ProtoError("meta excede tope")
    if len(body) > max_body:
        raise ProtoError("body excede tope")
    sock.sendall(struct.pack(">II", len(m), len(body)) + m)
    if body:
        sock.sendall(body)


def receive_frame(sock, max_body=MAX_REQ_BODY):
    """Devuelve (meta: dict, body: bytes). Valida longitudes antes de leer el payload."""
    mlen, blen = struct.unpack(">II", _recv_exact(sock, 8))
    if mlen == 0 or mlen > MAX_META_BYTES:
        raise ProtoError("longitud de meta inválida: %d" % mlen)
    if blen > max_body:
        raise ProtoError("longitud de body excede tope: %d" % blen)
    try:
        meta = json.loads(_recv_exact(sock, mlen).decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as e:
        raise ProtoError("meta no es JSON válido: %s" % e)
    if not isinstance(meta, dict):
        raise ProtoError("meta no es un objeto")
    body = _recv_exact(sock, blen) if blen else b""
    return meta, body
