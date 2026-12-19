#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Framing for the gateway-to-hcma-llm-egress Unix socket.

Frame: [u32 BE meta length] [u32 BE body length] [UTF-8 JSON metadata] [body bytes].
Unlike the JSON-only monitor channel, this carries chat prompts and provider responses as bytes
without base64 or reparsing. Limits are checked before reading payloads to bound allocation.
"""
import json
import struct

MAX_META_BYTES = 64 * 1024
MAX_REQ_BODY = 2 << 20      # 2 MiB: prompt
MAX_RESP_BODY = 16 << 20    # 16 MiB: provider response


class ProtoError(ValueError):
    """Invalid framing or closed peer."""


def _recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(min(65536, n - len(buf)))
        if not chunk:
            raise ProtoError("peer closed before the frame was complete")
        buf.extend(chunk)
    return bytes(buf)


def send_frame(sock, meta, body=b"", max_body=MAX_RESP_BODY):
    if not isinstance(meta, dict):
        raise ProtoError("metadata must be a dictionary")
    m = json.dumps(meta, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(m) > MAX_META_BYTES:
        raise ProtoError("metadata exceeds the size limit")
    if len(body) > max_body:
        raise ProtoError("body exceeds the size limit")
    sock.sendall(struct.pack(">II", len(m), len(body)) + m)
    if body:
        sock.sendall(body)


def receive_frame(sock, max_body=MAX_REQ_BODY):
    """Return (metadata dictionary, body bytes), validating lengths before reading the payload."""
    mlen, blen = struct.unpack(">II", _recv_exact(sock, 8))
    if mlen == 0 or mlen > MAX_META_BYTES:
        raise ProtoError("invalid metadata length: %d" % mlen)
    if blen > max_body:
        raise ProtoError("body length exceeds the limit: %d" % blen)
    try:
        meta = json.loads(_recv_exact(sock, mlen).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError) as e:
        # RecursionError: JSON profundamente anidado (DoS de parser), tratado como frame inválido.
        raise ProtoError("metadata is not valid JSON: %s" % e)
    if not isinstance(meta, dict):
        raise ProtoError("metadata is not an object")
    body = _recv_exact(sock, blen) if blen else b""
    return meta, body
