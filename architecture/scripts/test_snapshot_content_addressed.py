#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_snapshot_content_addressed.py — issue #33: hash de evidencia reproducible.

Antes hash_bytes era el SHA-256 de la respuesta CRUDA (headers + body): los headers transitorios
(Date, Set-Cookie, ETag) hacían que el mismo contenido diera hashes distintos. Ahora el hash es
sobre el BODY (contenido), reproducible entre fetches.
Exit 0 = OK, 1 = FAIL.
"""
import os
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import hcma_proxy as PX  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _snap(raw):
    return PX._snapshot({"schema": 1, "tipo": "http", "metodo": "GET", "scheme": "https",
                         "host": "x.com", "puerto": 443, "path": "/", "query": []}, {}, raw)


def main():
    body = b"hola mundo"
    # same content, different transient headers (Date/ETag/Set-Cookie)
    a = _snap(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nDate: Mon, 01 Jan 2024 00:00:00 GMT\r\n\r\n" + body)
    b = _snap(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nDate: Tue, 02 Jan 2024 00:00:00 GMT\r\nETag: \"abc\"\r\n\r\n" + body)
    check("mismo contenido, headers distintos => mismo hash",
          a["snapshot"]["hash_bytes"] == b["snapshot"]["hash_bytes"],
          (a["snapshot"]["hash_bytes"], b["snapshot"]["hash_bytes"]))
    check("status/content_type se extraen igual",
          a["snapshot"]["status"] == 200 and a["snapshot"]["content_type"] == "text/plain", "")

    print(f"\nRESULT: {len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
