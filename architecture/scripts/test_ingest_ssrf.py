#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_ingest_ssrf.py — validación determinista del SSRF-hardening de la ingesta (#221).

Verifica que `_public_v4_addrs` rechaza literales privados/loopback/link-local/reservados (sin red,
solo parseo de IP) y que `fetch_pdf` rechaza esquemas no http(s). La conexión pineada se valida en
`connect()` (anti DNS rebinding); estos casos son deterministas (IPs literales, sin DNS).

Uso: python3 architecture/scripts/test_ingest_ssrf.py
Exit 0 = OK, 1 = FAIL.
"""
import os
import socket
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

FAIL = []


def check(cond, label, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + label + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(label)


try:
    import hcma_ingest as HI
except ImportError as e:
    print("SKIP: dependencia no disponible (pint/fitz): {}".format(e))
    sys.exit(0)


print("== test_ingest_ssrf (_public_v4_addrs + fetch_pdf) ==")

for host in ("127.0.0.1", "0.0.0.0", "10.0.0.1", "169.254.169.254", "192.168.1.1"):
    check(HI._public_v4_addrs(host, 80) == [],
          f"_public_v4_addrs({host}) rechaza (privado/loopback/link-local)")

# TOCTOU / DNS rebinding: una resolución MIXTA (pública + privada) debe rechazarse entera (fail-closed).
_real_getaddrinfo = socket.getaddrinfo


def _mixto(host, port, family, type_, *a, **k):
    return [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),
    ]


try:
    socket.getaddrinfo = _mixto
    check(HI._public_v4_addrs("evil.example", 443) == [],
          "_public_v4_addrs rechaza resolución mixta (pública+privada, fail-closed)")
finally:
    socket.getaddrinfo = _real_getaddrinfo

# _NoRedirect no sigue 3xx: el redirect termina en HTTPError (no se traga).
check(HI._NoRedirect().redirect_request(None, None, 302, "Found", {},
                                        "http://169.254.169.254/x") is None,
      "_NoRedirect no sigue redirect (3xx → HTTPError, no se traga)")

for url in ("ftp://example.com/a.pdf", "file:///etc/passwd", "gopher://x"):
    rejected = False
    try:
        HI.fetch_pdf(url, os.path.join(HERE, "_tmp.pdf"))
    except ValueError:
        rejected = True
    check(rejected, f"fetch_pdf({url}) rechaza esquema no http(s)")

print(f"\nRESULT: {len(FAIL)} FAIL")
sys.exit(1 if FAIL else 0)
