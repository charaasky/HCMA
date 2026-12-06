#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Regresión #127 (Host/Origin): anti DNS-rebinding y anti CSRF en el dashboard.

El dashboard sirve same-origin; un Host/Origin extranjero (attacker.com) debe rechazarse. Las
peticiones sin Origin (curl/CLI) pasan y quedan cubiertas por Host + SameSite=Strict.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import app  # noqa: E402

FAIL = []


class _Headers:
    def __init__(self, d):
        self._d = d

    def get(self, k, default=None):
        return self._d.get(k, default)


def _handler(headers):
    h = app.Handler.__new__(app.Handler)
    h.headers = _Headers(headers)
    return h


def check(name, cond, detail=""):
    print(f"  [{'OK' if cond else 'FAIL'}] {name}" + (f"  {detail}" if not cond else ""))
    if not cond:
        FAIL.append(name)
    return cond


def main():
    host_cases = [
        ("localhost:8787", True),
        ("127.0.0.1:8787", True),
        ("[::1]:8787", True),
        ("localhost", True),
        ("attacker.com", False),
        ("attacker.com:8787", False),
        ("", False),  # HTTP/1.1 exige Host
    ]
    for h, expected in host_cases:
        got = _handler({"Host": h})._host_ok()
        check(f"Host {h!r} -> {expected}", got == expected, f"got={got}")

    origin_cases = [
        ("http://localhost:8787", True),
        ("http://127.0.0.1:8787", True),
        ("https://attacker.com", False),
        ("null", False),
    ]
    for o, expected in origin_cases:
        got = _handler({"Origin": o})._origin_ok()
        check(f"Origin {o!r} -> {expected}", got == expected, f"got={got}")

    # sin Origin -> pasa (curl/CLI), cubierto por Host + SameSite
    check("sin Origin -> True", _handler({})._origin_ok() is True)

    print("\nRESULTADO:", "OK" if not FAIL else f"{len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
