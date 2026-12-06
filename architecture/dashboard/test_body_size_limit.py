#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Regresión (auditoría): `Content-Length` negativo NO evade el tope de body (DoS autenticado).

Los 7 endpoints parcheados en #80 solo comparaban `n > MAX_BODY_BYTES`; `Content-Length: -1` pasaba
esa comprobación y `rfile.read(-1)` leía hasta EOF (sin tope). Ahora rechazan `n < 0`.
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


class _Send:
    def __init__(self):
        self.status = None
        self.payload = None

    def __call__(self, status, payload):
        self.status = status
        self.payload = payload
        return None


def _handler(content_length):
    h = app.Handler.__new__(app.Handler)
    h.headers = _Headers({"Content-Length": content_length})
    h._send = _Send()
    return h


def check(name, cond, detail=""):
    print(f"  [{'OK' if cond else 'FAIL'}] {name}" + (f"  {detail}" if not cond else ""))
    if not cond:
        FAIL.append(name)
    return cond


def main():
    for cl in ("-1", "-5"):
        h = _handler(cl)
        h._action_vote()  # uno de los 7 endpoints con lectura de body
        check(f"Content-Length {cl} -> 413 (rechazado, sin leer rfile)",
              h._send.status == 413, f"status={h._send.status}")

    # n > MAX también rechaza (regresión del comportamiento existente)
    h = _handler(str(app.MAX_BODY_BYTES + 1))
    h._action_vote()
    check("Content-Length > MAX -> 413", h._send.status == 413, f"status={h._send.status}")

    print("\nRESULTADO:", "OK" if not FAIL else f"{len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
