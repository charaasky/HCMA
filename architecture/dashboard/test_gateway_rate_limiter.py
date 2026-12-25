#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Regresión (auditoría): el rate limiter del gateway no fuga memoria con IPs distintas.

Antes `_GATEWAY_RATE_IP` crecía sin límite (un deque por IP) y no se limpiaba al quedar vacío:
200k IPs retenían ~171 MB. Ahora la cola vacía se retira y el dict está acotado por
`_GATEWAY_RATE_MAX_IPS`.
"""
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import app  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(f"  [{'OK' if cond else 'FAIL'}] {name}" + (f"  {detail}" if not cond else ""))
    if not cond:
        FAIL.append(name)
    return cond


def _reset():
    app._GATEWAY_RATE_IP.clear()
    app._GATEWAY_RATE_ALL.clear()


def main():
    # 1) (issue #219) la primera petición tras expirar la ventana DEBE quedar contabilizada:
    # la entrada se reinserta con `now` (antes la deque desvinculada no se contaba por IP).
    _reset()
    app._gateway_rate_limited("203.0.113.1")
    check("IP registrada tras 1 request", "203.0.113.1" in app._GATEWAY_RATE_IP)
    # simular expiración de la ventana envejeciendo el timestamp
    app._GATEWAY_RATE_IP["203.0.113.1"][0] = time.monotonic() - app._GATEWAY_RATE_WINDOW - 10
    app._gateway_rate_limited("203.0.113.1")
    check("primera petición tras expirar queda contabilizada",
          "203.0.113.1" in app._GATEWAY_RATE_IP and len(app._GATEWAY_RATE_IP["203.0.113.1"]) == 1,
          list(app._GATEWAY_RATE_IP))

    # 2) tope duro: el dict no crece sin límite con IPs distintas
    _reset()
    app._GATEWAY_RATE_MAX_IPS = 5
    for i in range(200):
        app._gateway_rate_limited("198.51.%d.%d" % (i // 256, i % 256))
    check("dict acotado por _GATEWAY_RATE_MAX_IPS (200 IPs -> <= 5)",
          len(app._GATEWAY_RATE_IP) <= 5, f"len={len(app._GATEWAY_RATE_IP)}")

    print("\nRESULTADO:", "OK" if not FAIL else f"{len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
