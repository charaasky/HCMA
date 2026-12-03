#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_auth_backoff.py — regresión del backoff exponencial del login (reemplaza el hard-lock de 1 día).

Verifica que el bloqueo por (username, IP) es exponencial (1 min, 2, 4, 8... con tope 1 h) y que
un login exitoso resetea la racha. No toca auth.db real: usa un archivo temporal.

Exit 0 = OK, 1 = FAIL.
"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import auth  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def main():
    auth.AUTH_DB = os.path.join(tempfile.mkdtemp(), "auth_backoff.db")
    auth.init()

    u, ip = "admin", "192.168.1.76"

    check("sin fallos: no bloqueado",
          not auth.is_locked(u, ip) and auth.backoff_seconds(u, ip) == 0)

    auth.record_attempt(u, ip, success=False, event="totp_invalido")
    check("1 fallo -> 60 s y bloqueado",
          auth.backoff_seconds(u, ip) == 60 and auth.is_locked(u, ip),
          f"backoff={auth.backoff_seconds(u, ip)}")

    auth.record_attempt(u, ip, success=False, event="totp_invalido")
    check("2 fallos -> 120 s", auth.backoff_seconds(u, ip) == 120)

    auth.record_attempt(u, ip, success=False, event="totp_invalido")
    check("3 fallos -> 240 s", auth.backoff_seconds(u, ip) == 240)

    for _ in range(4):  # 7 fallos totales
        auth.record_attempt(u, ip, success=False, event="totp_invalido")
    check("7 fallos -> tope 3600 s (1 h, nunca 1 día)",
          auth.backoff_seconds(u, ip) == 3600,
          f"backoff={auth.backoff_seconds(u, ip)}")

    auth.record_attempt(u, ip, success=True, event="login")
    check("login exitoso resetea la racha",
          auth.consecutive_failures(u, ip) == 0 and not auth.is_locked(u, ip),
          f"consecutive={auth.consecutive_failures(u, ip)}")

    # backoff_remaining decrece desde el último fallo
    auth.record_attempt(u, ip, success=False, event="totp_invalido")
    rem = auth.backoff_remaining(u, ip)
    check("backoff_remaining ~ base tras 1 fallo nuevo",
          0 < rem <= 60, f"remaining={rem}")


if __name__ == "__main__":
    main()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
