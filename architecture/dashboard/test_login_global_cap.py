#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_login_global_cap.py — regresión del DoS de cuenta vía el rate-limit global de login.

El cap global `failed_count(username) >= MAX_LOGIN_ATTEMPTS*3` se evaluaba ANTES de verificar la
contraseña. Como `failed_count` cuenta fallos de TODAS las IPs (ventana 24 h) y no se resetea con
un éxito, un atacante podía llenar la ventana desde 15 IPs distintas y dejar al admin legítimo en
429 permanente (aunque su contraseña fuera correcta). El fix mueve el cap al camino de FALLO.

Exit 0 = OK, 1 = FAIL.
"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import auth  # noqa: E402
import app  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _login(ip, username, password, code=""):
    """Ejecuta el _login REAL del handler con _read_json/_send capturados (sin socket)."""
    h = app.Handler.__new__(app.Handler)
    h.client_address = (ip, 12345)
    h._read_json = lambda: {"username": username, "password": password, "code": code}
    captured = {}
    h._send = lambda status, payload, cookie=None: captured.update(status=status, payload=payload)
    h._login()
    return captured


def main():
    auth.AUTH_DB = os.path.join(tempfile.mkdtemp(prefix="hcma_global_cap_"), "auth.db")
    auth.init()
    auth.set_password("admin", "correct-horse-battery-staple")
    auth.update_user("admin", allowed_ips="")  # sin allowlist: peor caso para el DoS

    # ataque distribuido: 15 fallos desde 15 IPs distintas contra la cuenta "admin"
    for i in range(15):
        auth.record_attempt("admin", "10.0.0.%d" % (i + 1), success=False,
                            event="credenciales_invalidas")
    check("precondición: 15 fallos globales", auth.failed_count("admin") >= 15,
          auth.failed_count("admin"))

    # contraseña CORRECTA desde una IP nunca vista: NO debe quedar en 429/423.
    ok = _login("203.0.113.9", "admin", "correct-horse-battery-staple")
    check("contraseña correcta NO bloqueada por el cap global (status != 429/423)",
          ok.get("status") not in (429, 423), ok)

    # contraseña INCORRECTA sí queda ralentizada con 429 (el cap global sigue activo en el fallo).
    bad = _login("203.0.113.10", "admin", "wrong-password-123")
    check("contraseña incorrecta => 429 (cap global en el camino de fallo)",
          bad.get("status") == 429, bad)


if __name__ == "__main__":
    main()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
