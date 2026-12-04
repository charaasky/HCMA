#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_must_change_password_gate.py — regresión del gate server-side de must_change_password.

El flag must_change_password se exponía en /api/me y la UI lo usaba para forzar el cambio, pero
_authorized() NO bloqueaba los endpoints /api/* cuando el flag estaba en 1: un usuario podía
saltarse la rotación de contraseña y usar todo el dashboard. Este test verifica que _authorized()
bloquea TODO excepto el endpoint de auto-servicio /api/change_own_password.

Exit 0 = OK, 1 = FAIL.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import app  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _authorized_gate(user, path):
    """Ejecuta el _authorized REAL del handler con _current_user/_send capturados (sin socket)."""
    h = app.Handler.__new__(app.Handler)
    h.client_address = ("203.0.113.9", 12345)
    h.path = path
    h._current_user = lambda: user
    captured = {}
    h._send = lambda status, payload, cookie=None: captured.update(status=status, payload=payload)
    ok = h._authorized()
    return ok, captured


def main():
    pending = {"username": "admin", "role": "admin", "enabled": True,
               "allowed_ips": "", "must_change_password": 1}
    rotated = {"username": "admin", "role": "admin", "enabled": True,
               "allowed_ips": "", "must_change_password": 0}

    # 1) flag=1: un endpoint normal queda bloqueado con 403 + señal must_change_password.
    ok, cap = _authorized_gate(pending, "/api/overview")
    check("flag=1 bloquea /api/overview", (ok is False and cap.get("status") == 403), cap)
    check("flag=1 la respuesta señala must_change_password",
          cap.get("payload", {}).get("must_change_password") is True, cap)

    # 2) flag=1: el endpoint de auto-servicio SÍ queda alcanzable (para completar la rotación).
    ok, cap = _authorized_gate(pending, "/api/change_own_password")
    check("flag=1 permite /api/change_own_password", ok is True, cap)

    # 3) flag=0: nada bloqueado.
    ok, cap = _authorized_gate(rotated, "/api/overview")
    check("flag=0 permite /api/overview", ok is True, cap)

    print(f"\nRESULT: {len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
