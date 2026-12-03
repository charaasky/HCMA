#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_totp_window.py — ventana TOTP ampliada para deriva de reloj del autenticador.

Verifica que verify_totp/verify_totp_once aceptan códigos de ±2 pasos (default) y que el
anti-reuso (last_totp_counter) sigue vigente. Exit 0 = OK, 1 = FAIL.
"""
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import auth  # noqa: E402

FAIL = []


def check(nombre, cond, detalle=""):
    print(("  ✅ " if cond else "  ❌ ") + nombre + (("  " + str(detalle)) if detalle else ""))
    if not cond:
        FAIL.append(nombre)


def test_ventana():
    secret = auth.new_totp_secret()
    now = int(time.time()) // 30
    for i in (-2, -1, 0, 1, 2):
        code = auth._totp(secret, now + i)
        check(f"verify_totp acepta paso {i:+d} (deriva)", auth.verify_totp(secret, code, window=2))
    # ventana estrecha (window=1) DEBE rechazar now±2
    check("window=1 rechaza now-2", not auth.verify_totp(secret, auth._totp(secret, now - 2), window=1))
    check("window=1 rechaza now+2", not auth.verify_totp(secret, auth._totp(secret, now + 2), window=1))


def test_offset_diagnostico():
    secret = auth.new_totp_secret()
    now = int(time.time()) // 30
    check("totp_offset(now+3) == +3", auth.totp_offset(secret, auth._totp(secret, now + 3)) == 3)
    check("totp_offset(now-4) == -4", auth.totp_offset(secret, auth._totp(secret, now - 4)) == -4)
    check("totp_offset(código inválido) == None", auth.totp_offset(secret, "000000", max_window=2) is None)
    # ventana por defecto (1, RFC): acepta now±1 y rechaza now±2
    check("verify_totp (default=1) acepta now+1", auth.verify_totp(secret, auth._totp(secret, now + 1)))
    check("verify_totp (default=1) acepta now-1", auth.verify_totp(secret, auth._totp(secret, now - 1)))
    check("verify_totp (default=1) rechaza now+2", not auth.verify_totp(secret, auth._totp(secret, now + 2)))
    check("verify_totp (default=1) rechaza now-2", not auth.verify_totp(secret, auth._totp(secret, now - 2)))


def test_antireuso():
    auth.AUTH_DB = os.path.join(tempfile.mkdtemp(), "auth.db")
    auth.init()
    secret = auth.ensure_totp_secret("admin")
    now = int(time.time()) // 30
    code_now = auth._totp(secret, now)
    # primer uso: acepta
    ok1 = auth.verify_totp_once("admin", secret, code_now, window=2)
    check("primer uso acepta (now)", ok1 is True)
    # reuso del MISMO código en la misma ventana: rechaza (anti-reuso)
    ok2 = auth.verify_totp_once("admin", secret, code_now, window=2)
    check("reuso del mismo código rechazado", ok2 is False)
    # siguiente paso: acepta (avanza el contador)
    code_next = auth._totp(secret, now + 1)
    ok3 = auth.verify_totp_once("admin", secret, code_next, window=2)
    check("paso siguiente acepta (now+1)", ok3 is True)


if __name__ == "__main__":
    test_ventana()
    test_offset_diagnostico()
    test_antireuso()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
