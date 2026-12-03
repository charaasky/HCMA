#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_auth_login_seguridad.py — hallazgo 18: login del dashboard (2FA, bloqueo).

Verifica lo que es testeable a nivel de auth.py: anti-reuso del TOTP (mismo código no vale dos
veces en la misma ventana) y que PBKDF2 sigue siendo round-trip (600k, OWASP). El reorden de
allowlist-antes-de-password y el conteo de fallos TOTP viven en app.py (server), no acá.
"""
import os
import sys
import tempfile
import time

_TMP = tempfile.mkdtemp(prefix="hcma_auth_login_")
os.environ["HCMA_DASH_AUTH_DB"] = os.path.join(_TMP, "auth.db")
os.environ["HCMA_DASH_VALIDATORS_KEY"] = os.path.join(_TMP, "validators.key")

DASH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "dashboard")
if DASH not in sys.path:
    sys.path.insert(0, DASH)

import auth  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def test_totp_anti_reuso():
    auth.init()
    auth.create_user("u", "password123", role="usuario")
    secret = auth.new_totp_secret()
    now = int(time.time()) // 30
    code = auth._totp(secret, now)
    check("TOTP válido aceptado (1ª vez)", auth.verify_totp_once("u", secret, code) is True)
    check("TOTP reusado en la misma ventana rechazado",
          auth.verify_totp_once("u", secret, code) is False)


def test_pbkdf2_roundtrip():
    h, salt = auth._hash_password("password123")
    check("PBKDF2 round-trip ok", auth._verify_password("password123", salt, h) is True)
    check("PBKDF2 rechaza password incorrecta", auth._verify_password("otra", salt, h) is False)


if __name__ == "__main__":
    test_totp_anti_reuso()
    test_pbkdf2_roundtrip()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
