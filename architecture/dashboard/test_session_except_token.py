#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_session_except_token.py — regresión: rotar la contraseña propia preserva la sesión actual.

Antes `change_own_password` llamaba a `destroy_sessions_for(username)` y expulsaba TODAS las sesiones,
incluida la del dashboard que hacía el cambio (el usuario legítimo quedaba deslogueado). Ahora
`destroy_sessions_for` acepta `except_token` y `change_own_password` lo propaga: rotar la contraseña
mata las demás sesiones del usuario (cookie robado) pero conserva la actual.

Exit 0 = OK, 1 = FAIL.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import auth  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _setup_sessions():
    with auth._sessions_lock:
        auth._SESSIONS.clear()
        for tok, uname in (("keep", "bob"), ("other", "bob"), ("alice", "alice")):
            auth._SESSIONS[tok] = {"username": uname, "expires": 9e18, "ttl": 3600,
                                   "max_expires": 9e18}


def main():
    # 1) destroy_sessions_for preserva except_token y no toca otras cuentas.
    _setup_sessions()
    auth.destroy_sessions_for("bob", except_token="keep")
    check("1a. except_token sobrevive", "keep" in auth._SESSIONS, sorted(auth._SESSIONS))
    check("1b. otra sesión del mismo usuario es purgada", "other" not in auth._SESSIONS,
          sorted(auth._SESSIONS))
    check("1c. sesiones de otras cuentas intactas", "alice" in auth._SESSIONS, sorted(auth._SESSIONS))

    # 2) change_own_password propaga except_token (db fake, sin tocar auth.db real).
    _setup_sessions()

    class _FakeConn:
        def execute(self, *a, **k):
            pass

        def commit(self):
            pass

        def close(self):
            pass

    _orig = {n: getattr(auth, n) for n in ("user", "_verify_password", "_hash_password", "_db")}
    auth.user = lambda username: {"username": username, "salt": "aa", "password_hash": "bb"}
    auth._verify_password = lambda pw, salt, ph: True
    auth._hash_password = lambda pw: ("newhash", "newsalt")
    auth._db = lambda: _FakeConn()
    try:
        auth.change_own_password("bob", "oldpw", "newpw123", except_token="keep")
    finally:
        for n, v in _orig.items():
            setattr(auth, n, v)
    check("2a. change_own_password preserva la sesión actual", "keep" in auth._SESSIONS,
          sorted(auth._SESSIONS))
    check("2b. change_own_password purga la otra sesión del usuario", "other" not in auth._SESSIONS,
          sorted(auth._SESSIONS))

    print(f"\nRESULT: {len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
