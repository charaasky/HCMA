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


def test_sessions_thread_safe():
    # race: _SESSIONS se usa desde ThreadingHTTPServer sin lock; _gc_sessions() iteraba
    # dict.items() mientras otros hilos mutaban => RuntimeError "dictionary changed size".
    import threading
    auth.init()
    errors = []
    def worker():
        try:
            for i in range(200):
                tok = auth.create_session("u%d" % (i % 5))
                auth.get_session(tok)
                auth.destroy_session(tok)
        except Exception as e:  # noqa: BLE001
            errors.append(e)
    threads = [threading.Thread(target=worker) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    check("sin RuntimeError de dict mutado bajo concurrencia (16 hilos)", len(errors) == 0,
          errors[:3] if errors else "ok")


def test_ip_lockout_after_many_failures():
    # hallazgo: un atacante que rota usuarios inexistentes desde la MISMA IP no activa el backoff
    # por-usuario y podía quemar PBKDF2 sin límite. El tope por-IP (independiente del usuario)
    # debe bloquear esa IP tras N fallos, acotando la amplificación de CPU.
    auth.init()
    ip = "203.0.113.9"
    for i in range(auth.MAX_IP_FAILURES):
        auth.record_attempt("ghost%d" % i, ip, success=False, event="usuario_inexistente")
    check("per-IP count alcanza el tope", auth.ip_failed_count(ip) >= auth.MAX_IP_FAILURES,
          auth.ip_failed_count(ip))
    check("per-IP lockout tras N fallos de usuarios distintos", auth.ip_locked(ip) is True)
    check("IP distinta no queda bloqueada", auth.ip_locked("198.51.100.7") is False)


def test_session_inactivity_timeout():
    # auditoría #6: la sesión debe expirar por INACTIVIDAD (deslizante), no a un vencimiento fijo
    # de 12 h. Cada acceso autenticado renueva la ventana; sin actividad, cae al TTL.
    auth.init()
    orig = auth.SESSION_TTL
    auth.SESSION_TTL = 2  # 2 s para el test
    try:
        tok = auth.create_session("u_timeout")
        s = auth.get_session(tok)
        check("sesión válida tras crear", s is not None)
        check("get_session renueva la ventana (deslizante)", s["expires"] > time.time())
        # simular inactividad: expirar la sesión manualmente
        with auth._sessions_lock:
            auth._SESSIONS[tok]["expires"] = time.time() - 1
        check("expira por inactividad (get_session -> None)", auth.get_session(tok) is None)
        check("y se purga del dict", tok not in auth._SESSIONS)
    finally:
        auth.SESSION_TTL = orig


def test_session_absolute_cap():
    # auditoría round 2: la sesión es deslizante, pero debe tener un TOPE ABSOLUTO (max_expires).
    auth.init()
    orig = auth.SESSION_TTL
    auth.SESSION_TTL = 2
    try:
        tok = auth.create_session("u_cap")
        # simular que el tope absoluto ya venció (pero el deslizante no)
        with auth._sessions_lock:
            auth._SESSIONS[tok]["max_expires"] = time.time() - 1
        check("sesión expira por tope absoluto aunque el deslizante siga vivo",
              auth.get_session(tok) is None)
    finally:
        auth.SESSION_TTL = orig


def test_session_ttl_upper_bound():
    # auditoría round 2: el TTL por-usuario debe estar acotado (antes aceptaba 10^9 s).
    auth.init()
    auth.create_user("u_bound", "password123", role="user", session_ttl=10**9)
    ttl = auth.session_ttl_for("u_bound")
    check("session_ttl acotado a MAX_SESSION_TTL", ttl <= auth.MAX_SESSION_TTL, ttl)
    check("session_ttl >= 60 (mínimo)", ttl >= 60, ttl)


def test_password_reset_purges_sessions():
    # auditoría round 2: rotar la contraseña debe expulsar las sesiones activas (cookie robado).
    auth.init()
    auth.create_user("u_purge", "password123", role="user")
    tok = auth.create_session("u_purge")
    check("sesión existe antes de rotar", auth.get_session(tok) is not None)
    auth.set_password("u_purge", "nuevapass456")
    check("rotar la contraseña purga la sesión", auth.get_session(tok) is None)


def test_delete_user_purges_sessions():
    # auditoría round 2: borrar y recrear el usuario no debe dejar que la cookie vieja autentique
    # al nuevo (mismo username, otro rol).
    auth.init()
    auth.create_user("bob", "password123", role="user")
    tok = auth.create_session("bob")
    check("sesión existe antes de borrar", auth.get_session(tok) is not None)
    auth.delete_user("bob", actor="admin")
    check("borrar el usuario purga la sesión", auth.get_session(tok) is None)


def test_disable_user_purges_sessions():
    # auditoría round 2: deshabilitar al usuario expulsa sus sesiones activas.
    auth.init()
    auth.create_user("carol", "password123", role="user")
    tok = auth.create_session("carol")
    auth.update_user("carol", enabled=False)
    check("deshabilitar el usuario purga la sesión", auth.get_session(tok) is None)


if __name__ == "__main__":
    test_totp_anti_reuso()
    test_pbkdf2_roundtrip()
    test_sessions_thread_safe()
    test_ip_lockout_after_many_failures()
    test_session_inactivity_timeout()
    test_session_absolute_cap()
    test_session_ttl_upper_bound()
    test_password_reset_purges_sessions()
    test_delete_user_purges_sessions()
    test_disable_user_purges_sessions()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
