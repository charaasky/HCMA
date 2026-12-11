#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""auth.py — authentication and RBAC of the HCMA dashboard (stdlib only).

Roles:
  - `admin`   : superuser. Everything, including user ABM.
  - `user`    : can run operational actions (rehabilitate, cable, manifesto).
  - `viewer`  : read-only. Audits; does NOT run actions (unlock/authorization/manifesto).

Security:
  - Passwords with PBKDF2-HMAC-SHA256 (600k iterations) + per-user salt.
  - 2FA TOTP (RFC 6238, HMAC-SHA1, base32), forced on first login.
  - In-memory sessions (random HttpOnly token) with expiration.
  - Per-user IP allowlist (specific machines, with CIDR support).

Store: SQLite `auth.db` (not the HCMA memory; it is the dashboard's user base).
"""
import base64
import hashlib
import hmac
import ipaddress
import os
import secrets
import sqlite3
import struct
import threading
import time

AUTH_DB = os.environ.get(
    "HCMA_DASH_AUTH_DB",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "auth.db"))
SESSION_TTL = int(os.environ.get("HCMA_DASH_SESSION_TTL", "43200"))  # 12 h
# (auditoría #6) la sesión es DESLIZANTE (renueva en cada acceso), así que sin tope absoluto un
# cookie usado cada tanto vive indefinidamente. SESSION_MAX_AGE es el techo duro de vida; y
# MAX_SESSION_TTL acota el TTL por-usuario que el dashboard puede pedir (antes aceptaba 10^9 s).
SESSION_MAX_AGE = int(os.environ.get("HCMA_DASH_SESSION_MAX_AGE", str(7 * 24 * 3600)))  # 7 días
MAX_SESSION_TTL = int(os.environ.get("HCMA_DASH_SESSION_TTL_MAX", str(24 * 3600)))      # 24 h

# Anti-brute-force: EXPONENTIAL BACKOFF (no hard full-day lock). Each consecutive failure
# since the last success doubles the lockout: 1 min, 2, 4, 8, ... capped at
# LOGIN_BACKOFF_MAX_SECONDS. A successful login resets the streak. Every attempt is
# recorded in `login_attempts` for analysis.
MAX_LOGIN_ATTEMPTS = 5                # threshold for the GLOBAL soft rate-limit (H6)
LOGIN_BACKOFF_BASE_SECONDS = 60       # 1st failure -> 1 minute
LOGIN_BACKOFF_MAX_SECONDS = 3600      # cap -> 1 hour (never a full day)
LOGIN_FAILURE_WINDOW_SECONDS = 86400  # window (1 day) for the global soft rate-limit
MAX_IP_FAILURES = 30  # failed logins (ANY username) from one IP that lock that IP (CPU amplification guard)

ROLES = ("admin", "user", "viewer")
_LEGACY_ROLES = {"usuario": "user", "visor": "viewer"}


def normalize_role(role):
    """Normalize existing stored roles and older client requests."""
    return _LEGACY_ROLES.get(role, role) if isinstance(role, str) else role
_ISS = "HCMA"

# token -> {"username": str, "expires": float}
_SESSIONS = {}
_sessions_lock = threading.RLock()  # ThreadingHTTPServer: proteger dict de sesiones

# ── (#19) claves privadas de validadores cifradas en reposo ──────────────────
# ensure_ed25519 (nombre legacy) guarda la privada del esquema activo de cada validador CIFRADA (AES-256-GCM) con una
# master key que vive FUERA de auth.db (0600). Leer auth.db solo ya no expone las privadas. La
# firma sigue ocurriendo en el proceso del dashboard (server-side); la independencia total
# (firmar en TTY/otro UID, como cli_firma_humana) es un follow-up, no esto.
ENC_PREFIX = "enc:v1:"
_AAD_VALIDATORS = b"hcma-validators-ed25519:v1"
_VALIDATORS_KEY_PATH = os.environ.get(
    "HCMA_DASH_VALIDATORS_KEY",
    os.path.join(os.path.expanduser("~"), ".keys", "hcma_validators.key"))


def _validators_key():
    """Master key de 32 bytes para cifrar las privadas de los validadores (0600, fuera de auth.db)."""
    if os.path.exists(_VALIDATORS_KEY_PATH):
        with open(_VALIDATORS_KEY_PATH, "rb") as f:
            k = f.read()
        if len(k) == 32:
            return k
    os.makedirs(os.path.dirname(_VALIDATORS_KEY_PATH), exist_ok=True)
    k = secrets.token_bytes(32)
    fd = os.open(_VALIDATORS_KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(k)
    try:
        os.chmod(_VALIDATORS_KEY_PATH, 0o600)
    except OSError:
        pass
    return k


def _encrypt_priv(priv_pem_bytes):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = secrets.token_bytes(12)
    ct = AESGCM(_validators_key()).encrypt(nonce, priv_pem_bytes, _AAD_VALIDATORS)
    return ENC_PREFIX + base64.b64encode(nonce + ct).decode("ascii")


def _decrypt_priv(stored):
    """Devuelve la privada (bytes). Soporta claves legacy en claro (migración perezosa)."""
    if stored.startswith(ENC_PREFIX):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        raw = base64.b64decode(stored[len(ENC_PREFIX):])
        nonce, ct = raw[:12], raw[12:]
        return AESGCM(_validators_key()).decrypt(nonce, ct, _AAD_VALIDATORS)
    return stored.encode("ascii")  # legacy plaintext (protegida por el 0600 de auth.db)


def _db():
    c = sqlite3.connect(AUTH_DB)
    c.row_factory = sqlite3.Row
    # (#19) auth.db guarda secretos (TOTP + privadas de validadores, ahora cifradas). Forzar 0600
    # para que no quede world-readable con el umask del proceso.
    try:
        os.chmod(AUTH_DB, 0o600)
    except OSError:
        pass
    return c


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# ── crypto (passwords) ───────────────────────────────────────────────────────
def _hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                            bytes.fromhex(salt), 600_000)
    return h.hex(), salt


def _verify_password(password, salt, stored_hash):
    h, _ = _hash_password(password, salt)
    return hmac.compare_digest(h, stored_hash)


# Salt fijo para el hash dummy del camino de usuario inexistente (anti-enumeración por timing).
_DUMMY_SALT = "00000000000000000000000000000000"  # 16 bytes en hex


def _dummy_verify_password(password):
    """Quema el MISMO PBKDF2 (600k) que una verificación real para un usuario INEXISTENTE, de modo
    que el tiempo de login no delate si el usuario existe (anti-enumeración por timing)."""
    _verify_password(password or "", _DUMMY_SALT, "0" * 64)
    return False


# ── TOTP (RFC 6238) ───────────────────────────────────────────────────────────
# Margen de pasos para tolerar deriva de reloj del AUTENTICADOR (el server está con NTP).
# 1 = ±30 s (RFC 6238 §5.2). No subir de más: cada paso extra multiplica los códigos válidos
# simultáneos (una ventana ±5 deja 11 códigos = 11× más fácil de adivinar). El bug de "desincronía"
# era en realidad el code vacío del loginStep (no deriva de reloj); por eso se vuelve a 1.
TOTP_WINDOW = int(os.environ.get("HCMA_TOTP_WINDOW", "1"))


def _totp(secret_b32, counter):
    pad = "=" * ((8 - len(secret_b32) % 8) % 8)
    key = base64.b32decode(secret_b32.upper() + pad)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    o = digest[-1] & 0x0f
    code = (struct.unpack(">I", digest[o:o + 4])[0] & 0x7fffffff) % 1_000_000
    return f"{code:06d}"


def new_totp_secret():
    return base64.b32encode(os.urandom(20)).decode("ascii").rstrip("=")


def totp_uri(secret, username):
    return (f"otpauth://totp/{_ISS}:{username}?secret={secret}&issuer={_ISS}"
            f"&algorithm=SHA1&digits=6&period=30")


def verify_totp(secret, code, window=TOTP_WINDOW):
    code = str(code or "").strip()
    if not secret or len(code) != 6 or not code.isdigit():
        return False
    now = int(time.time()) // 30
    for i in range(-window, window + 1):
        if hmac.compare_digest(_totp(secret, now + i), code):
            return True
    return False


def totp_offset(secret, code, max_window=12):
    """Diagnóstico: devuelve el offset en PASOS (now+i) donde calza el código, o None.

    Sirve para medir la deriva real del autenticador cuando falla el login: se escanea un rango
    más amplio (±12 pasos = ±6 min) y se reporta el offset para ver cuánto está desincronizado."""
    code = str(code or "").strip()
    if not secret or len(code) != 6 or not code.isdigit():
        return None
    now = int(time.time()) // 30
    for i in range(-max_window, max_window + 1):
        if hmac.compare_digest(_totp(secret, now + i), code):
            return i
    return None


def verify_totp_once(username, secret, code, window=TOTP_WINDOW):
    """(hallazgo 18) valida el TOTP y RECHAZA el reuso dentro de la misma ventana. El anti-reuso es
    ATÓMICO: un único UPDATE condicional (contador estrictamente mayor), así UNA sola conexión gana ante
    logins concurrentes. Returns bool (True = código válido y no reusado)."""
    code = str(code or "").strip()
    if not secret or len(code) != 6 or not code.isdigit():
        return False
    now = int(time.time()) // 30
    for i in range(-window, window + 1):
        ctr = now + i
        if hmac.compare_digest(_totp(secret, ctr), code):
            c = _db()
            try:
                cur = c.execute(
                    "UPDATE users SET last_totp_counter=? "
                    "WHERE username=? AND COALESCE(last_totp_counter,0) < ?",
                    (ctr, username, ctr))
                c.commit()
                return cur.rowcount == 1
            finally:
                c.close()
    return False


# ── store / users ──────────────────────────────────────────────────────────
def init():
    """Creates the schema and, if there are no users, the initial admin.

    Returns (username, initial_password) or (None, None). The initial password is
    `HCMA_DASH_ADMIN_PASSWORD` or a random one (must be shown only ONCE)."""
    c = _db()
    try:
        c.execute("""
            CREATE TABLE IF NOT EXISTS users (
                username      TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                salt          TEXT NOT NULL,
                role          TEXT NOT NULL DEFAULT 'viewer',
                totp_secret   TEXT,
                totp_enabled  INTEGER NOT NULL DEFAULT 0,
                enabled       INTEGER NOT NULL DEFAULT 1,
                allowed_ips   TEXT NOT NULL DEFAULT '',
                created_at    TEXT NOT NULL,
                last_login    TEXT,
                session_ttl   INTEGER,
                must_change_password INTEGER NOT NULL DEFAULT 1
            )
        """)
        c.commit()
        # migration: if the table already existed without session_ttl, add the column (per-user TTL)
        cols = [r[1] for r in c.execute("PRAGMA table_info(users)").fetchall()]
        if "session_ttl" not in cols:
            c.execute("ALTER TABLE users ADD COLUMN session_ttl INTEGER")
            c.commit()
        # mandatory password change on first login (default 1 = pending)
        if "must_change_password" not in cols:
            c.execute("ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 1")
            c.commit()
        # migration (P0 A5): PER-USER active-scheme key for real multi-signature votes.
        # The private key lives here (server-side, next to the TOTP secret) and is only used by the
        # dashboard to SIGN the vote of THAT authenticated user. The monitor verifies against the
        # public key registered in memory (governed fact).
        if "ed25519_priv_pem" not in cols:
            c.execute("ALTER TABLE users ADD COLUMN ed25519_priv_pem TEXT")
        if "ed25519_pub_hex" not in cols:
            c.execute("ALTER TABLE users ADD COLUMN ed25519_pub_hex TEXT")
        # (hallazgo 18) anti-reuso del código TOTP dentro de su ventana: guardamos el último
        # contador (paso de 30s) aceptado para ese usuario.
        if "last_totp_counter" not in cols:
            c.execute("ALTER TABLE users ADD COLUMN last_totp_counter INTEGER NOT NULL DEFAULT 0")
        c.commit()
        # login attempt log (for analysis + brute-force lockout)
        c.execute("""
            CREATE TABLE IF NOT EXISTS login_attempts (
                id      INTEGER PRIMARY KEY AUTOINCREMENT,
                ts      REAL NOT NULL,
                username TEXT NOT NULL,
                ip      TEXT NOT NULL DEFAULT '',
                success INTEGER NOT NULL CHECK(success IN (0,1)),
                event   TEXT NOT NULL DEFAULT ''
            )
        """)
        c.commit()
        if not c.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            env_pw = os.environ.get("HCMA_DASH_ADMIN_PASSWORD")
            pw = env_pw or secrets.token_urlsafe(12)
            _create_user(c, "admin", pw, "admin")
            c.commit()
            return "admin", pw if not env_pw else None
        return None, None
    finally:
        c.close()


def _create_user(c, username, password, role="viewer", allowed_ips="", session_ttl=None):
    role = normalize_role(role)
    if role not in ROLES:
        raise ValueError(f"rol inválido: {role}")
    ph, salt = _hash_password(password)
    c.execute(
        "INSERT INTO users(username,password_hash,salt,role,totp_secret,totp_enabled,"
        "enabled,allowed_ips,created_at,session_ttl) VALUES(?,?,?,?,?,0,1,?,?,?)",
        (username, ph, salt, role, None, allowed_ips, _now(), session_ttl))


def user(username):
    c = _db()
    try:
        r = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if not r:
            return None
        result = dict(r)
        result["role"] = normalize_role(result["role"])
        return result
    finally:
        c.close()


def authenticate(username, password):
    u = user(username)
    if not u or not u["enabled"]:
        return None
    if not _verify_password(password, u["salt"], u["password_hash"]):
        return None
    return u


def record_attempt(username, ip="", success=False, event=""):
    """Records a login attempt (success/failure) for analysis and brute-force lockout."""
    c = _db()
    try:
        c.execute("INSERT INTO login_attempts(ts,username,ip,success,event) VALUES(?,?,?,?,?)",
                  (time.time(), username or "", ip or "", 1 if success else 0, event or ""))
        c.commit()
    finally:
        c.close()


def failed_count(username, ip=None, window=LOGIN_FAILURE_WINDOW_SECONDS):
    """Failed attempts (password) within a window, optionally scoped to one IP.

    Se usa para el rate-limit GLOBAL suave (H6): si TODAS las IPs suman muchísimos fallos,
    se ralentiza con 429. El bloqueo duro por (username, ip) ya NO es de 1 día: ahora es
    backoff exponencial (ver is_locked / backoff_seconds)."""
    c = _db()
    try:
        cutoff = time.time() - window
        if ip:
            row = c.execute(
                "SELECT COUNT(*) FROM login_attempts WHERE username=? AND ip=? "
                "AND success=0 AND ts>=?",
                (username, ip, cutoff)).fetchone()
        else:
            row = c.execute(
                "SELECT COUNT(*) FROM login_attempts WHERE username=? AND success=0 AND ts>=?",
                (username, cutoff)).fetchone()
        return row[0]
    finally:
        c.close()


def consecutive_failures(username, ip=None):
    """Consecutive failures since the last SUCCESS (the backoff streak). A success resets it."""
    c = _db()
    try:
        if ip:
            return c.execute(
                "SELECT COUNT(*) FROM login_attempts WHERE username=? AND ip=? AND success=0 "
                "AND ts > COALESCE((SELECT MAX(ts) FROM login_attempts "
                "  WHERE username=? AND ip=? AND success=1), 0)",
                (username, ip, username, ip)).fetchone()[0]
        return c.execute(
            "SELECT COUNT(*) FROM login_attempts WHERE username=? AND success=0 "
            "AND ts > COALESCE((SELECT MAX(ts) FROM login_attempts "
            "  WHERE username=? AND success=1), 0)",
            (username, username)).fetchone()[0]
    finally:
        c.close()


def last_failure_ts(username, ip=None):
    """Timestamp of the most recent failure for (username[, ip])."""
    c = _db()
    try:
        if ip:
            row = c.execute(
                "SELECT MAX(ts) FROM login_attempts WHERE username=? AND ip=? AND success=0",
                (username, ip)).fetchone()
        else:
            row = c.execute(
                "SELECT MAX(ts) FROM login_attempts WHERE username=? AND success=0",
                (username,)).fetchone()
        return row[0]
    finally:
        c.close()


def backoff_seconds(username, ip=None):
    """Exponential backoff duration for the current streak: 2**(n-1) * BASE, capped at MAX."""
    n = consecutive_failures(username, ip=ip)
    if n <= 0:
        return 0
    return min((2 ** (n - 1)) * LOGIN_BACKOFF_BASE_SECONDS, LOGIN_BACKOFF_MAX_SECONDS)


def backoff_remaining(username, ip=None):
    """Seconds remaining in the current backoff window (0 if not locked)."""
    last = last_failure_ts(username, ip=ip)
    if last is None:
        return 0
    return max(0, backoff_seconds(username, ip=ip) - (time.time() - last))


def is_locked(username, ip=None):
    """True if the account is inside the exponential backoff window after the last failure."""
    last = last_failure_ts(username, ip=ip)
    if last is None:
        return False
    return (time.time() - last) < backoff_seconds(username, ip=ip)


def ip_failed_count(ip, window=LOGIN_FAILURE_WINDOW_SECONDS):
    """Failed logins (ANY username) from one IP within the window. Used for the per-IP lockout
    that bounds the CPU an anonymous caller can burn via PBKDF2 on non-existent usernames (which
    have no per-username backoff streak)."""
    c = _db()
    try:
        row = c.execute(
            "SELECT COUNT(*) FROM login_attempts WHERE ip=? AND success=0 AND ts>=?",
            (ip, time.time() - window)).fetchone()
        return row[0]
    finally:
        c.close()


def ip_locked(ip):
    """True if the IP has reached the per-IP failure threshold (any username)."""
    return ip_failed_count(ip) >= MAX_IP_FAILURES


def login_attempts(username=None, limit=200):
    """Login attempt log (for later analysis; optionally filter by user)."""
    c = _db()
    try:
        if username:
            rows = c.execute(
                "SELECT * FROM login_attempts WHERE username=? ORDER BY id DESC LIMIT ?",
                (username, limit)).fetchall()
        else:
            rows = c.execute("SELECT * FROM login_attempts ORDER BY id DESC LIMIT ?",
                             (limit,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        c.close()


def list_users():
    c = _db()
    try:
        rows = c.execute(
            "SELECT username,role,enabled,totp_enabled,allowed_ips,created_at,last_login,session_ttl "
            "FROM users ORDER BY username").fetchall()
        result = [dict(r) for r in rows]
        for entry in result:
            entry["role"] = normalize_role(entry["role"])
        return result
    finally:
        c.close()


def create_user(username, password, role="viewer", allowed_ips="", session_ttl=None):
    username = (username or "").strip()
    if not username or len(password or "") < 8:
        raise ValueError("usuario no vacío y contraseña >= 8 caracteres")
    c = _db()
    try:
        if c.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
            raise ValueError("el usuario ya existe")
        _create_user(c, username, password, role, allowed_ips, session_ttl)
        c.commit()
    finally:
        c.close()


def update_user(username, role=None, enabled=None, allowed_ips=None, session_ttl=None):
    c = _db()
    purge = False
    try:
        cur = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if not cur:
            raise ValueError("usuario no existe")
        role = normalize_role(cur["role"] if role is None else role)
        if role not in ROLES:
            raise ValueError(f"rol inválido: {role}")
        enabled = cur["enabled"] if enabled is None else (1 if enabled else 0)
        allowed_ips = cur["allowed_ips"] if allowed_ips is None else (allowed_ips or "")
        if session_ttl is None:
            session_ttl = cur["session_ttl"]
        else:
            session_ttl = int(session_ttl)
            if session_ttl <= 0:
                session_ttl = None  # 0/negative => NULL => use global default
        # (issue #140) no deshabilitar/degradar al último admin activo
        was_active_admin = (cur["role"] == "admin" and cur["enabled"] == 1)
        will_disable_or_demote = (enabled == 0) or (role != "admin")
        if was_active_admin and will_disable_or_demote:
            others = c.execute(
                "SELECT COUNT(*) n FROM users WHERE role='admin' AND enabled=1 AND username!=?",
                (username,)).fetchone()["n"]
            if others < 1:
                raise ValueError("no se puede deshabilitar/degradar al último admin activo")
        # (auditoría round 2) deshabilitar o cambiar de rol expulsa las sesiones activas: una
        # cookie vieja no debe heredar el rol nuevo ni seguir viva tras un disable.
        purge = (cur["enabled"] == 1 and enabled == 0) or (cur["role"] != role)
        c.execute("UPDATE users SET role=?, enabled=?, allowed_ips=?, session_ttl=? WHERE username=?",
                  (role, enabled, allowed_ips, session_ttl, username))
        c.commit()
    finally:
        c.close()
    if purge:
        destroy_sessions_for(username)


def set_password(username, password):
    if len(password or "") < 8:
        raise ValueError("contraseña >= 8 caracteres")
    ph, salt = _hash_password(password)
    c = _db()
    try:
        cur = c.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone()
        if not cur:
            raise ValueError("usuario no existe")
        c.execute("UPDATE users SET password_hash=?, salt=? WHERE username=?",
                  (ph, salt, username))
        c.commit()
    finally:
        c.close()
    # (auditoría #6) rotar la contraseña expulsa las sesiones activas: un cookie robado deja de valer.
    destroy_sessions_for(username)


def change_own_password(username, old_password, new_password, except_token=None):
    """Changes the user's own password (verifies the current one) and clears the
    must_change_password flag. Returns True or raises ValueError.

    `except_token` (opcional) preserva la sesión ACTUAL (la del dashboard que hace el cambio):
    rotar la contraseña expulsa las demás sesiones (cookie robado), sin desloguear al legítimo."""
    if len(new_password or "") < 8:
        raise ValueError("contraseña nueva >= 8 caracteres")
    u = user(username)
    if not u:
        raise ValueError("usuario no existe")
    if not _verify_password(old_password, u["salt"], u["password_hash"]):
        raise ValueError("contraseña actual incorrecta")
    ph, salt = _hash_password(new_password)
    c = _db()
    try:
        c.execute("UPDATE users SET password_hash=?, salt=?, must_change_password=0 WHERE username=?",
                  (ph, salt, username))
        c.commit()
    finally:
        c.close()
    # (auditoría #6) rotar la contraseña expulsa las sesiones activas del usuario, EXCEPTO la actual.
    destroy_sessions_for(username, except_token=except_token)
    return True


def reset_admin_password(password=None):
    """(Re)generates the admin password and leaves it in FIRST-login state: password to rotate
    (must_change_password=1) and 2FA NOT enabled (totp_secret/totp_enabled cleared). Thus the next
    login starts the 2FA setup with QR, instead of asking for a code from an old secret. Returns
    (username, password)."""
    username = "admin"
    pw = password or secrets.token_urlsafe(12)
    if user(username):
        ph, salt = _hash_password(pw)
        c = _db()
        try:
            c.execute(
                "UPDATE users SET password_hash=?, salt=?, must_change_password=1, "
                "totp_secret=NULL, totp_enabled=0 WHERE username=?",
                (ph, salt, username))
            c.commit()
        finally:
            c.close()
    else:
        c = _db()
        try:
            _create_user(c, username, pw, "admin")
            c.commit()
        finally:
            c.close()
    return username, pw


def delete_user(username, actor):
    if username == actor:
        raise ValueError("no podés eliminar tu propio usuario")
    c = _db()
    try:
        n_admin = c.execute("SELECT COUNT(*) n FROM users WHERE role='admin' AND enabled=1").fetchone()["n"]
        target = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if not target:
            raise ValueError("usuario no existe")
        if target["role"] == "admin" and n_admin <= 1:
            raise ValueError("no se puede eliminar el último admin activo")
        c.execute("DELETE FROM users WHERE username=?", (username,))
        c.commit()
    finally:
        c.close()
    # (auditoría round 2) borrar el usuario expulsa sus sesiones: una cookie vieja no autentica al
    # usuario recreado (mismo username, otro rol).
    destroy_sessions_for(username)


def ensure_totp_secret(username):
    """Returns the user's TOTP secret, generating it if it does not exist (left pending
    activation: totp_enabled=0)."""
    c = _db()
    try:
        cur = c.execute("SELECT totp_secret FROM users WHERE username=?", (username,)).fetchone()
        if not cur:
            raise ValueError("usuario no existe")
        secret = cur["totp_secret"]
        if not secret:
            secret = new_totp_secret()
            c.execute("UPDATE users SET totp_secret=? WHERE username=?", (secret, username))
            c.commit()
        return secret
    finally:
        c.close()


def enable_totp(username, secret):
    c = _db()
    try:
        c.execute("UPDATE users SET totp_secret=?, totp_enabled=1 WHERE username=?",
                  (secret, username))
        c.commit()
    finally:
        c.close()


def reset_totp(username):
    """Regenerates the TOTP secret (single-view QR access). Returns the secret and leaves
    totp_enabled=0 so the user reactivates it on their next login."""
    secret = new_totp_secret()
    c = _db()
    try:
        if not c.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
            raise ValueError("usuario no existe")
        c.execute("UPDATE users SET totp_secret=?, totp_enabled=0 WHERE username=?",
                  (secret, username))
        c.commit()
    finally:
        c.close()
    return secret


# ── per-user signing keys (P0 A5, multi-signature; nombre legacy Ed25519) ─────
# Each dashboard user has an active-scheme key pair. The private key is stored CIFRADA (AES-256-GCM) en
# auth.db, con la master key fuera de auth.db (0600). La firma la hace el dashboard para el
# usuario autenticado; la pública se registra en HCMA MEMORY (hecho gobernado `pubkey:<usuario>`)
# y el monitor verifica contra ella. Nota honesta (hallazgo 19): es multi-firma POR CLAVE POR
# VALIDADOR, pero el proceso del dashboard firma por cada usuario => NO es un quórum de firmas
# humanas independientes fuera del runtime. Independencia total = firmar en TTY/otro UID (follow-up).
def ensure_ed25519(username):
    """Ensures `username` has an active-scheme key pair (generates it the first time). Returns the public key
    in hex. The private key is persisted CIFRADA en auth.db (server-side, como el TOTP secret)."""
    c = _db()
    try:
        cur = c.execute("SELECT ed25519_priv_pem, ed25519_pub_hex FROM users WHERE username=?",
                        (username,)).fetchone()
        if not cur:
            raise ValueError("usuario no existe")
        if cur["ed25519_priv_pem"] and cur["ed25519_pub_hex"]:
            return cur["ed25519_pub_hex"]
        import multisignatures as FM
        priv_pem, pub_hex = FM.generate_key_pair()
        c.execute("UPDATE users SET ed25519_priv_pem=?, ed25519_pub_hex=? WHERE username=?",
                  (_encrypt_priv(priv_pem), pub_hex, username))
        c.commit()
        return pub_hex
    finally:
        c.close()


def pubkey_hex_for(username):
    """Active-scheme public key of `username` (generating it if missing). None if the user does not exist."""
    try:
        return ensure_ed25519(username)
    except ValueError:
        return None


def sign_vote(username, domain, proposal_hash, ts_exp):
    """Signs a vote (domain + hash_propuesta + author + expiration) with the user's private key.
    Returns the hex signature. Raises if the user has no key (should not happen after ensure).
    La privada se descifra en el momento (clave en reposo cifrada, ver _decrypt_priv)."""
    c = _db()
    try:
        cur = c.execute("SELECT ed25519_priv_pem FROM users WHERE username=?",
                        (username,)).fetchone()
        if not cur or not cur["ed25519_priv_pem"]:
            raise ValueError(f"usuario '{username}' sin clave de firma (esquema activo)")
        priv_pem = _decrypt_priv(cur["ed25519_priv_pem"])
    finally:
        c.close()
    import multisignatures as FM
    return FM.sign_vote(domain, proposal_hash, username, ts_exp, priv_pem)


def touch_login(username):
    c = _db()
    try:
        c.execute("UPDATE users SET last_login=? WHERE username=?", (_now(), username))
        c.commit()
    finally:
        c.close()


# ── sessions (in memory) ─────────────────────────────────────────────────────
def session_ttl_for(username):
    """Effective session TTL for a user (their `session_ttl` or the global default).

    Acotado por MAX_SESSION_TTL: el dashboard no puede pedir un TTL arbitrariamente grande."""
    u = user(username)
    if u and u.get("session_ttl"):
        try:
            ttl = int(u["session_ttl"])
            return max(60, min(ttl, MAX_SESSION_TTL))
        except (ValueError, TypeError):
            pass
    return min(SESSION_TTL, MAX_SESSION_TTL)


def create_session(username):
    ttl = session_ttl_for(username)
    token = secrets.token_urlsafe(32)
    now = time.time()
    with _sessions_lock:
        _SESSIONS[token] = {"username": username, "expires": now + ttl, "ttl": ttl,
                            "max_expires": now + SESSION_MAX_AGE}
        _gc_sessions()
    return token


def get_session(token):
    """Devuelve la sesión de `token`, aplicando timeout por INACTIVIDAD + tope absoluto.

    Auditoría #6: `expires` se renueva en cada acceso (deslizante), PERO `max_expires` es un techo
    ABSOLUTO fijado al crear la sesión: por más actividad que haya, la sesión cae a los
    SESSION_MAX_AGE segundos. Así un cookie robado usado cada tanto no vive indefinidamente."""
    with _sessions_lock:
        s = _SESSIONS.get(token)
        if not s:
            return None
        now = time.time()
        if s["expires"] < now or s.get("max_expires", 0) < now:
            _SESSIONS.pop(token, None)
            return None
        s["expires"] = now + s["ttl"]  # deslizante: renueva la ventana de inactividad
        return s


def destroy_sessions_for(username, except_token=None):
    """Purga TODAS las sesiones de `username` (p.ej. tras rotar la contraseña: un cookie robado
    deja de valer de inmediato).

    `except_token` (opcional) preserva UNA sesión —la actual— para no desloguear a quien rota su
    PROPIA contraseña desde el dashboard."""
    with _sessions_lock:
        for t in [t for t, s in _SESSIONS.items()
                  if s.get("username") == username and t != except_token]:
            _SESSIONS.pop(t, None)


def destroy_session(token):
    with _sessions_lock:
        _SESSIONS.pop(token, None)


def _gc_sessions():
    now = time.time()
    with _sessions_lock:
        for t in [t for t, s in _SESSIONS.items() if s["expires"] < now]:
            _SESSIONS.pop(t, None)


# ── IP allowlist ──────────────────────────────────────────────────────────
def check_ip(u, ip):
    """True if `ip` is allowed for `u`. Empty `allowed_ips` = allow all."""
    al = (u.get("allowed_ips") or "").strip()
    if not al:
        return True
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for entry in al.split(","):
        entry = entry.strip()
        if not entry:
            continue
        try:
            net = ipaddress.ip_network(entry, strict=False)
            if net.version == addr.version and addr in net:
                return True
        except ValueError:
            if entry == ip:
                return True
    return False


def can_act(role):
    return normalize_role(role) in ("admin", "user")


def can_admin(role):
    return role == "admin"
