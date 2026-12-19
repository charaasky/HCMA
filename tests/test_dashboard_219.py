"""Regression (#219): higiene de auth, evicción de TTL y SSRF en ingesta de URLs."""
import os
import sys
import threading
from pathlib import Path
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "architecture" / "dashboard"))
import auth
import app


def _setup_auth(tmp_path, monkeypatch):
    monkeypatch.setattr(auth, "AUTH_DB", str(tmp_path / "auth.db"))
    monkeypatch.setenv("HCMA_DASH_ADMIN_PASSWORD", "admin-pass")
    auth.init()


def test_set_password_forces_rotation(tmp_path, monkeypatch):
    _setup_auth(tmp_path, monkeypatch)
    auth.create_user("alice", "password1", "user")
    auth.change_own_password("alice", "password1", "newpassword1")
    assert auth.user("alice")["must_change_password"] == 0
    auth.set_password("alice", "temppassword1")
    assert auth.user("alice")["must_change_password"] == 1


def test_reset_totp_purges_sessions_and_resets_counter(tmp_path, monkeypatch):
    _setup_auth(tmp_path, monkeypatch)
    auth.create_user("alice", "password1", "user")
    auth.enable_totp("alice", auth.ensure_totp_secret("alice"))
    c = auth._db()
    c.execute("UPDATE users SET last_totp_counter=123 WHERE username='alice'")
    c.commit(); c.close()
    destroyed = []
    monkeypatch.setattr(auth, "destroy_sessions_for", lambda u: destroyed.append(u))
    auth.reset_totp("alice")
    assert destroyed == ["alice"]
    c = auth._db()
    row = c.execute("SELECT totp_enabled, last_totp_counter FROM users WHERE username='alice'").fetchone()
    c.close()
    assert row["totp_enabled"] == 0 and row["last_totp_counter"] == 0


def test_ttl_evict_skips_locked_locks(monkeypatch):
    app._TTL_CACHE.clear()
    app._TTL_LOCKS.clear()
    monkeypatch.setattr(app, "_TTL_MAX_ENTRIES", 2)
    app._TTL_CACHE["a"] = (1.0, "va")
    app._TTL_CACHE["b"] = (2.0, "vb")
    app._TTL_CACHE["c"] = (3.0, "vc")
    lk_a = threading.Lock()
    lk_a.acquire()  # en uso: la evicción NO debe tocarlo (single-flight)
    app._TTL_LOCKS["a"] = lk_a
    app._TTL_LOCKS["b"] = threading.Lock()
    app._TTL_LOCKS["c"] = threading.Lock()
    app._ttl_evict()
    try:
        assert "a" in app._TTL_CACHE  # lock en uso: se omite
        assert "b" not in app._TTL_CACHE  # el más viejo NO tomado se evicta
        assert "a" in app._TTL_LOCKS
        assert "b" not in app._TTL_LOCKS
    finally:
        lk_a.release()


def test_fetch_url_text_blocks_private_ip():
    # 127.0.0.1 es loopback: _public_addrs devuelve [] → OSError "destination not allowed" (fail-closed).
    text, err = app._fetch_url_text("http://127.0.0.1/")
    assert text == "" and err != ""
