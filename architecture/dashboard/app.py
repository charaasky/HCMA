#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""HCMA architecture dashboard (stdlib only: http.server + sqlite3 + json).

Visualizes telemetry (tokens, cost, latency, bottlenecks) and allows administrative tasks over
memory (governed deletion, statistics, logs).

Usage:
    python3 app.py                    # serves on http://localhost:8787 (localhost-only)

Configuration (environment variables):
    HCMA_DASH_HOST           bind address (default 127.0.0.1 = localhost-only). Set it to the
                             VPN interface IP for VPN-only remote access. Do NOT use 0.0.0.0:
                             the dashboard is a governance control plane.
    HCMA_DASH_PORT           port (default 8787)
    HCMA_DASH_TELEMETRY_DB   SQLite telemetry (default: ./telemetry.db)
    HCMA_DASH_MEMORY_DB      HCMA SQLite memory (optional; the orchestrator's ARQ_MEMORIA_DB)
    HCMA_DASH_LLM_CACHE_DIR  historical llm_cache (default: ../scripts/llm_cache)

To populate it from the orchestrator, run the orchestrator with:
    ARQ_TELEMETRY_DB=... ARQ_MEMORIA_DB=...  (see README.md)
"""
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import sqlite3  # noqa: F401
import ssl
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
# (#228) el estado MUTABLE del dashboard (certs, telemetry, auth.db, llm_config.json) vive fuera del
# repo en /var/lib/hcma-dashboard/ (propiedad del dashboard); el CÓDIGO acá queda root:root 0644.
# En dev/tests sin HCMA_DASH_STATE_DIR se cae a HERE (comportamiento previo).
STATE_DIR = os.environ.get("HCMA_DASH_STATE_DIR", HERE)
SCRIPTS = os.path.join(HERE, "..", "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from telemetry import Telemetry  # noqa: E402
import skills  # noqa: E402, F401
import auth  # noqa: E402
import llm_config  # noqa: E402
import llm_gateway  # noqa: E402
import observabilidad  # noqa: E402
import hcma_services  # noqa: E402
import egress_metrics  # noqa: E402
import llm_egress_client  # noqa: E402, F401
import vm_config  # noqa: E402

PORT = int(os.environ.get("HCMA_DASH_PORT", "8787"))
# Localhost-only by default: the dashboard is a governance control plane (signing, quorum,
# incident handling). Remote access goes through a VPN/SSH tunnel to 127.0.0.1, or by setting
# HCMA_DASH_HOST to the VPN interface IP. Binding 0.0.0.0 re-exposes the pre-#29 surface.
HOST = os.environ.get("HCMA_DASH_HOST", "127.0.0.1")

# Content-Security-Policy (issue #15 / #119 / #178). 'unsafe-eval' was REMOVED (issue #119): the
# frontend's own JS uses no eval/new Function. 'unsafe-inline' in script-src was REMOVED (issue
# #178): the 49 inline onclick/oninput/onchange handlers injected via innerHTML were replaced by a
# delegated listener (data-action + addEventListener) in dashboard.js, so no inline script/event
# handler is emitted anymore. style-src keeps 'unsafe-inline' for inline style="" attributes (CSS
# injection, lower risk than XSS; pending a stylesheet refactor). Meaningful protections:
# connect-src 'self' (blocks exfiltration of TOTP secrets / API keys), object-src 'none' and
# default-src 'self'.
CSP = (
    "default-src 'self'; "
    "script-src 'self' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "font-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'self'"
)
MAX_BODY_BYTES = 1 << 20  # 1 MiB: cap on request bodies (DoS: _read_json must not read unbounded bytes)

# Host/Origin allowlist (issue #127): the dashboard serves same-origin; reject requests whose
# Host/Origin hostname is not the bind address or a loopback alias (anti DNS-rebinding + CSRF).
_ALLOWED_HOSTS = {HOST.lower().strip("[]"), "localhost", "127.0.0.1", "::1"}

# ── gateway rate limiting (issue #31) ────────────────────────────────────────────
# The /v1 gateway key is shared by all clients, so without a rate limit anyone with the key
# can burn the provider credit. Sliding-window limiter (in-memory, thread-safe): per-IP + global.
_GATEWAY_RATE_WINDOW = 60.0
_GATEWAY_RATE_PER_IP = max(1, int(os.environ.get("HCMA_GATEWAY_RATE_PER_IP", "60")))
_GATEWAY_RATE_GLOBAL = max(1, int(os.environ.get("HCMA_GATEWAY_RATE_GLOBAL", "600")))
_GATEWAY_RATE_LOCK = threading.Lock()
_GATEWAY_RATE_IP = {}       # ip -> deque[monotonic ts]
_GATEWAY_RATE_ALL = deque()  # deque[monotonic ts]
# (hallazgo: fuga de memoria) el dict ip->deque crecía sin límite con IPs distintas: un cliente
# con la clave compartida podía retener cientos de MB. Tope duro de entradas por IP.
_GATEWAY_RATE_MAX_IPS = max(1, int(os.environ.get("HCMA_GATEWAY_RATE_MAX_IPS", "20000")))


def _gc_gateway_ips():
    """Borra las entradas con cola vacía y, si sigue por encima del tope, la menos activa.
    O(n) con n acotado por _GATEWAY_RATE_MAX_IPS; solo se llama al incorporar una IP nueva."""
    for k in [k for k, v in _GATEWAY_RATE_IP.items() if not v]:
        del _GATEWAY_RATE_IP[k]
    if len(_GATEWAY_RATE_IP) >= _GATEWAY_RATE_MAX_IPS:
        victim = min(_GATEWAY_RATE_IP, key=lambda k: (len(_GATEWAY_RATE_IP[k]),
                                                      _GATEWAY_RATE_IP[k][0]))
        del _GATEWAY_RATE_IP[victim]


def _gateway_rate_limited(ip):
    """True if the gateway request must be rejected (429) under the sliding-window rate limit."""
    now = time.monotonic()
    with _GATEWAY_RATE_LOCK:
        q = _GATEWAY_RATE_IP.get(ip)
        if q is None:
            if len(_GATEWAY_RATE_IP) >= _GATEWAY_RATE_MAX_IPS:
                _gc_gateway_ips()
            q = deque()
            _GATEWAY_RATE_IP[ip] = q
        else:
            while q and q[0] < now - _GATEWAY_RATE_WINDOW:
                q.popleft()
            if not q:
                # (issue #219) cola vacía: reinsertar una deque FRESCA (no la desvinculada) para que
                # la primera petición tras inactividad quede contabilizada por IP.
                q = deque()
                _GATEWAY_RATE_IP[ip] = q
        while _GATEWAY_RATE_ALL and _GATEWAY_RATE_ALL[0] < now - _GATEWAY_RATE_WINDOW:
            _GATEWAY_RATE_ALL.popleft()
        if len(q) >= _GATEWAY_RATE_PER_IP or len(_GATEWAY_RATE_ALL) >= _GATEWAY_RATE_GLOBAL:
            return True
        q.append(now)
        _GATEWAY_RATE_ALL.append(now)
        return False
TELEMETRY_DB = os.environ.get("HCMA_DASH_TELEMETRY_DB", os.path.join(HERE, "telemetry.db"))
MEMORY_DB = os.environ.get("HCMA_DASH_MEMORY_DB", "")
# The monitor's GOVERNANCE socket for HUMAN ACTIONS (review/patch/rehabilitate incidents). In
# production the dashboard does NOT write the store: it sends the op to the monitor (single writer)
# over this separate socket (allowlist of human ops).
MONITOR_SOCK = os.environ.get("HCMA_MONITOR_SOCK", "/run/hcma/gobernanza.sock")
LLM_CACHE_DIR = os.environ.get("HCMA_DASH_LLM_CACHE_DIR", os.path.join(SCRIPTS, "llm_cache"))
INDEX = os.path.join(HERE, "index.html")
STATIC_ASSETS = {
    "/assets/dashboard.css": ("dashboard.css", "text/css; charset=utf-8"),
    "/assets/catalogs.js": ("catalogs.js", "application/javascript; charset=utf-8"),
    "/assets/dashboard.js": ("dashboard.js", "application/javascript; charset=utf-8"),
}
ERROR_LEDGER = os.environ.get("HCMA_DASH_ERROR_LEDGER", os.path.join(HERE, "errores.log"))
EGRESS_LOG = os.environ.get("HCMA_DASH_EGRESS_LOG", os.path.join(HERE, "egreso.log"))
# Métricas/trazas del egreso del gateway LLM: ring + JSONL persistido; los errores van además al
# ledger común (aparecen en "Errores recientes" con su trace_id).
egress_metrics.configure(log=EGRESS_LOG, error_ledger=ERROR_LEDGER)

COOKIE_NAME = "hcma_session"
TLS = False

tel = Telemetry(TELEMETRY_DB)


import _app_cache as _ac  # noqa: E402
import _app_decisions as _adc  # noqa: E402
import _app_doc_ingest as _ad  # noqa: E402
import _app_handler_actions as _aha  # noqa: E402
import _app_monitor_bridge as _amb  # noqa: E402
import _app_views as _av  # noqa: E402
from _app_decisions import (  # noqa: E402, F401
    _classify_mutation_lane,
    _memory_decisions,
    _memory_mutations,
)
from _app_cache import (  # noqa: E402, F401
    _HEAVY_LOCK,
    _TTL_CACHE,
    _TTL_LOCK,
    _TTL_LOCKS,
    _TTL_MAX_ENTRIES,
    _serial,
    _ttl,
    _ttl_evict,
)
from _app_doc_ingest import (  # noqa: E402, F401
    CHUNK_THRESHOLD,
    MAX_PDF_BYTES,
    MAX_PDF_CHARS,
    MAX_URL_BYTES,
    MAX_URL_CHARS,
    _BOOK_REF_RE,
    _NoRedirect,
    _PinnedPublicHTTPConnection,
    _PinnedPublicHTTPHandler,
    _PinnedPublicHTTPSHandler,
    _REF_RE_CAP,
    _chunk_text,
    _decode_text,
    _extract_document,
    _extract_pdf_text,
    _fetch_url_text,
    _ingest_document,
    _ingest_pdf,
    _is_private_ip,
    _reference,
    _strip_html,
)
from _app_handler_actions import _HandlerActionsMixin  # noqa: E402
from _app_monitor_bridge import (  # noqa: E402, F401
    _ULTIMO_FORECAST,
    _action_directa_via_monitor,
    _actions_gobernadas,
    _delete_fact_via_monitor,
    _delete_key,
    _delete_via_monitor,
    _incident_op_via_monitor,
    _incidentes,
    _inventory,
    _inventory_manifest,
    _mcp,
    _n_users_active,
    _patch_and_rehabilitate_via_monitor,
    _persist_forecast,
    _promote_claim_via_monitor,
    _propose_action_governed_via_monitor,
    _propose_revocation_via_monitor,
    _ratify_skill_via_monitor,
    _register_pubkey_via_monitor,
    _rehabilitar_directo_via_monitor,
    _rename_api_fields,
    _restore_fact_via_monitor,
    _set_quorum_revocation_via_monitor,
    _tool_action_via_monitor,
    _tools,
    _vote_action_governed_via_monitor,
    _vote_revocation_via_monitor,
    _write_fact_via_monitor,
)
from _app_views import (  # noqa: E402, F401
    RESOURCES,
    TRUSTED_SOURCES,
    _CPU_PREV,
    _EVENTS_CACHE,
    _SOC_CACHE,
    _components,
    _components_raw,
    _cpu_delta,
    _d3_status,
    _egreso,
    _events_compute,
    _fjson,
    _flags,
    _integrity_cached,
    _magnitud,
    _memory,
    _memory_documentos,
    _memory_events,
    _memory_facts,
    _memory_integrity,
    _memory_key_history,
    _memory_lineage,
    _memory_logs,
    _memory_soc,
    _memory_stats,
    _memory_tree,
    _observabilidad,
    _processes_hcma,
    _provenance_commit,
    _reconciliation,
    _resources_thread,
    _revocations_pending,
    _sample_resources,
    _series_resources,
    _series_resources_raw,
    _skills,
    _soc_delta_keys,
    _soc_full_scan,
    _soc_result,
    _soc_scan_one,
    _system,
    _type,
    _verify_chain,
)


def _ssl_context():
    """TLS context with a self-signed certificate (generated once with openssl).

    HCMA_DASH_NO_TLS=1 forces plain HTTP (for local development/tests only). Otherwise the
    dashboard FAILS CLOSED: if the certificate cannot be loaded/generated, the server aborts
    instead of silently degrading to plain HTTP (which would expose the control plane)."""
    if os.environ.get("HCMA_DASH_NO_TLS") == "1":
        return None
    cert = os.path.join(STATE_DIR, "hcma-dashboard.crt")
    key = os.path.join(STATE_DIR, "hcma-dashboard.key")
    try:
        if not (os.path.exists(cert) and os.path.exists(key)):
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", key,
                 "-out", cert, "-days", "365", "-nodes", "-subj", "/CN=hcma-dashboard"],
                check=True, capture_output=True, timeout=90)
            os.chmod(key, 0o600)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        return ctx
    except Exception as e:
        raise RuntimeError(
            f"could not load/generate the dashboard TLS certificate ({e}); refusing to serve "
            "plain HTTP (set HCMA_DASH_NO_TLS=1 only for local development)") from e


def _public_user(u):
    return {"username": u["username"], "role": u["role"],
            "totp_enabled": bool(u["totp_enabled"]),
            "must_change_password": bool(u.get("must_change_password")),
            "session_ttl": u.get("session_ttl") or auth.SESSION_TTL}


def _cookie_header(token):
    flags = "Path=/; HttpOnly; SameSite=Strict"
    if TLS:
        flags += "; Secure"
    if token:
        ttl = auth.SESSION_TTL
        s = auth.get_session(token)
        if s and s.get("ttl"):
            ttl = s["ttl"]
        return f"{COOKIE_NAME}={token}; {flags}; Max-Age={ttl}"
    return f"{COOKIE_NAME}=; {flags}; Max-Age=0"




# ── Rate limit + concurrency cap para /api/domain/fabricate (LLM + pdflatex) ──
# (revisión Fable 5.2, A1): un operador autenticado no debe saturar el dashboard. Estado en
# memoria (se resetea con el proceso); suficiente para el plano de control single-process.
import threading as _threading
import time as _time

_FABRICAR_SEM = _threading.Semaphore(2)   # max 2 fabricaciones concurrentes
_FABRICAR_LOCK = _threading.Lock()
_FABRICAR_RECENT = {}                       # username -> [ts, ...]
_FABRICAR_WINDOW_SEC = 60.0
_FABRICAR_MAX_PER_WINDOW = 5


def _fabricar_rate_ok(username):
    """Sliding-window per-user rate limit. Returns True si permite (y registra el intento)."""
    now = _time.time()
    with _FABRICAR_LOCK:
        ts = [t for t in _FABRICAR_RECENT.get(username, []) if now - t < _FABRICAR_WINDOW_SEC]
        if len(ts) >= _FABRICAR_MAX_PER_WINDOW:
            _FABRICAR_RECENT[username] = ts
            return False
        ts.append(now)
        _FABRICAR_RECENT[username] = ts
    return True


class Handler(_HandlerActionsMixin, BaseHTTPRequestHandler):
    # (issue #219) corta Slowloris al leer cabeceras/cuerpo (30s). No corta la generación LLM
    # (ocurre en memoria vía llm_gateway con su propio timeout); solo el socket de la petición.
    timeout = 30.0

    def log_message(self, fmt, *args):
        pass  # silence the standard access log

    def handle(self):
        try:
            super().handle()
        except (BrokenPipeError, ConnectionResetError):
            # cliente cerró la conexión (reinicio/navegación/refresco): benigno, NO se registra
            raise
        except Exception as e:
            observabilidad.register_error(
                "dashboard", e,
                f"{getattr(self, 'command', '?')} {getattr(self, 'path', '?')}", ERROR_LEDGER)
            raise  # no cambia el comportamiento: stderr/journal sigue teniendo el traceback

    def parse_request(self):
        """Anti DNS-rebinding: valida el Host DESPUÉS de parsear la request (cuando
        `self.headers`/`self.path` ya existen). Host inválido → 400 y cierre."""
        if not super().parse_request():
            return False
        if not self._host_ok():
            self.send_response(400)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return False
        return True

    def _send(self, status, payload, cookie=None):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        # (revisión de seguridad) sin CORS: el dashboard es same-origin (HTML y /api los sirve el
        # mismo server). Antes se emitía Access-Control-Allow-Origin: * en TODA respuesta, dejando
        # leer las respuestas no-credenciadas a cualquier origen.
        # (timeout por inactividad, auditoría #6) renovar la cookie (Max-Age) en cada respuesta
        # autenticada; sin esto el navegador borra la cookie a las `ttl` del login aunque el server
        # siga deslizando la sesión.
        if cookie is None and getattr(self, "_session_tok", None):
            cookie = _cookie_header(self._session_tok)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self):
        if not os.path.exists(INDEX):
            self._send(404, {"error": "index.html not found"})
            return
        with open(INDEX, "rb") as index:
            body = index.read()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("Pragma", "no-cache")
        self.send_header("Expires", "0")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_asset(self, path):
        filename, content_type = STATIC_ASSETS[path]
        try:
            with open(os.path.join(HERE, "assets", filename), "rb") as asset:
                body = asset.read()
        except FileNotFoundError:
            return self._send(404, {"error": "Asset not found"})
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # ── authentication / RBAC ────────────────────────────────────────────────
    def _read_json(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if n <= 0:
                return {}
            if n < 0 or n > MAX_BODY_BYTES:
                # Reject oversized bodies instead of reading unbounded bytes (DoS).
                return {}
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception:
            return {}

    def _session_token(self):
        headers = getattr(self, "headers", None)
        cookie = headers.get("Cookie", "") if headers is not None else ""
        for part in cookie.split(";"):
            k, _, v = part.strip().partition("=")
            if k == COOKIE_NAME:
                return v
        return None

    def _current_user(self):
        tok = self._session_token()
        s = auth.get_session(tok) if tok else None
        return auth.user(s["username"]) if s else None

    def _host_ok(self):
        """Anti DNS-rebinding: the Host header hostname must be the bind address or a loopback
        alias. A foreign Host (attacker.com resolving to 127.0.0.1) is rejected."""
        h = (self.headers.get("Host") or "").strip().lower()
        if not h:
            return False
        if h.startswith("["):
            end = h.find("]")
            if end == -1:
                return False  # Host tipo '[::1' sin ']' → inválido
            host = h[1:end]
        else:
            host = h.split(":")[0]
        return host in _ALLOWED_HOSTS

    def _origin_ok(self):
        """Anti CSRF (defense-in-depth on SameSite=Strict): a cross-origin Origin is rejected.
        Requests without an Origin header (curl/CLI) pass here and rely on Host + SameSite."""
        origin = (self.headers.get("Origin") or "").strip()
        if not origin:
            return True
        try:
            host = (urlparse(origin).hostname or "").lower()
        except ValueError:
            return False
        return host in _ALLOWED_HOSTS

    def _authorized(self):
        u = self._current_user()
        if u is None:
            self._send(401, {"ok": False, "error": "Not authenticated"})
            return False
        if not u.get("enabled"):
            self._send(403, {"ok": False, "error": "User disabled"})
            return False
        if not auth.check_ip(u, self.client_address[0]):
            self._send(403, {"ok": False, "error": "IP address not authorized"})
            return False
        self._user = u
        # (issue #53) must_change_password is a SERVER-side gate, not just a UI hint. Until the
        # user rotates the password, only the self-service change endpoint stays reachable.
        if u.get("must_change_password") and urlparse(self.path).path != "/api/change_own_password":
            self._send(403, {"ok": False, "error": "password change required",
                             "must_change_password": True})
            return False
        # (timeout por inactividad, auditoría #6) renovar la cookie en la respuesta autenticada
        self._session_tok = self._session_token()
        return True

    def _require_admin(self):
        if self._user.get("role") != "admin":
            self._send(403, {"ok": False, "error": "Admin role required"})
            return False
        return True

    def _can_act(self):
        if not auth.can_act(self._user.get("role")):
            self._send(403, {"ok": False, "error": "Viewer role: read-only access"})
            return False
        return True



    def do_GET(self):
        path = urlparse(self.path).path
        # The SPA is ALWAYS served (no auth): login is handled by the JS via /api/me.
        if path == "/":
            return self._send_html()
        if path in STATIC_ASSETS:
            return self._send_asset(path)
        if path == "/api/me":
            u = self._current_user()
            if u is None:
                return self._send(401, {"ok": False, "error": "Not authenticated"})
            if not u.get("enabled") or not auth.check_ip(u, self.client_address[0]):
                return self._send(403, {"ok": False, "error": "access denied"})
            return self._send(200, {"ok": True, "user": _public_user(u)})
        if path == "/v1/models":
            if not self._gateway_authorized():
                return
            return self._send(200, llm_gateway.list_models())
        if not self._authorized():
            return
        if path == "/api/users":
            if not self._require_admin():
                return
            return self._send(200, {"users": auth.list_users()})
        if path == "/api/login_attempts":
            if not self._require_admin():
                return
            return self._send(200, {"attempts": auth.login_attempts(),
                                    "backoff_base_seconds": auth.LOGIN_BACKOFF_BASE_SECONDS,
                                    "backoff_max_seconds": auth.LOGIN_BACKOFF_MAX_SECONDS})
        if path == "/api/overview":
            # TTL cache: tel.overview/timeline + _memory_stats (re-hashea la cadena completa)
            # son caros y se repiten cada poll del frontend. Cache 5s evita re-scanear 75k filas.
            return self._send(200, _ttl("overview", 30.0, lambda: {
                "telemetry": tel.overview(),
                "memory": _memory_stats(),
                "timeline": tel.timeline(),
                "system": _system(),
                "errors": observabilidad.read_errors(ERROR_LEDGER),
                "research_mode": os.environ.get("HCMA_MODE") == "research"}))
        if path == "/api/chat/clarifications":
            return self._chat_clarifications()
        if path == "/api/forecast":
            # Señal ADVISORY de drift sobre la telemetría de detección (evasion/contaminacion).
            # Se calcula con el baseline EWMA y se persiste como observed (no promovible) si cambió.
            import forecast as FC
            signal = FC.forecast_signal(TELEMETRY_DB, metrica="conteo",
                                        call_types=("evasion", "contaminacion"),
                                        granularidad="hora", metodo="ewma")
            if signal is None:
                return self._send(200, {"ok": True, "signal": None, "nota": "series too short"})
            persisted = _persist_forecast(signal)
            return self._send(200, {"ok": True, "signal": signal, "persistido": persisted})
        if path == "/api/models":
            return self._send(200, {"models": tel.per_model(), "types": tel.per_type()})
        if path == "/api/latency":
            return self._send(200, {"latency": tel.latency(), "slowest": tel.slowest(),
                                    "per_model": tel.latency_per_model()})
        if path == "/api/evasion":
            return self._send(200, {"evasion": tel.evasion_breakdown(),
                                    "events": tel.evasion_events(),
                                    "contaminacion": tel.contaminacion_events()})
        if path.startswith("/api/memory"):
            if path == "/api/memory/revocations":
                # (dictamen Fable #12) un validador NO-admin debe ver las propuestas que puede votar
                # (no votar a ciegas). Se filtra a lo que puede tocar y no es su propia propuesta.
                if not self._can_act():
                    return
                return self._send(200, self._revocaciones_visibles())
            if path == "/api/memory/decisions":
                if not self._can_act():
                    return
                return self._send(200, _memory_decisions(
                    user=(self._user or {}).get("username"),
                    is_admin=((self._user or {}).get("role") == "admin"),
                ))
            # Auditoría de memoria: lista TODOS los hechos (incluidos los PRIVADOS de cada usuario,
            # `u:<dueño>:*`). Solo el admin (operador de confianza: borrado legal, SOC). Un usuario
            # no-admin consulta lo suyo + lo público por el chat (recall con alcance), no acá.
            if not self._require_admin():
                return
        if path == "/api/memory":
            q = parse_qs(urlparse(self.path).query).get("q", [""])[0]
            if not q:
                return self._send(200, _ttl("memory", 30.0, lambda: {
                    "stats": _memory_stats(), "facts": _memory_facts(q), "logs": _memory_logs()}))
            return self._send(200, {"stats": _memory_stats(),
                                    "facts": _memory_facts(q),
                                    "logs": _memory_logs()})
        if path == "/api/memory/events":
            qs = parse_qs(urlparse(self.path).query)
            try:
                limit = max(1, min(2000, int(qs.get("limit", ["500"])[0])))
            except ValueError:
                limit = 500
            try:
                before_seq = int(qs.get("before_seq", ["0"])[0]) or None
            except ValueError:
                before_seq = None
            return self._send(200, _ttl("memory_events:%d:%s" % (limit, before_seq or 0),
                                         120.0, lambda: _memory_events(limit, before_seq)))
        if path == "/api/memory/mutations":
            qs = parse_qs(urlparse(self.path).query)
            try:
                limit = max(1, min(2000, int(qs.get("limit", ["500"])[0])))
            except ValueError:
                limit = 500
            try:
                before_seq = int(qs.get("before_seq", ["0"])[0]) or None
            except ValueError:
                before_seq = None
            return self._send(200, _memory_mutations(limit, before_seq))
        if path == "/api/memory/key":
            qs = parse_qs(urlparse(self.path).query)
            return self._send(200, _memory_key_history(qs.get("key", [""])[0]))
        if path == "/api/memory/lineage":
            qs = parse_qs(urlparse(self.path).query)
            try:
                version = int(qs.get("version", ["0"])[0])
            except ValueError:
                version = 0
            direction = qs.get("dir", ["up"])[0]
            return self._send(200, _ttl("memory_lineage:%d:%s" % (version, direction), 60.0,
                                        lambda: _memory_lineage(version, direction)))
        if path == "/api/memory/tree":
            qs = parse_qs(urlparse(self.path).query)
            key = qs.get("key", [""])[0]
            return self._send(200, _ttl("memory_arbol:%s" % key, 60.0, lambda: _memory_tree(key)))
        if path == "/api/memory/documents":
            return self._send(200, _ttl("memory_documentos", 30.0, _memory_documentos))
        if path == "/api/memory/soc":
            return self._send(200, _ttl("memory_soc", 300.0, _memory_soc))
        if path == "/api/memory/revocations":
            return self._send(200, _revocations_pending())
        if path == "/api/memory/integrity":
            return self._send(200, _memory_integrity())
        if path == "/api/skills":
            return self._send(200, _skills())
        if path == "/api/components":
            return self._send(200, {"components": _components()})
        if path == "/api/system":
            return self._send(200, _system())
        if path == "/api/errors":
            return self._send(200, {"errors": observabilidad.read_errors(ERROR_LEDGER)})
        if path == "/api/services":
            return self._send(200, hcma_services.service_status())
        if path == "/api/egress":
            try:
                v = int(parse_qs(urlparse(self.path).query).get("window", ["3600"])[0])
            except ValueError:
                v = 3600
            return self._send(200, _egreso(v if v in (300, 3600, 86400) else 3600))
        if path == "/api/vm/config":
            return self._send(200, vm_config.vm_config_actual())
        if path == "/api/observability":
            return self._send(200, _observabilidad())
        if path == "/api/reconciliation":
            return self._send(200, _reconciliation())
        if path in ("/api/incidents", "/api/incident_lifecycle"):
            return self._send(200, _incidentes())
        if path in ("/api/tools", "/api/tool_lifecycle"):
            return self._send(200, _tools())
        if path == "/api/mcp":
            return self._send(200, _mcp())
        if path == "/api/actions":
            return self._send(200, _actions_gobernadas())
        if path == "/api/inventory":
            return self._send(200, _inventory())
        if path == "/api/llm/config":
            return self._send(200, llm_config.masked())
        if path == "/api/llm/gateway_key":
            if not self._require_admin():
                return
            return self._send(200, {"ok": True, "gateway_key": llm_config.gateway_key()})
        if path == "/api/llm/models":
            return self._llm_models()
        if path == "/api/health":
            return self._send(200, {"ok": True, "telemetry_db": TELEMETRY_DB,
                                    "memory_db": MEMORY_DB or None})
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        # DASHBOARD READ-ONLY (Fable opinion): does NOT mutate evidence. CONTROLLED exception:
        # /api/incident_lifecycle/rehabilitate and /api/tool_lifecycle/action are HUMAN governance ACTIONS, not
        # evidence mutations; they go over the MONITOR (single writer) via socket and are recorded in
        # the journal as attributable transitions. The `viewer` role cannot execute them.
        path = urlparse(self.path).path
        if path == "/api/login":
            return self._login()
        if path == "/api/logout":
            return self._logout()
        if path == "/v1/chat/completions":
            if not self._gateway_authorized():
                return
            return self._llm_gateway_chat()
        if not self._authorized():
            return
        if not self._origin_ok():
            return self._send(403, {"ok": False, "error": "cross-origin request rejected"})
        if path == "/api/llm/gateway_key/regenerate":
            if not self._require_admin():
                return
            return self._llm_gateway_key_regenerate()
        if path == "/api/chat":
            if not self._can_act():
                return
            return self._chat()
        if path == "/api/chat/attach_pdf":
            if not self._can_act():
                return
            return self._chat_attach_pdf()
        if path == "/api/chat/ingest":
            if not self._can_act():
                return
            return self._chat_ingest()
        if path == "/api/chat/clarify":
            if not self._can_act():
                return
            return self._chat_clarify()
        if path == "/api/chat/ingest_pdf":
            if not self._can_act():
                return
            return self._chat_ingest_pdf()
        if path == "/api/domain/fabricate":
            if not self._can_act():
                return
            return self._fabricar_domain()
        if path == "/api/change_own_password":
            return self._change_own_password()
        if path == "/api/llm/config":
            if not self._require_admin():
                return
            return self._llm_config_set()
        if path == "/api/llm/test":
            if not self._can_act():
                return
            return self._llm_test()
        if path == "/api/llm/key/delete":
            if not self._require_admin():
                return
            return self._llm_key_delete()
        if path == "/api/llm/models":
            if not self._can_act():
                return
            return self._llm_models()
        if path == "/api/restart":
            if not self._require_admin():
                return
            return self._restart()
        if path == "/api/service/action":
            if not self._require_admin():
                return
            return self._service_action()
        if path == "/api/vm/config":
            if not self._require_admin():
                return
            return self._vm_config_set()
        if path in ("/api/users", "/api/users/update", "/api/users/delete",
                    "/api/users/reset_password", "/api/users/reset_totp"):
            if not self._require_admin():
                return
            return self._users_op(path)
        if path in tuple(f"/api/{prefix}/{action}" for prefix in ("incidents", "incident_lifecycle")
                         for action in ("rehabilitate", "patch", "quarantine", "delete")):
            if not self._can_act():
                return
            return self._incident_action(path.rsplit("/", 1)[1])
        if path in ("/api/memory/delete", "/api/memory/restore"):
            if not self._can_act():
                return
            return self._memory_delete(path.rsplit("/", 1)[1])
        if path == "/api/memory/vote":
            if not self._can_act():
                return
            return self._memory_vote()
        if path == "/api/memory/quorum":
            if not self._require_admin():
                return
            return self._memory_quorum()
        if path == "/api/memory/promote":
            if not self._can_act():
                return
            return self._memory_promote()
        if path == "/api/memory/ratify_skill":
            if not self._require_admin():
                return
            return self._memory_ratify_skill()
        if path in ("/api/tools/action", "/api/tool_lifecycle/action"):
            if not self._can_act():
                return
            return self._tool_action()
        if path == "/api/mcp/action":
            if not self._can_act():
                return
            return self._mcp_action()
        if path == "/api/actions/propose":
            if not self._can_act():
                return
            return self._action_propose()
        if path == "/api/actions/vote":
            if not self._can_act():
                return
            return self._action_vote()
        if path == "/api/inventory/manifest":
            if not self._can_act():
                return
            return self._send(200, _inventory_manifest())
        return self._send(405, {"ok": False, "error":
            "dashboard read-only: las mutaciones van por la fachada gobernada (monitor)"})



_ac._bind_app(sys.modules[__name__])
_adc._bind_app(sys.modules[__name__])
_ad._bind_app(sys.modules[__name__])
_av._bind_app(sys.modules[__name__])
_amb._bind_app(sys.modules[__name__])
_aha._bind_app(sys.modules[__name__])


def main():
    global TLS
    admin, init_pw = auth.init()
    if admin:
        if init_pw:
            print(f"🔐 initial admin created: '{admin}' · password: {init_pw}")
            print("   (change it after the first login; it will not be shown again)")
        else:
            print(f"🔐 initial admin created: '{admin}' (password supplied by HCMA_DASH_ADMIN_PASSWORD)")
    ctx = _ssl_context()
    TLS = ctx is not None
    threading.Thread(target=_resources_thread, daemon=True).start()
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    if ctx:
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    scheme = "https" if TLS else "http"
    display = "localhost" if HOST in ("127.0.0.1", "::1", "localhost") else HOST
    print(f"📊 Dashboard HCMA → {scheme}://{display}:{PORT} (bound to {HOST})")
    if HOST in ("0.0.0.0", "::"):
        print("   ⚠️  bound to ALL interfaces: expose only via VPN or a trusted network (see README)")
    print(f"   telemetry: {TELEMETRY_DB}")
    print(f"   memory:    {MEMORY_DB or '(not configured — set HCMA_DASH_MEMORY_DB)'}")
    print(f"   auth db:   {auth.AUTH_DB}")
    # Durable write-back queue: the pool drains (and retries) the facts users tell in the chat, even
    # if the dashboard restarts mid-write.
    try:
        import writeback_queue as WB
        WB.start_worker()
    except Exception as e:
        print(f"⚠️ writeback worker failed to start: {e}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n stopped")


# Historical function names remain available.
_es_ip_private = _is_private_ip
_legacy_es_ip_private = _es_ip_private


# Historical function names remain available.
_memory_arbol = _memory_tree
_legacy_memory_arbol = _memory_arbol
_persistir_forecast = _persist_forecast
_legacy_persistir_forecast = _persistir_forecast


# Historical private helper name for existing integrations.
_incidente_op_via_monitor = _incident_op_via_monitor
_legacy_incidente_op_via_monitor = _incidente_op_via_monitor


_parchar_rehabilitar_via_monitor = _patch_and_rehabilitate_via_monitor  # Historical private alias.
_legacy_parchar_rehabilitar_via_monitor = _parchar_rehabilitar_via_monitor


if __name__ == "__main__":
    main()
