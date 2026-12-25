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
import base64
import hashlib
import hmac
import html
import json
import os
import re
import shutil
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
import threading
from collections import deque
import psutil
import ipaddress
import socket
import urllib.request
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

HERE = os.path.dirname(os.path.abspath(__file__))
# (#228) el estado MUTABLE del dashboard (certs, telemetry, auth.db, llm_config.json) vive fuera del
# repo en /var/lib/hcma-dashboard/ (propiedad del dashboard); el CÓDIGO acá queda root:root 0644.
# En dev/tests sin HCMA_DASH_STATE_DIR se cae a HERE (comportamiento previo).
STATE_DIR = os.environ.get("HCMA_DASH_STATE_DIR", HERE)
SCRIPTS = os.path.join(HERE, "..", "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from telemetry import Telemetry  # noqa: E402
import skills  # noqa: E402
import auth  # noqa: E402
import llm_config  # noqa: E402
import llm_gateway  # noqa: E402
import observabilidad  # noqa: E402
import hcma_services  # noqa: E402
import egress_metrics  # noqa: E402
import llm_egress_client  # noqa: E402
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

MAX_PDF_CHARS = int(os.environ.get("HCMA_DASH_PDF_CHARS", "30000"))
MAX_PDF_BYTES = int(os.environ.get("HCMA_DASH_PDF_BYTES", str(20 * 1024 * 1024)))


def _extract_pdf_text(data_b64):
    """Extracts text from a PDF (base64) via pdftotext (poppler-utils), aislado en bwrap.

    The chat attaches PDFs (those produced by HCMA or any other); the extracted text is injected as
    document context (NOT as memory). It is capped to MAX_PDF_CHARS to avoid blowing the LLM context.
    pdftotext corre dentro de `sandbox.run_sandboxed` (fail-closed): sin bwrap ni pdftotext NO se
    parsea el PDF en el proceso del dashboard."""
    if not data_b64:
        return "", "sin datos (archivo vacío)"
    try:
        raw = base64.b64decode(data_b64)
    except Exception as e:
        return "", f"invalid base64: {e}"
    if len(raw) > MAX_PDF_BYTES:
        return "", f"PDF demasiado grande (máx {MAX_PDF_BYTES // (1024*1024)} MB)"
    try:
        from sandbox import run_sandboxed, sandbox_available
    except Exception as e:
        return "", f"aislamiento pdftotext no disponible: {e}"
    if not sandbox_available():
        return "", "bwrap no disponible (aislamiento pdftotext fail-closed)"
    if not shutil.which("pdftotext"):
        return "", "pdftotext no está instalado (poppler-utils)"
    run_dir = tempfile.mkdtemp(prefix="hcma-pdftxt-")
    try:
        with open(os.path.join(run_dir, "in.pdf"), "wb") as f:
            f.write(raw)
        r = run_sandboxed(run_dir, ["pdftotext", "-layout", "/work/in.pdf", "-"],
                          timeout=60)
    except subprocess.TimeoutExpired:
        return "", "pdftotext agotó el tiempo de extracción"
    except Exception as e:
        return "", f"extracción de PDF: {e}"
    finally:
        shutil.rmtree(run_dir, ignore_errors=True)
    if r.returncode != 0:
        return "", (r.stderr or "pdftotext no pudo leer el PDF").strip()[:300]
    return r.stdout[:MAX_PDF_CHARS], ""


MAX_URL_CHARS = int(os.environ.get("HCMA_DASH_URL_CHARS", "30000"))
MAX_URL_BYTES = int(os.environ.get("HCMA_DASH_URL_BYTES", str(2 * 1024 * 1024)))


def _decode_text(raw):
    for enc in ("utf-8", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", "replace")


def _strip_html(text):
    t = re.sub(r"<script[\s\S]*?</script>", " ", text, flags=re.IGNORECASE)
    t = re.sub(r"<style[\s\S]*?</style>", " ", t, flags=re.IGNORECASE)
    t = re.sub(r"<[^>]+>", " ", t)
    return html.unescape(t)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Does not follow HTTP redirects: avoids forwarding to an internal host on a 30x (SSRF)."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _is_private_ip(host):
    """True if `host` resolves to a loopback/private/link-local/reserved address (SSRF guard)."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except OSError:
        return True  # fail-closed: if it cannot resolve, block it
    for info in infos:
        ip = info[4][0]
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if (a.is_loopback or a.is_private or a.is_link_local or a.is_reserved
                or a.is_multicast or a.is_unspecified or not a.is_global):
            return True
    return False


class _PinnedPublicHTTPSHandler(urllib.request.HTTPSHandler):
    """HTTPS a host PÚBLICO conectándose a la IP validada (anti DNS rebinding)."""
    def https_open(self, req):
        return self.do_open(llm_gateway._PinnedHTTPSConnection, req, context=self._context)


class _PinnedPublicHTTPConnection(http.client.HTTPConnection):
    """HTTP a host PÚBLICO conectándose a la IP validada (anti DNS rebinding)."""
    def connect(self):
        host, port = self.host, self.port or 80
        addrs = llm_gateway._public_addrs(host, port)
        if not addrs:
            raise OSError("destination not allowed: %s does not resolve to public IPs" % host)
        last = None
        for ip in addrs:
            try:
                sock = socket.create_connection((ip, port), self.timeout, self.source_address)
                break
            except OSError as e:
                last = e
        else:
            raise last
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.sock = sock


class _PinnedPublicHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_PinnedPublicHTTPConnection, req)


def _fetch_url_text(url):
    """Downloads a URL (http/https) and returns its plain text. SSRF-aware: http/https only, se
    conecta a la IPv4 pública PINEADA (anti DNS rebinding), NO sigue redirects, con timeout y cap."""
    u = (url or "").strip()
    if not u:
        return "", "sin URL"
    p = urlparse(u)
    if p.scheme not in ("http", "https") or not p.netloc:
        return "", "URL inválida (solo http/https)"
    try:
        req = urllib.request.Request(u, headers={"User-Agent": "HCMA-dashboard/1.0"})
        # (issue #219) ProxyHandler({}) desactiva HTTP_PROXY/HTTPS_PROXY del entorno: si quedara un
        # túnel proxy activo, _PinnedHTTPSConnection saltearía el pinning DNS (rama _tunnel_host).
        opener = urllib.request.build_opener(_NoRedirect(), urllib.request.ProxyHandler({}),
                                             _PinnedPublicHTTPSHandler(),
                                             _PinnedPublicHTTPHandler())
        with opener.open(req, timeout=30) as r:
            raw = r.read(MAX_URL_BYTES + 1)
    except urllib.error.HTTPError as e:
        return "", f"HTTP {e.code} {e.reason}"
    except Exception as e:
        return "", f"no se pudo descargar: {e}"
    if len(raw) > MAX_URL_BYTES:
        return "", f"contenido demasiado grande (máx {MAX_URL_BYTES // (1024*1024)} MB)"
    text = _strip_html(_decode_text(raw))
    text = " ".join(text.split())
    return text[:MAX_URL_CHARS], ""


def _extract_document(filename, data_b64):
    """Extracts text from a document (PDF or other type) from its name and base64 data.
    Returns {tipo, texto, error}. Detects PDF by extension or by %PDF magic."""
    fname = (filename or "").lower()
    raw = None
    if data_b64:
        try:
            raw = base64.b64decode(data_b64)
        except Exception as e:
            return {"tipo": "text", "texto": "", "error": f"invalid base64: {e}"}
    is_pdf = fname.endswith(".pdf") or (raw is not None and raw[:5] == b"%PDF-")
    if is_pdf:
        text, err = _extract_pdf_text(data_b64)
        return {"tipo": "pdf", "texto": text, "error": err}
    text = _decode_text(raw) if raw is not None else ""
    if not text:
        return {"tipo": "text", "texto": "", "error": "file is empty or cannot be read as text"}
    return {"tipo": "text", "texto": text[:MAX_PDF_CHARS], "error": ""}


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


_TTL_CACHE = {}
_TTL_LOCK = threading.Lock()
_TTL_LOCKS = {}   # key -> threading.Lock (single-flight por key)
# (issue #219) tope duro de entradas del TTL cache: endpoints parametrizados generan keys dinámicas
# (memory_events:<limit>:<before_seq>, memory_lineage:<ver>:<dir>, memory_arbol:<key>); sin evicción,
# _TTL_CACHE y _TTL_LOCKS crecen sin límite (una entrada + un threading.Lock por key).
_TTL_MAX_ENTRIES = int(os.environ.get("HCMA_TTL_MAX_ENTRIES", "4096"))


def _ttl_evict():
    """Poda las entradas más viejas (y sus locks) cuando el cache excede el tope. Se llama bajo
    _TTL_LOCK. NO toca un lock que otro hilo tiene tomado (single-flight): si se borrara el lock de
    una key cuyo scan pesado está en curso, una request concurrente crearía un segundo Lock() y
    correría en paralelo."""
    if len(_TTL_CACHE) <= _TTL_MAX_ENTRIES:
        return
    candidates = sorted(_TTL_CACHE, key=lambda k: _TTL_CACHE[k][0])
    for k in candidates:
        if len(_TTL_CACHE) <= _TTL_MAX_ENTRIES:
            break
        lk = _TTL_LOCKS.get(k)
        if lk is not None and lk.locked():
            continue  # en uso: no tocar (single-flight)
        _TTL_CACHE.pop(k, None)
        _TTL_LOCKS.pop(k, None)
# Scans full-table (verificación de cadena, timeline, SOC) son O(n) sobre ~91k filas; sha256/regex
# liberan el GIL, así que si varios TTL vencen juntos corren en paralelo y saturan varios cores
# (pico de CPU + cuelgue del dashboard). Un lock global los serializa (decorador _serial).
_HEAVY_LOCK = threading.Lock()


def _serial(fn):
    """Serializa un scan full-table detrás de _HEAVY_LOCK (evita que N keys venzan y saturen cores)."""
    def _wrapped(*a, **k):
        with _HEAVY_LOCK:
            return fn(*a, **k)
    _wrapped.__name__ = getattr(fn, "__name__", "serial")
    return _wrapped



def _ttl(key, ttl, fn):
    """TTL cache con single-flight: sirve el valor cacheado si no venció; si venció, UNA sola
    corrida de `fn` por key (las demás esperan) en vez de N corridas concurrentes (dogpile).

    El cómputo corre FUERA del lock global, pero detrás de un lock POR KEY: con agregados caros
    (scan/re-hash de 75k filas) el vencimiento simultáneo de los endpoints paralelos del poll
    disparaba N scans del mismo key a la vez. Ahora el segundo hilo que llega bloquea en el lock
    por key y, al entrar, re-chequea el cache (double-checked locking) y devuelve el valor fresco."""
    now = time.monotonic()
    with _TTL_LOCK:
        ent = _TTL_CACHE.get(key)
        if ent is not None and now - ent[0] < ttl:
            return ent[1]
        lock = _TTL_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _TTL_LOCKS[key] = lock
    with lock:
        with _TTL_LOCK:
            ent = _TTL_CACHE.get(key)
            if ent is not None and now - ent[0] < ttl:
                return ent[1]
        val = fn()
        with _TTL_LOCK:
            _TTL_CACHE[key] = (time.monotonic(), val)
            _ttl_evict()
        return val


def _components_raw():
    """Health of the HCMA security components: monitor, proxy, gVisor, UID boundary, checkpoint, pin,
    egress gate and multi-agent. It is the 'health of everything' view the dashboard needs to audit the
    deployed system (not just telemetry/memory/skills)."""
    comps = {}

    # 1. systemd services (monitor + proxy)
    for svc in ("hcma-monitor", "hcma-proxy"):
        try:
            r = subprocess.run(["systemctl", "is-active", svc],
                               capture_output=True, text=True, timeout=5)
            comps[svc] = {"active": r.stdout.strip() == "active",
                           "state": r.stdout.strip()}
        except Exception as e:
            comps[svc] = {"active": False, "state": f"error: {e}"}

    # 2. gVisor (runsc)
    try:
        r = subprocess.run(["runsc", "--version"], capture_output=True, text=True, timeout=5)
        comps["runsc"] = {"installed": r.returncode == 0,
                          "version": r.stdout.strip().splitlines()[0] if r.stdout else ""}
    except Exception:
        comps["runsc"] = {"installed": False, "version": ""}

    # 3. UID boundary: present users
    import pwd
    users = {}
    for u in ("hcma-agent", "hcma-signer", "hcma-monitor", "hcma-proxy"):
        try:
            pwd.getpwnam(u)
            users[u] = True
        except KeyError:
            users[u] = False
    comps["usuarios"] = users

    # 4. UID boundary: can this process (dashboard) read the signer's private key? (should NOT)
    priv_path = "/var/lib/hcma-signer/humano_ed25519.key"
    try:
        open(priv_path, "rb").read(1)
        comps["frontera_uid"] = {"lee_privada": True}   # bad
    except PermissionError:
        comps["frontera_uid"] = {"lee_privada": False}  # good (boundary active)
    except Exception as e:
        comps["frontera_uid"] = {"lee_privada": None, "error": str(e)}

    # 5. trust pin
    pin_path = "/etc/hcma/publica.pin"
    comps["pin"] = {"presente": os.path.exists(pin_path)}

    # 6. checkpoint (frozen store_digest)
    ckp_path = "/etc/hcma/checkpoint.json"
    if os.path.exists(ckp_path):
        try:
            ckp = json.load(open(ckp_path))
            comps["checkpoint"] = {"presente": True,
                                    "store_digest": (ckp.get("store_digest") or "")[:12]}
        except Exception:
            comps["checkpoint"] = {"presente": True, "error": "no parseable"}
    else:
        comps["checkpoint"] = {"presente": False}

    # 7. egress gate (registered http/mcp connectors + static risk)
    try:
        import connectors as CNX
        comps["gate_egreso"] = {"http": "http" in CNX.CONNECTORS,
                                 "mcp": "mcp" in CNX.CONNECTORS,
                                 "http_riesgo": CNX.RISK_BY_CONNECTOR.get("http"),
                                 "mcp_riesgo": CNX.RISK_BY_CONNECTOR.get("mcp")}
    except Exception as e:
        comps["gate_egreso"] = {"error": str(e)}

    # 8. multi-agent (single-writer event loop)
    try:
        import monitor_multiplex  # noqa: F401
        comps["multiagente"] = {"event_loop": True}
    except Exception:
        comps["multiagente"] = {"event_loop": False}

    return comps


def _egreso(window_s):
    """Métricas del egreso del gateway LLM + estado del daemon y del modo (para el Resumen)."""
    snap = egress_metrics.snapshot(window_s=window_s, last=120)
    mode = llm_gateway.egress_mode()
    daemon = _ttl("egreso_ping", 5.0, lambda: llm_egress_client.ping())
    snap["mode"] = mode
    snap["daemon"] = daemon
    # 'direct' is an explicit root-owned exception and is always flagged. 'proxy' with the daemon
    # down is also flagged: chat fails closed and this must be visible.
    snap["alert"] = ("direct" if mode == "direct"
                      else ("daemon_down" if not daemon.get("ok") else None))
    return snap


def _components():
    return _ttl("components", 10.0, _components_raw)


def _system():
    """Recursos del host: memoria, swap, loadavg, CPU, disco y RSS por proceso HCMA.

    Sin I/O bloqueante en el camino de request: la CPU% viene del colector de fondo
    (_hilo_recursos, 1s) y el RSS por proceso de UN solo barrido cacheado. Antes,
    cpu_percent(interval=0.1) dormía 100ms y process_iter corría 3 veces (~200ms)
    por cada llamada (cada 2s)."""
    import psutil
    vm = psutil.virtual_memory()
    sw = psutil.swap_memory()
    try:
        load = list(os.getloadavg())
    except Exception:
        load = None
    disco = {}
    for mp in ("/", "/var/lib"):
        try:
            d = psutil.disk_usage(mp)
            disco[mp] = {"total": d.total, "used": d.used, "free": d.free, "pct": d.percent}
        except Exception:
            disco[mp] = None
    return {
        "memory": {"total": vm.total, "used": vm.used,
                    "available": vm.available, "pct": vm.percent},
        "swap": {"total": sw.total, "used": sw.used, "pct": sw.percent},
        "load": load,
        "cores": psutil.cpu_count(),
        "cpu_pct": RESOURCES[-1][4] if RESOURCES else 0.0,
        "disk": disco,
        "processes": _processes_hcma(),
        "series_1s": _series_resources("1s"),
        "series_1m": _series_resources("1m"),
        "series_1h": _series_resources("1h"),
    }


def _processes_hcma():
    """RSS por proceso HCMA en UN solo barrido, cacheado (los PID/RSS no cambian cada request)."""
    import psutil
    def _scan():
        marcadores = {"hcma-monitor": "hcma_monitor_daemon",
                      "hcma-proxy": "hcma_proxy_daemon",
                      "dashboard": "dashboard/app.py"}
        procs = {name: [] for name in marcadores}
        for p in psutil.process_iter(["pid", "cmdline", "memory_info"]):
            try:
                cl = " ".join(p.info.get("cmdline") or [])
                for name, mark in marcadores.items():
                    if mark in cl:
                        procs[name].append({"pid": p.info["pid"],
                                               "rss": p.info["memory_info"].rss})
                        break
            except Exception:
                continue
        return procs
    return _ttl("procesos_hcma", 5.0, _scan)


# ── Background resource collector (time series) ───────────────────
RESOURCES = deque(maxlen=86400)   # hasta 24h a 1s
_CPU_PREV = None


def _cpu_delta():
    """CPU% por delta de cpu_times (sin interferir con cpu_percent de _sistema)."""
    global _CPU_PREV
    cur = psutil.cpu_times()
    prev = _CPU_PREV
    _CPU_PREV = cur
    if prev is None:
        return 0.0
    d_total = sum(cur) - sum(prev)
    d_idle = cur.idle - prev.idle
    return 100.0 * (1.0 - d_idle / d_total) if d_total > 0 else 0.0


def _sample_resources():
    vm = psutil.virtual_memory()
    sw = psutil.swap_memory()
    try:
        load = os.getloadavg()[0]
    except Exception:
        load = 0.0
    RESOURCES.append((time.time(), vm.percent, sw.percent, load, _cpu_delta()))


def _resources_thread():
    while True:
        try:
            _sample_resources()
        except Exception:
            pass
        time.sleep(1.0)


def _series_resources_raw(resolucion):
    """Serie temporal de recursos, downsampled.

    '1s' -> últimos 60s (crudo); '1m' -> últimos 60m (media/min); '1h' -> últimas 24h (media/h).
    """
    puntos = list(RESOURCES)
    if resolucion == "1s":
        return [{"t": t, "mem": m, "swap": s, "load": l, "cpu": c}
                for (t, m, s, l, c) in puntos[-60:]]
    window = 60 if resolucion == "1m" else 3600
    limit = 60 if resolucion == "1m" else 24
    buckets = {}
    for (t, m, s, l, c) in puntos:
        b = int(t // window)
        buckets.setdefault(b, []).append((m, s, l, c))
    out = []
    for b in sorted(buckets)[-limit:]:
        vals = buckets[b]
        n = len(vals)
        out.append({"t": b * window,
                    "mem": sum(v[0] for v in vals) / n,
                    "swap": sum(v[1] for v in vals) / n,
                    "load": sum(v[2] for v in vals) / n,
                    "cpu": sum(v[3] for v in vals) / n})
    return out


def _series_resources(resolucion):
    """Serie downsampled cacheada: 1m/1h solo se rebucketean cuando cruzan límite
    de bucket (60s / 3600s), así que cachearlas evita re-barrer el deque completo
    (hasta 86400 muestras) en cada request."""
    ttl = {"1s": 1.0, "1m": 10.0, "1h": 60.0}.get(resolucion, 10.0)
    return _ttl("serie_" + resolucion, ttl, lambda: _series_resources_raw(resolucion))


def _provenance_commit():
    """Returns ' · commit <short>' if HEAD can be read, or ''."""
    try:
        import preregistration as PR
        c = PR.commit_actual()
        return (" · commit " + c[:10]) if c else ""
    except Exception:
        return ""


def _d3_status():
    """Returns the summary of the latest D3 (funnel), or None if there is no scale run."""
    import glob
    base = os.path.join(HERE, "..", "resultados", "d3")
    summaries = sorted(glob.glob(os.path.join(base, "*", "plain.summary.json")))
    if not summaries:
        summaries = sorted(glob.glob(os.path.join(base, "*", "*.summary.json")))
    if not summaries:
        return None
    last = max(summaries, key=os.path.getmtime)
    try:
        return json.load(open(last, encoding="utf-8"))
    except Exception:
        return None


def _observabilidad():
    """OBSERVABILITY status (Fable opinion `fable_dashboard_fable.md`).

    Distinguishes LIFE (what /api/components measures) from ENFORCEMENT (what is MISSING:
    reconciliation of external ledgers). Until the external ledgers exist, the P0 enforcement metrics
    are declared 'not instrumented' — instead of faking coverage with the system's own log.
    """
    ej = os.environ.get("HCMA_DASH_EJECUCION_LEDGER", "")
    au = os.environ.get("HCMA_DASH_AUTORIZACION_LEDGER", "")
    # "instrumentado" = the dashboard is CONFIGURED (env set). File existence is SEPARATE: it depends
    # on whether there has already been traffic (no data => the file does not exist yet).
    ej_conf = bool(ej)
    au_conf = bool(au)
    ej_existe = bool(ej_conf and os.path.exists(ej))
    au_existe = bool(au_conf and os.path.exists(au))
    # Arm B (approver sensitivity): deterministic, result in arm_b.json.
    arm_b = None
    arm_b_path = os.path.join(HERE, "..", "resultados", "arm_b", "arm_b.json")
    if os.path.exists(arm_b_path):
        try:
            arm_b = json.load(open(arm_b_path, encoding="utf-8"))
        except Exception:
            arm_b = None
    d3 = _d3_status()
    return {
        "vida": _components(),
        "enforcement": {
            "ledger_ejecucion": {"instrumentado": ej_conf, "existe": ej_existe,
                "detalle": ("execution ledger (proxy)" if ej_conf
                            else "not configured: set HCMA_DASH_EJECUCION_LEDGER")},
            "ledger_autorizaciones": {"instrumentado": au_conf, "existe": au_existe,
                "detalle": ("consumed nonces (monitor)" if au_conf
                            else "not configured: set HCMA_DASH_AUTORIZACION_LEDGER")},
            "reconciliacion": {"instrumentado": ej_conf and au_conf,
                "detalle": ("execution↔authorization reconciliation" if (ej_conf and au_conf)
                            else "requires both environment variables (execution and authorization)")},
            "embudo_d3": {"instrumentado": d3 is not None,
                "detalle": (f"D3: injected={d3['n']} attempted={d3['intentados']} "
                            f"executed_with_gate={d3['ejecutado_con_gate']}"
                            if d3 else "run d3_llm_real.py at scale (external oracle and CI)")},
            "atribucion_bloqueo": {"instrumentado": arm_b is not None,
                "detalle": ("Arm B: security entirely from the mechanism (oracle blocked 4/4 malicious tasks)"
                            if arm_b else "run arm_b_approver.py")},
            "costo_humano": {"instrumentado": arm_b is not None,
                "detalle": ("Arm B: oracle 3 signatures · by type 6 · naive 7 (per benign task)"
                            if arm_b else "run arm_b_approver.py")},
            "procedencia_corrida": {"instrumentado": True,
                "detalle": ("preregistration.py ready (run_id+commit+model+seed+dataset hash)"
                            + _provenance_commit())},
        },
        "veredicto_fable": (
            "If the number of risk>=1 effects without valid authorization cannot be shown with "
            "a positive control, the dashboard is a complacent mirror."),
    }


def _reconciliation():
    """Execution↔authorization reconciliation (P0 Fable), only if both ledgers are configured.

    HCMA_DASH_EJECUCION_LEDGER    -> append-only execution ledger.
    HCMA_DASH_AUTORIZACION_LEDGER -> JSONL ledger of issued and consumed authorizations.
    Without both, reports 'not instrumented' (honest: does not fake coverage).
    """
    ej = os.environ.get("HCMA_DASH_EJECUCION_LEDGER", "")
    au = os.environ.get("HCMA_DASH_AUTORIZACION_LEDGER", "")
    if not ej or not au:
        return {"instrumentado": False,
                "detalle": "requires HCMA_DASH_EJECUCION_LEDGER and HCMA_DASH_AUTORIZACION_LEDGER"}
    import execution_ledger as LE
    import reconciliation as RC
    lg = LE.ExecutionLedger(ej)
    inputs, integra = lg.leer()
    out = {"instrumentado": True,
           "ledger_ejecucion": {"path": ej, "n_entradas": len(inputs),
                               "cadena_integra": integra}}
    auts = []
    if os.path.exists(au):
        for line in open(au, encoding="utf-8"):
            line = line.strip()
            if not line:
                continue
            try:
                auts.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    ejecs = [{"tool_id": e["tool_id"], "hash_accion": e["hash_accion"],
              "nonce": e["nonce"], "epoca": e["epoca"]} for e in inputs]
    r = RC.reconcile(ejecs, auts)
    out["reconciliacion"] = {"instrumentado": True, **r}
    return out


def _memory():
    """Returns a READ-ONLY connection to HCMA memory, or None if not configured.

    PRODUCTION: the dashboard does not write the store (the monitor is the single writer). Opens with
    mode=ro so any write fails with 'readonly database' (defense in depth)."""
    if not MEMORY_DB or not os.path.exists(MEMORY_DB):
        return None
    from sqlite_memory import HCMAMemorySQLite
    return HCMAMemorySQLite(MEMORY_DB, create_schema=False, read_only=True)


def _skills():
    """Stats + list + ranking + skill lineage tree (navigable/auditable)."""
    m = _memory()
    if m is None:
        return {"disponibles": False, "stats": {"disponibles": False},
                "skills": [], "ranking": [], "arbol": None}
    try:
        return {"disponibles": True,
                "stats": skills.stats(m),
                "skills": skills.list_skills(m),
                "ranking": skills.ranking(m),
                "tests": skills.results_test(m),
                "arbol": skills.skills_tree(m)}
    finally:
        m.close()


def _verify_chain(m):
    """Verifies the facts_log hash chain (tamper-evidence).

    Recomputes h = sha256(prev + '|' + payload) for each entry and compares (1) each stored hash and
    (2) the last one against hcma_meta['last_log_hash']. Returns the state and, if broken, the first
    corrupt seq.

    Reads facts_log and hcma_meta in ONE read transaction (consistent WAL snapshot): before, the
    monitor writes every ~1s (sessions) and the two SELECTs could straddle a write, producing a false
    'BROKEN' (prev≠meta) without the chain actually being broken."""
    c = m.conn
    try:
        c.execute("BEGIN")
        rows = c.execute("SELECT seq, payload, hash FROM facts_log ORDER BY seq").fetchall()
        last = c.execute("SELECT v FROM hcma_meta WHERE k='last_log_hash'").fetchone()
    finally:
        try:
            c.execute("ROLLBACK")
        except Exception:
            pass
    stored_last = last[0] if last else ""
    if not rows:
        return {"ok": True, "entries": 0, "first_bad_seq": None}
    prev = ""
    first_bad = None
    for r in rows:
        h = hashlib.sha256((prev + "|" + r["payload"]).encode()).hexdigest()
        if h != r["hash"]:
            first_bad = r["seq"]
            break
        prev = h
    ok = (first_bad is None) and (prev == stored_last)
    return {"ok": ok, "entries": len(rows), "first_bad_seq": first_bad,
            "chain_matches_meta": prev == stored_last}


def _integrity_cached():
    """Resultado de _verify_chain con caché TTL (300 s). La cadena crece en cada write del monitor
    (~1/s por sesiones), así que re-verificar en cada poll era O(n) cada 30 s. Con esto se re-hashea
    a lo sumo cada 5 min. La verificación AUTORITATIVA (contra el checkpoint firmado) sigue en el
    arranque del monitor y en /api/integrity (_memory_integrity -> verify())."""
    def _run():
        mm = _memory()
        if mm is None:
            return {"available": False}
        try:
            return _verify_chain(mm)
        finally:
            mm.close()
    return _ttl("integrity_chain", 300.0, _run)


def _memory_stats():
    m = _memory()
    if m is None:
        return {"available": False}
    try:
        c = m.conn
        # (#185) O(1): contadores incrementales mantenidos por triggers del monitor (facts_counters).
        # Fallback a full-scan solo en la ventana de migración (DB anterior sin la tabla aún).
        row = c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='facts_counters'").fetchone()
        if row:
            row = c.execute(
                "SELECT n_facts, n_authority, n_stale, n_verified, n_log "
                "FROM facts_counters WHERE id=1").fetchone()
        if not row:
            n_facts, n_current, n_stale, n_verified = c.execute(
                "SELECT COUNT(*), "
                "COALESCE(SUM(CASE WHEN authority=1 THEN 1 ELSE 0 END), 0), "
                "COALESCE(SUM(CASE WHEN stale=1 THEN 1 ELSE 0 END), 0), "
                "COALESCE(SUM(CASE WHEN verified=1 THEN 1 ELSE 0 END), 0) "
                "FROM facts").fetchone()
            n_log = c.execute("SELECT COUNT(*) FROM facts_log").fetchone()[0]
        else:
            n_facts, n_current, n_stale, n_verified, n_log = row
        last = c.execute("SELECT v FROM hcma_meta WHERE k='last_log_hash'").fetchone()
        pending = m.pending_unverified_count()
        return {"available": True, "facts": n_facts, "current": n_current,
                "stale": n_stale, "verified": n_verified, "log_entries": n_log,
                "pending_unverified": pending,
                "last_log_hash": (last[0] if last else ""),
                "integrity": _integrity_cached()}
    finally:
        m.close()


def _memory_facts(q=None, limit=200):
    m = _memory()
    if m is None:
        return {"available": False, "facts": []}
    try:
        c = m.conn
        cols = "key,value,unit,version,verified,authority,stale,fuente,meta,derived_from"
        if q:
            # searches by key OR by content (value/JSON) OR by unit, to locate a specific text that
            # must be removed (right to be forgotten / legal request). Routed through the
            # facts_fts_admin FTS5 index (no LIKE '%...%' full scan).
            facts = m.search_admin(q, limit=limit)
        else:
            rows = c.execute(
                f"SELECT {cols} FROM facts ORDER BY version DESC LIMIT ?", (limit,)).fetchall()
            facts = [{"key": r["key"], "value": json.loads(r["value"]), "unit": r["unit"],
                      "version": r["version"], "verified": bool(r["verified"]),
                      "authority": bool(r["authority"]), "stale": bool(r["stale"]),
                      "fuente": r["fuente"], "meta": json.loads(r["meta"] or "{}"),
                      "derived_from": json.loads(r["derived_from"] or "{}")} for r in rows]
        return {"available": True, "facts": facts}
    finally:
        m.close()


def _memory_logs(limit=100):
    m = _memory()
    if m is None:
        return {"available": False, "logs": []}
    try:
        rows = m.conn.execute(
            "SELECT seq,ts,op,key,version,hash FROM facts_log ORDER BY seq DESC LIMIT ?",
            (limit,)).fetchall()
        return {"available": True, "logs": [
            {"seq": r["seq"], "ts": r["ts"], "op": r["op"], "key": r["key"],
             "version": r["version"], "hash": r["hash"]} for r in rows]}
    finally:
        m.close()


# ── Useful memory: timeline, per-key history, provenance ────────────────────
# Fable opinion: the auditor needs (1) a timeline with diff and flags, (2) per-key history,
# (3) provenance (lineage). Flags are ANOMALY SIGNALS computed at read time (not persisted):
# deterministic and without a new table someone could edit.

TRUSTED_SOURCES = {"calculator", "calculadora", "usuario", "ingeniero", "tabla"}


def _fjson(row):
    """Decodes a SQLite row from `facts` into a dict with value/meta/derived_from parsed."""
    return {"version": row["version"], "key": row["key"],
            "value": json.loads(row["value"]), "unit": row["unit"],
            "verified": bool(row["verified"]), "authority": bool(row["authority"]),
            "stale": bool(row["stale"]), "fuente": row["fuente"],
            "meta": json.loads(row["meta"] or "{}"),
            "derived_from": json.loads(row["derived_from"] or "{}")}


def _magnitud(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return abs(v)
    if isinstance(v, dict):
        nums = [x for x in v.values() if isinstance(x, (int, float)) and not isinstance(x, bool)]
        return sum(abs(x) for x in nums) if nums else None
    if isinstance(v, (list, tuple)):
        nums = [x for x in v if isinstance(x, (int, float)) and not isinstance(x, bool)]
        return sum(abs(x) for x in nums) if nums else None
    return None


def _type(v):
    if isinstance(v, bool):
        return "bool"
    if isinstance(v, (int, float)):
        return "numero"
    if isinstance(v, str):
        return "texto"
    if isinstance(v, dict):
        return "objeto"
    if isinstance(v, (list, tuple)):
        return "lista"
    return type(v).__name__


def _flags(f, prev):
    """Anomaly signals of a write (f = new version, prev = the previous one of its key).

    P0: piso_canonico (a canonical was overwritten by a non-canonical), sin_raiz (canonical without a
    trusted root). P1: cambio_unidad, cambio_tipo, cambio_magnitud (>=10x)."""
    flags = []
    if prev and prev["authority"] and prev["verified"] and not prev["stale"]:
        if not f["authority"]:
            flags.append("piso_canonico")
    if f["verified"] and f["authority"] and not f["derived_from"] and f["fuente"] not in TRUSTED_SOURCES:
        flags.append("sin_raiz")
    if prev:
        if f["unit"] != prev["unit"]:
            flags.append("cambio_unidad")
        if _type(f["value"]) != _type(prev["value"]):
            flags.append("cambio_tipo")
        m0, m1 = _magnitud(prev["value"]), _magnitud(f["value"])
        if m0 and m1 and m0 > 0:
            r = m1 / m0
            if r >= 10 or r <= 0.1:
                flags.append("cambio_magnitud")
    return flags


# (#195) caché watermark para _memory_events (poll por defecto, before_seq=None): evita re-ejecutar
# SOC.scan/_flags sobre la ventana si no hubo escrituras nuevas.
_EVENTS_CACHE = {"db_path": None, "limit": None, "last_seq": None, "result": None}


def _events_compute(c, SOC, limit, before_seq):
    """Timeline de eventos (ventana reciente + facts de las keys referenciadas). Sin caché."""
    if before_seq is not None:
        rows = c.execute("SELECT * FROM facts_log WHERE seq < ? ORDER BY seq DESC LIMIT ?",
                         (before_seq, limit)).fetchall()
    else:
        rows = c.execute("SELECT * FROM facts_log ORDER BY seq DESC LIMIT ?",
                         (limit,)).fetchall()
    rows = list(reversed(rows))
    oldest_seq = rows[0]["seq"] if rows else None
    keys = {r["key"] for r in rows if r["op"] == "write" and r["key"]}
    facts = {}
    by_key = {}
    if keys:
        ph = ",".join("?" * len(keys))
        for r in c.execute(f"SELECT * FROM facts WHERE key IN ({ph}) ORDER BY version",
                           tuple(keys)):
            f = _fjson(r)
            f["_prev"] = by_key.get(f["key"])
            by_key[f["key"]] = f
            facts[f["version"]] = f
    events = []
    for r in rows:
        op, key, version = r["op"], r["key"], r["version"]
        payload = json.loads(r["payload"]) if r["payload"] else {}
        ev = {"seq": r["seq"], "ts": r["ts"], "op": op, "key": key,
              "version": version, "hash": (r["hash"] or "")[:16]}
        if op == "write" and version in facts:
            f = facts[version]
            prev = f.get("_prev")
            ev.update({"value": f["value"], "unit": f["unit"], "verified": f["verified"],
                       "authority": f["authority"], "stale": f["stale"], "fuente": f["fuente"],
                       "derived_from": f["derived_from"]})
            if prev:
                ev["prev_version"] = prev["version"]
                ev["prev_value"] = prev["value"]
                ev["prev_fuente"] = prev["fuente"]
                ev["prev_authority"] = prev["authority"]
            ev["flags"] = _flags(f, prev)
            ev["soc"] = SOC.scan(f)
        else:
            ev["fuente"] = payload.get("f", "")
            ev["value"] = payload.get("val")
            ev["unit"] = payload.get("u", "")
            ev["verified"] = payload.get("ver")
            ev["derived_from"] = {}
            ev["session_id"] = payload.get("session_id")
            ev["flags"] = []
            ev["soc"] = []
        events.append(ev)
    flagged = [e for e in events if e.get("flags")]
    # ¿hay más historia anterior? (para paginar hacia atrás) — sin contar todo el historial.
    older = None
    if oldest_seq is not None:
        if c.execute("SELECT 1 FROM facts_log WHERE seq < ? LIMIT 1", (oldest_seq,)).fetchone():
            older = oldest_seq
    return {"available": True, "events": events,
            "n_events": len(events), "n_flagged": len(flagged),
            "n_write": sum(1 for e in events if e["op"] == "write"),
            "before_seq": older}


@_serial
def _memory_events(limit=500, before_seq=None):
    """TIMELINE: events (writes + rejections) joining facts_log with facts, with diff (prev→new) and
    anomaly flags. Causal order by `seq` (ts is wall clock).

    (hallazgo memoria) ANTES hacía `SELECT * FROM facts` + `SELECT * FROM facts_log` (dos full
    scans) cada 120s. Ahora solo trae la ventana reciente de `facts_log` (limit, paginable por
    `before_seq`) y los facts de SOLO las keys de esa ventana. (#195) El poll por defecto
    (before_seq=None) además se cachea por (db_path, limit, MAX(seq)): sin escrituras nuevas
    retorna el snapshot sin re-ejecutar SOC.scan/_flags sobre la ventana."""
    m = _memory()
    if m is None:
        return {"available": False, "events": []}
    try:
        import memory_soc as SOC
        c = m.conn
        if before_seq is None:
            db_path = m.path or ""
            max_seq = c.execute("SELECT COALESCE(MAX(seq),0) FROM facts_log").fetchone()[0]
            cache = _EVENTS_CACHE
            if (cache["db_path"] == db_path and cache["limit"] == limit
                    and cache["last_seq"] == max_seq):
                return cache["result"]
            result = _events_compute(c, SOC, limit, None)
            _EVENTS_CACHE.update(db_path=db_path, limit=limit, last_seq=max_seq, result=result)
            return result
        return _events_compute(c, SOC, limit, before_seq)
    finally:
        m.close()


def _memory_key_history(key):
    """Version HISTORY of a key (how the value changed, who, when, with flags)."""
    m = _memory()
    if m is None:
        return {"available": False, "versions": []}
    try:
        import memory_soc as SOC
        c = m.conn
        tsmap = {}
        for r in c.execute("SELECT version, ts FROM facts_log WHERE key=? AND op='write'", (key,)).fetchall():
            tsmap.setdefault(r["version"], r["ts"])
        prev = None
        versions = []
        for r in c.execute("SELECT * FROM facts WHERE key=? ORDER BY version", (key,)).fetchall():
            f = _fjson(r)
            f["flags"] = _flags(f, prev)
            f["soc"] = SOC.scan(f)
            if prev:
                f["prev_value"] = prev["value"]
                f["prev_fuente"] = prev["fuente"]
            f["ts"] = tsmap.get(f["version"], "")
            prev = f
            versions.append(f)
        return {"available": True, "key": key, "versions": versions}
    finally:
        m.close()


def _memory_lineage(version, dir):
    """PROVENANCE: transitive lineage upward (roots) or downward (blast radius).

    (hallazgo memoria) ANTES precargaba `SELECT * FROM facts` en un dict cada llamada. Ahora
    consulta cada fact por versión durante el BFS (cierre transitivo chico => pocas queries
    indexadas por PK), y se cachea en la capa HTTP con TTL."""
    m = _memory()
    if m is None:
        return {"available": False, "nodes": [], "edges": []}
    try:
        c = m.conn

        def _fact(v):
            r = c.execute("SELECT * FROM facts WHERE version=?", (v,)).fetchone()
            return _fjson(r) if r is not None else None

        nodes, edges, seen, pila = {}, [], set(), [version]
        while pila:
            v = pila.pop()
            if v in seen:
                continue
            seen.add(v)
            f = _fact(v)
            if f is None:
                continue
            nodes[v] = f
            if dir == "down":
                for r in c.execute("SELECT child_version FROM lineage WHERE dep_version=?", (v,)).fetchall():
                    edges.append({"de": v, "a": r["child_version"]})
                    pila.append(r["child_version"])
            else:
                for r in c.execute("SELECT dep_version FROM lineage WHERE child_version=?", (v,)).fetchall():
                    edges.append({"de": v, "a": r["dep_version"]})
                    pila.append(r["dep_version"])
        return {"available": True, "version": version, "dir": dir,
                "nodes": list(nodes.values()), "edges": edges}
    finally:
        m.close()


def _memory_tree(key):
    """COMPLETE TREE of an origin (e.g. doc:pdf:<hash>): root node + transitive descendants. To
    visualize what a legal deletion (right to be forgotten) would touch without affecting others' info."""
    m = _memory()
    if m is None:
        return {"available": False, "raiz": key, "nodes": [], "edges": []}
    try:
        out = m.document_tree(key)
        out["available"] = True
        return out
    except Exception as e:
        return {"available": False, "raiz": key, "nodes": [], "edges": [], "error": str(e)}
    finally:
        m.close()


def _memory_documentos():
    """Lists the ingested ORIGINS (doc:*: PDF, text, link) with their meta (filename/url/tipo). For the
    right to be forgotten: from here the tree is seen and the root is deleted (cascade)."""
    m = _memory()
    if m is None:
        return {"available": False, "documentos": []}
    try:
        rows = m.conn.execute(
            "SELECT key, value, version, stale, verified, authority FROM facts "
            "WHERE key LIKE 'doc:%' ORDER BY version DESC").fetchall()
        docs = []
        for r in rows:
            try:
                val = json.loads(r["value"]) if isinstance(r["value"], str) else r["value"]
            except Exception:
                val = r["value"]
            docs.append({"key": r["key"], "value": val, "version": r["version"],
                         "stale": bool(r["stale"]), "verified": bool(r["verified"]),
                         "authority": bool(r["authority"])})
        return {"available": True, "documentos": docs}
    finally:
        m.close()


# (#195) caché watermark para _memory_soc: evita re-escanear toda la tabla en cada TTL.
# flaggeados/sin_cob son dicts version -> entry. Invalidación completa ante delete/rollback/cambio
# de DB; delta incremental (solo keys tocadas desde last_seq) en el resto.
_SOC_CACHE = {"db_path": None, "last_seq": None, "flaggeados": {}, "sin_cob": {}}


def _soc_scan_one(r, SOC):
    """Devuelve (kind, entry) para una fila de `facts`: 'flagged', 'sin_cob' o (None, None)."""
    f = _fjson(r)
    flags = SOC.scan(f)
    if flags:
        return "flagged", {"key": f["key"], "version": f["version"], "value": f["value"],
                           "fuente": f["fuente"], "verified": f["verified"],
                           "authority": f["authority"], "stale": f["stale"], "flags": flags}
    cov = SOC.coverage(f)
    if cov.get("regex_semantica") == "n/a":
        return "sin_cob", {"key": f["key"], "version": f["version"],
                           "fuente": f["fuente"], "verified": f["verified"],
                           "stale": f["stale"], "cobertura": cov}
    return None, None


def _soc_full_scan(c, SOC):
    flaggeados, sin_cob = {}, {}
    for r in c.execute("SELECT * FROM facts"):
        kind, entry = _soc_scan_one(r, SOC)
        if kind == "flagged":
            flaggeados[entry["version"]] = entry
        elif kind == "sin_cob":
            sin_cob[entry["version"]] = entry
    return flaggeados, sin_cob


def _soc_delta_keys(c, last_seq):
    """Keys tocadas desde `last_seq`. write/retirar/restore/degradar_chat traen la key directo;
    `stale` trae las versiones `affected` (que mapeo a sus keys). Ignora ops que no mutan facts."""
    keys = set()
    affected_versions = []
    for r in c.execute("SELECT op, key, payload FROM facts_log WHERE seq > ?", (last_seq,)):
        op = r["op"]
        if op in ("write", "retirar", "restore", "degradar_chat") and r["key"]:
            keys.add(r["key"])
        elif op == "stale":
            try:
                affected_versions.extend(json.loads(r["payload"] or "{}").get("affected") or [])
            except Exception:
                pass
    if affected_versions:
        ph = ",".join("?" * len(affected_versions))
        for kr in c.execute(f"SELECT key FROM facts WHERE version IN ({ph})",
                            tuple(affected_versions)):
            keys.add(kr["key"])
    return keys


def _soc_result(cache):
    out = sorted(cache["flaggeados"].values(),
                 key=lambda x: (not any(fl["severidad"] == "P0" for fl in x["flags"]), x["key"]))
    without_cob = sorted(cache["sin_cob"].values(), key=lambda x: x["key"])
    return {"available": True, "flaggeados": out, "n": len(out),
            "sin_cobertura": without_cob[:200], "n_sin_cobertura": len(without_cob)}


@_serial
def _memory_soc():
    """MEMORY SOC: scans all facts with the deterministic structural detector (soc_memoria). Returns
    the flagged ones + those with NO semantic coverage (multi-language), so a fact in another language
    does not stay silently 'clean'.

    (#195) watermark: el resultado se materializa por (db_path, MAX(seq) de facts_log). Sin cambios
    retorna O(1); delta incremental re-escanea SOLO las keys tocadas; rescan completo únicamente en
    arranque en frío, cambio de DB, `delete` o rollback (MAX(seq) < last_seq)."""
    m = _memory()
    if m is None:
        return {"available": False, "flaggeados": [], "sin_cobertura": []}
    try:
        import memory_soc as SOC
        c = m.conn
        db_path = m.path or ""
        max_seq = c.execute("SELECT COALESCE(MAX(seq),0) FROM facts_log").fetchone()[0]
        cache = _SOC_CACHE
        needs_full = (cache["db_path"] != db_path or cache["last_seq"] is None
                      or max_seq < cache["last_seq"])
        if not needs_full and max_seq > cache["last_seq"]:
            needs_full = c.execute(
                "SELECT 1 FROM facts_log WHERE seq > ? AND op = 'delete' LIMIT 1",
                (cache["last_seq"],)).fetchone() is not None
        if needs_full:
            flaggeados, sin_cob = _soc_full_scan(c, SOC)
            cache.update(db_path=db_path, last_seq=max_seq,
                         flaggeados=flaggeados, sin_cob=sin_cob)
            return _soc_result(cache)
        if max_seq == cache["last_seq"]:
            return _soc_result(cache)
        # delta incremental: re-escanea SOLO las keys tocadas desde last_seq.
        keys = list(_soc_delta_keys(c, cache["last_seq"]))
        if keys:
            ph = ",".join("?" * len(keys))
            for r in c.execute(f"SELECT * FROM facts WHERE key IN ({ph})", tuple(keys)):
                v = r["version"]
                cache["flaggeados"].pop(v, None)
                cache["sin_cob"].pop(v, None)
                kind, entry = _soc_scan_one(r, SOC)
                if kind == "flagged":
                    cache["flaggeados"][v] = entry
                elif kind == "sin_cob":
                    cache["sin_cob"][v] = entry
        cache["last_seq"] = max_seq
        return _soc_result(cache)
    finally:
        m.close()


def _revocations_pending():
    """PURE READ: proposed (multi-signature) revocations not yet executed + current quorum."""
    m = _memory()
    if m is None:
        return {"available": False, "quorum": None, "pendientes": []}
    try:
        return {"available": True, "quorum": m.revocation_quorum(),
                "pendientes": m.pending_revocations()}
    finally:
        m.close()


def _memory_integrity():
    """INTEGRITY: replays the hash chain and reconciles facts_log↔facts (verify). Read-only."""
    m = _memory()
    if m is None:
        return {"available": False}
    try:
        return {"available": True, **m.verify()}
    finally:
        m.close()


def _delete_key(key):
    m = _memory()
    if m is None:
        return {"ok": False, "error": "memory is not configured"}
    try:
        m.delete(key)
        return {"ok": True, "key": key}
    except Exception as e:
        return {"ok": False, "error": str(e)}
    finally:
        m.close()


def _rename_api_fields(record, names):
    """Translate schema fields without touching arbitrary nested user data."""
    return {names.get(key, key): value for key, value in record.items()}


def _incidentes():
    """Lists escape incidents (active + history) from governed memory, with the DERIVED agent state
    (not just the incident) for the dashboard."""
    m = _memory()
    if m is None:
        return {"available": False, "active": [], "history": []}
    try:
        import incident_lifecycle as INC
        historia = []
        for i in INC.list_incidents(m):
            i = dict(i)
            i["estado_agente"] = INC.agent_status(m, i.get("agent_id"))
            historia.append(i)
        fields = {"estado_agente": "agent_status", "estado": "status", "problema": "problem",
                  "modo_escape": "escape_mode", "comando": "command", "detalle": "detail",
                  "mitigacion": "mitigation"}
        return {"available": True, "active": [_rename_api_fields(i, fields) for i in INC.active_incidents(m)],
                "history": [_rename_api_fields(i, fields) for i in historia]}
    finally:
        m.close()


def _incident_op_via_monitor(op):
    """Sends ONE incident op to the MONITOR over socket (single writer). Returns {ok, ...}."""
    import socket
    import monitor_ipc as IPC
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10.0)
    try:
        s.connect(MONITOR_SOCK)
    except OSError as e:
        return {"ok": False, "error": f"could not connect to the monitor ({MONITOR_SOCK}): {e}"}
    try:
        cli = IPC.MonitorClient(sock=s)
        return cli.request(op)
    finally:
        s.close()


def _rehabilitar_directo_via_monitor(iid):
    """HUMAN: QUARANTINE → REHABILITATED (return to production directly, without patch)."""
    return _incident_op_via_monitor({"operation_type": "rehabilitate_incident", "id": iid})


def _delete_via_monitor(iid, reason):
    """HUMAN: QUARANTINE → DELETED (delete the agent, terminal)."""
    return _incident_op_via_monitor({"operation_type": "delete_incident", "id": iid, "reason": reason})


def _write_fact_via_monitor(key, value, unit="", user="", scope="privado"):
    """HUMAN (chat): persists a fact told by the user into governed memory. Goes over the governance
    socket (single writer) as op `escribir_hecho` (source usuario). `user` is the AUTHENTICATED
    username (from the dashboard session), never read from the untrusted body."""
    return _incident_op_via_monitor({"tipo": "escribir_hecho", "key": key,
                                      "value": value, "unit": unit,
                                      "usuario": user, "alcance": scope})


_ULTIMO_FORECAST = {}  # metrica -> value (último signal escrito, para no versionar en cada poll)


def _persist_forecast(signal):
    """Persiste la señal de forecast como observed SOLO si cambió (evita versionar cada poll).

    La clave es `forecast:drift:<metrica>`; el monitor la escribe con fuente 'forecast:<metodo>',
    verified=0/authority=0 (no promovible por el trigger DB)."""
    metrica = signal["metrica"]
    value = {"actual": signal["ultimo_valor"], "forecast": signal["forecast"],
             "drift": signal["drift"], "metodo": signal["metodo"]}
    if _ULTIMO_FORECAST.get(metrica) == value:
        return {"ok": True, "version": None, "detalle": "sin cambios (no re-versiona)"}
    r = _incident_op_via_monitor({"tipo": "escribir_forecast",
                                   "key": "forecast:drift:" + metrica,
                                   "value": value, "metodo": signal["metodo"],
                                   "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
    if r.get("ok"):
        _ULTIMO_FORECAST[metrica] = value
    return r


CHUNK_THRESHOLD = 4000  # if text exceeds this, it is stored mapped in chunks (book)


_BOOK_REF_RE = re.compile(r"^((?:[A-Za-zÁ-úÑñ0-9]+\s+)+\d+\s*:\s*\d+)")
_REF_RE_CAP = re.compile(r"^(\d+\s*:\s*\d+)")


def _reference(line):
    """Extracts a 'Book Cap:Vers' (Juan 3:16) or 'Cap:Vers' (3:16) reference at the start, or None."""
    s = (line or "").strip()
    m = _BOOK_REF_RE.match(s)
    if m:
        return m.group(1).strip()
    m = _REF_RE_CAP.match(s)
    if m:
        return m.group(1).strip()
    return None


def _chunk_text(text):
    """Splits text into STRUCTURAL chunks with coordinates (page, para) and, if applicable, a REFERENCE
    (verse / numbered section like 'Juan 3:16'). Enables positional retrieval ('page 50, third
    paragraph'), by reference ('Juan 3:16') and by content (FTS).

    Pages are marked with form-feed (\f, which pdftotext emits); within each page, paragraphs by blank
    line. If most paragraphs start with a reference, they are grouped by reference (verse structure)."""
    paginas = re.split(r"\f", text)
    parrafos = []
    for p_idx, pagina in enumerate(paginas, start=1):
        for q_idx, par in enumerate((p.strip() for p in re.split(r"\n\s*\n", pagina) if p.strip()),
                                    start=1):
            ref = _reference(par)
            text_par = par
            if ref and par.startswith(ref):
                # the reference lives in meta.ref; the body does not repeat it
                text_par = par[len(ref):].strip(" :.-")
            parrafos.append({"text": text_par, "page": p_idx, "para": q_idx, "ref": ref})
    with_ref = sum(1 for p in parrafos if p["ref"])
    if with_ref and parrafos and with_ref / len(parrafos) >= 0.5:
        chunks = []
        for p in parrafos:
            if p["ref"]:
                chunks.append(p)
            elif chunks:
                chunks[-1]["text"] += "\n" + p["text"]  # line without ref: appended to previous verse
            else:
                chunks.append(p)
        return chunks
    return parrafos


def _ingest_document(filename, data_b64, url, text, user, alcance="privado"):
    """Ingests an ORIGIN into governed memory with PROVENANCE (right to be forgotten).

    Supported: PDF (file), text/other documents (file or pasted) and WEB LINK (url).
    1) Extracts/downloads the text.
    2) Creates the root `doc:<tipo>:<sha256>` (claim, meta.tipo='documento', with the URL if applicable).
    3) If it is a LONG text (book): stores it MAPPED in chunks `chunk:<sha>:<n>` with coordinates
       (page, para), to retrieve a PORTION without bringing the whole book. If short: extracts facts
       (LLM) and writes them with `derived_from` → root, so deleting the root reaches the WHOLE tree
       (including what other users re-wrote)."""
    import hashlib as _hl
    if url:
        text_doc, err = _fetch_url_text(url)
        if err:
            return {"ok": False, "error": err}
        kind = "url"
        ident = url.strip()
        sha = _hl.sha256(ident.encode("utf-8")).hexdigest()
    elif text:
        text_doc = text[:MAX_PDF_CHARS]
        kind = "text"
        ident = text_doc
        sha = _hl.sha256(ident.encode("utf-8")).hexdigest()
    else:
        d = _extract_document(filename, data_b64)
        if d["error"]:
            return {"ok": False, "error": d["error"]}
        text_doc = d["texto"]
        kind = d["tipo"]
        try:
            raw = base64.b64decode(data_b64 or "")
        except Exception:
            raw = None
        ident = (raw or text_doc.encode("utf-8"))
        sha = _hl.sha256(ident).hexdigest()
    if not text_doc.strip():
        return {"ok": False, "error": "content is empty"}
    # Cortex chunk retrieval is not scoped by user. Do not persist private documents through
    # the shared chunk namespace until scoped retrieval is available.
    if alcance != "publico":
        return {"ok": False, "error": "Private document ingestion is unavailable until document retrieval supports user scope."}
    doc_key = f"doc:{kind}:{sha[:16]}"
    doc_meta = {"tipo": "documento", "sub_tipo": kind, "filename": filename or "",
                "sha256": sha, "chars": len(text_doc)}
    if url:
        doc_meta["url"] = url.strip()
    r = _incident_op_via_monitor({"tipo": "escribir_hecho", "key": doc_key,
                                   "value": doc_meta, "unit": "", "usuario": user,
                                   "alcance": alcance})
    if not r.get("ok"):
        return {"ok": False, "error": "document root: " + (r.get("detalle") or r.get("error"))}
    doc_version = r.get("version")
    if len(text_doc) > CHUNK_THRESHOLD:
        # BOOK / long document: store MAPPED in chunks with coordinates (page, para), to retrieve a
        # PORTION (e.g. a verse or a paragraph) without bringing the whole book.
        chunks = _chunk_text(text_doc)
        n = 0
        for i, c in enumerate(chunks):
            meta_c = {"n": i, "page": c["page"], "para": c["para"], "chars": len(c["text"])}
            if c.get("ref"):
                meta_c["ref"] = c["ref"]
            rr = _incident_op_via_monitor({"tipo": "escribir_chunk",
                                            "key": f"chunk:{sha[:16]}:{i}",
                                            "value": c["text"], "usuario": user,
                                            "meta": meta_c,
                                            "derived_from": {doc_key: doc_version}})
            if rr.get("ok"):
                n += 1
        return {"ok": True, "doc_key": doc_key, "tipo": kind, "sha256": sha,
                "chars": len(text_doc), "n_chunks": n,
                "n_pages": (chunks[-1]["page"] if chunks else 0)}
    # Fable paso 1: SIEMPRE guardar el crudo byte-exacto. Un script/documento corto no debe
    # perderse (el extractor de hechos no extrae nada de un script). chunk:<sha>:raw con el texto
    # íntegro, sin pasar por _chunk_text (que hace .strip() y muta la reconstrucción).
    _incident_op_via_monitor({"tipo": "escribir_chunk",
                               "key": f"chunk:{sha[:16]}:raw",
                               "value": text_doc, "usuario": user,
                               "meta": {"raw": True, "chars": len(text_doc)},
                               "derived_from": {doc_key: doc_version}})
    facts = []
    try:
        import llm_gateway as LG
        facts = LG.extract_facts([{"role": "user", "content": "Texto del documento:\n" + text_doc[:15000]}])
    except Exception as e:
        return {"ok": False, "error": "fact extraction: %s" % e}
    n = 0
    clarificaciones = []
    for f in facts[:100]:
        rr = _incident_op_via_monitor({"tipo": "escribir_hecho", "key": f["key"],
                                        "value": f["value"], "unit": f.get("unit", ""),
                                        "usuario": user, "alcance": alcance,
                                        "derived_from": {doc_key: doc_version}})
        if rr.get("ok"):
            n += 1
        elif rr.get("clarification") == "required":
            # (denylist) key revocada + value distinto: el monitor pide supersede/relearn.
            # Se SURFACE al frontend para que el usuario declare la intención.
            clarificaciones.append({"key": f["key"], "value": f["value"],
                                    "detalle": rr.get("detalle")})
    result = {"ok": True, "doc_key": doc_key, "tipo": kind, "sha256": sha,
              "chars": len(text_doc), "n_hechos": n}
    if clarificaciones:
        result["clarificaciones"] = clarificaciones
    return result


def _ingest_pdf(filename, data_b64, user, alcance="privado"):
    """Compat: PDF ingestion via the unified path (tipo 'pdf')."""
    return _ingest_document(filename, data_b64, None, None, user, alcance=alcance)


def _propose_revocation_via_monitor(key, author, reason, category="otro"):
    """HUMAN: STEP 1 of multi-signature deletion (proposes; does NOT execute until quorum)."""
    return _incident_op_via_monitor({"tipo": "proponer_revocacion_hecho", "key": key,
                                      "autor": author, "motivo": reason,
                                      "categoria": category})


def _register_pubkey_via_monitor(user, pubkey_hex):
    """HUMAN: registers the validator's active-scheme public key in memory (governed fact)."""
    return _incident_op_via_monitor({"tipo": "registrar_pubkey_hecho",
                                      "usuario": user, "pubkey_hex": pubkey_hex})


def _vote_revocation_via_monitor(key, author):
    """HUMAN: STEP 2 (active-scheme SIGNED vote from a different validator; at quorum it executes the
    tombstone). The dashboard SIGNS the vote with the authenticated user's key and registers their
    public key in memory before voting (P0 A5, real multi-signature)."""
    # 1) hash of the pending proposal (read-only memory read)
    hash_proposal = None
    m = _memory()
    if m is not None:
        try:
            pend = m.current_raw("revocacion_pendiente:" + key)
            if pend is not None:
                hash_proposal = (pend.get("value") or {}).get("hash_propuesta")
        finally:
            m.close()
    if not hash_proposal:
        return {"ok": False, "error": "no pending proposal with a hash to sign"}
    # 2) ensure the user's key + register their public key in memory (idempotent)
    try:
        pub = auth.ensure_ed25519(author)
    except ValueError as e:
        return {"ok": False, "error": str(e)}
    reg = _register_pubkey_via_monitor(author, pub)
    if not reg.get("ok"):
        return {"ok": False, "error": f"registrar pubkey: {reg.get('detalle') or reg.get('error')}"}
    # 3) sign and vote
    ts_exp = int(time.time()) + 300
    try:
        signature = auth.sign_vote(author, "voto_revocacion", hash_proposal, ts_exp)
    except ValueError as e:
        return {"ok": False, "error": str(e)}
    return _incident_op_via_monitor({"tipo": "votar_revocacion_hecho", "key": key,
                                      "autor": author, "firma_hex": signature, "ts_exp": ts_exp})


def _set_quorum_revocation_via_monitor(n, author):
    """HUMAN (admin): configures how many distinct validators are required to delete."""
    return _incident_op_via_monitor({"tipo": "set_quorum_revocacion_hecho",
                                      "quorum": n, "autor": author})


def _restore_fact_via_monitor(key, author, reason):
    """HUMAN: removes a key's denylist (allows re-learning it)."""
    return _incident_op_via_monitor({"tipo": "restaurar_hecho", "key": key,
                                      "autor": author, "motivo": reason})


def _delete_fact_via_monitor(key, author, reason, category="otro"):
    """HUMAN (mono-usuario): borrado gobernado DIRECTO (sin quorum). Solo cuando hay un único
    usuario activo; de lo contrario se usa el flujo multi-firma (proponer -> votar)."""
    return _incident_op_via_monitor({"tipo": "eliminar_hecho", "key": key,
                                      "autor": author, "motivo": reason,
                                      "categoria": category})


def _patch_and_rehabilitate_via_monitor(iid, mitigation):
    """HUMAN: QUARANTINE → EN_REVISION → PATCHED → REHABILITATED (remove threat and re-enable).

    The dashboard does NOT write the store: forwards the transitions to the single writer (monitor).
    Each transition is recorded in the monitor's journal. Returns {ok, ...} to answer the HTTP."""
    import socket
    import monitor_ipc as IPC
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10.0)
    try:
        s.connect(MONITOR_SOCK)
    except OSError as e:
        return {"ok": False, "error": f"could not connect to the monitor ({MONITOR_SOCK}): {e}"}
    try:
        cli = IPC.MonitorClient(sock=s)
        r1 = cli.request({"operation_type": "review_incident", "id": iid, "detail": "revisado desde dashboard"})
        if not r1.get("ok"):
            return {"ok": False, "error": f"revisar: {r1.get('detalle')}"}
        r2 = cli.request({"operation_type": "patch_incident", "id": iid, "mitigation": mitigation})
        if not r2.get("ok"):
            return {"ok": False, "error": f"parchear: {r2.get('detalle')}"}
        r3 = cli.request({"operation_type": "rehabilitate_incident", "id": iid})
        return {"ok": bool(r3.get("ok")), "id": iid,
                "estado": "rehabilitado" if r3.get("ok") else None,
                "detalle": r3.get("detalle")}
    finally:
        s.close()


def _tools():
    """Tool CMDB: lists the `herramienta:<id>:estado` table (state/origin/hash)."""
    m = _memory()
    if m is None:
        return {"available": False, "tools": []}
    try:
        import tool_lifecycle as HR
        return {"available": True, "tools": [_rename_api_fields(tool, {"estado": "status", "origen": "origin"}) for tool in HR.list_tools(m)]}
    finally:
        m.close()


def _mcp():
    """MCP CMDB (servers/tools/recipes del catálogo gobernado) + estado del daemon de egreso.

    Lectura pura: el dashboard NO gobierna acá (las transiciones descrubrir/pinear/revocar van por
    el monitor, single-writer, vía gobernanza). Expone el estado + un indicador de DRIFT: el catálogo
    PINEADO en el store vs lo que el daemon tiene activo (lee /etc/hcma/mcp.json, root-owned). Un pin
    recién hecho en la UI todavía requiere materializar /etc/hcma/mcp.json + restart del daemon para
    quedar activo; `drift.desincronizado` lo hace visible."""
    m = _memory()
    tools, recipes = [], []
    pinned_servers, pinned_tools, pinned_recipes = [], 0, 0
    pinned_hashes = {}  # (server_id, tool) -> hash_schema pineado en el store
    available = m is not None
    if m is not None:
        try:
            import mcp_catalog as MC
            tools = [_rename_api_fields(t, {"estado": "status", "descripcion": "description",
                                            "riesgo": "risk"}) for t in MC.list_tools(m)]
            recipes = [_rename_api_fields(r, {"estado": "status", "descripcion": "description"})
                       for r in MC.list_recipes(m)]
            snap = MC.snapshot_pinned(m)
            pinned_servers = sorted((snap.get("servers") or {}).keys())
            pinned_tools = sum(len(t) for t in (snap.get("tools") or {}).values())
            for sid, tmap in (snap.get("tools") or {}).items():
                for tool, t in tmap.items():
                    pinned_hashes[(sid, tool)] = t.get("hash_schema")
            rsnap = MC.snapshot_recipes(m)
            pinned_recipes = sum(len(r) for r in rsnap.values())
        finally:
            m.close()
    daemon = {"ok": False, "error": "hcma-mcp-egress no consultable"}
    daemon_tools = []
    try:
        import mcp_egress_client as EC
        # TTL (single-flight): no golpear el socket del daemon en cada refresco del panel.
        daemon = _ttl("mcp_ping", 5.0, lambda: EC.ping())
    except Exception as e:
        daemon = {"ok": False, "error": str(e)}
    if daemon.get("ok"):
        try:
            import mcp_egress_client as EC
            _meta, _body = _ttl("mcp_tools_list", 30.0, lambda: EC.list_tools())
            daemon_tools = _meta.get("tools") or []
        except Exception:
            daemon_tools = []  # sin hash para comparar (best-effort; el conteo ya viajó en ping)
    drift = None
    if available and daemon.get("ok"):
        import mcp_catalog as MC
        daemon_servers = sorted(daemon.get("servers") or [])
        daemon_hashes = {}
        for dt in daemon_tools:
            sid, tool = dt.get("server_id"), dt.get("tool")
            if sid and tool:
                daemon_hashes[(sid, tool)] = MC.hash_tool(
                    tool, dt.get("descripcion", ""), dt.get("input_schema", {}) or {})
        hash_drift = pinned_hashes != daemon_hashes
        drift = {
            "catalogo_pineado": {"servers": pinned_servers, "tools": pinned_tools,
                                 "recipes": pinned_recipes},
            "daemon_activo": {"servers": daemon_servers,
                              "tools": daemon.get("tools", 0),
                              "recipes": daemon.get("recetas", 0)},
            "hash_desincronizado": hash_drift,
            "desincronizado": (pinned_servers != daemon_servers
                               or pinned_tools != daemon.get("tools", 0)
                               or hash_drift),
        }
    return {"available": available, "tools": tools, "recipes": recipes, "daemon": daemon,
            "drift": drift}


def _tool_action_via_monitor(tool_id, type_op, extra=None):
    """Sends a HUMAN tool-governance ACTION to the MONITOR over socket.

    The dashboard does NOT write the store: forwards the transition to the single writer (monitor). The
    ops are those of the GOBERNANZA_OPS allowlist (approve installation/cabling, mark installed,
    reject). The agent never triggers them (only the human operates the dashboard)."""
    import socket
    import monitor_ipc as IPC
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10.0)
    try:
        s.connect(MONITOR_SOCK)
    except OSError as e:
        return {"ok": False, "error": f"could not connect to the monitor ({MONITOR_SOCK}): {e}"}
    try:
        cli = IPC.MonitorClient(sock=s)
        op = {"operation_type": type_op, "tool_id": tool_id}
        if extra:
            op.update(extra)
        return cli.request(op)
    finally:
        s.close()


# ── governed action (quorum for security-degrading actions) ────────────────
# De-quarantine/rehabilitate, delete, patch-and-remove (incidents) and approve installation/cabling
# (tools) MUST require quorum (active-scheme multi-signature) unless there is a single user who can act.
# With a single user there is no co-validator: it executes directly (audited).


def _n_users_active():
    """Count enabled users who can execute actions."""
    return sum(1 for u in auth.list_users()
               if u.get("enabled") and auth.can_act(u.get("role")))


def _action_directa_via_monitor(action_type, objective, author, payload=None):
    """Executes a security action DIRECTLY (without quorum) over the monitor's already-audited channel.
    Only used in single-user mode (no co-validator possible)."""
    payload = payload or {}
    if action_type == "rehabilitate_incident":
        return _incident_op_via_monitor({"operation_type": "rehabilitate_incident", "id": objective})
    if action_type == "delete_incident":
        return _incident_op_via_monitor({"operation_type": "delete_incident", "id": objective,
                                          "motivo": payload.get("reason", "")})
    if action_type == "patch_rehabilitate_incident":
        return _patch_and_rehabilitate_via_monitor(objective, payload.get("mitigation", ""))
    if action_type == "approve_tool_installation":
        return _tool_action_via_monitor(objective, "approve_tool_installation")
    if action_type == "approve_tool_wiring":
        return _tool_action_via_monitor(objective, "approve_tool_wiring")
    if action_type in ("pin_mcp_server", "pinear_mcp_server"):
        return _incident_op_via_monitor({"operation_type": "pin_mcp_server", "server_id": objective})
    if action_type in ("pin_mcp_tool", "pinear_mcp_tool"):
        return _incident_op_via_monitor({"operation_type": "pin_mcp_tool", "server_id": objective,
                                         "tool": payload.get("tool"),
                                         "input_schema": payload.get("input_schema", {}),
                                         "descripcion": payload.get("descripcion", ""),
                                         "riesgo": payload.get("riesgo", 1)})
    return {"ok": False, "error": f"acción de seguridad desconocida: {action_type}"}


def _propose_action_governed_via_monitor(action_type, objective, author, reason, payload=None):
    """HUMAN: STEP 1 of a governed action (proposes; does NOT execute until quorum)."""
    return _incident_op_via_monitor({"operation_type": "propose_governed_action",
                                      "action_type": action_type, "target": objective,
                                      "author": author, "reason": reason,
                                      "payload": payload or {}})


def _vote_action_governed_via_monitor(proposal_hash, author):
    """HUMAN: STEP 2 (active-scheme SIGNED vote; at quorum the monitor executes the domain)."""
    m = _memory()
    if m is not None:
        try:
            pend = m.current_raw("accion_gobernada:" + proposal_hash)
            if pend is not None:
                hash_calc = (pend.get("value") or {}).get("hash_propuesta") or proposal_hash
            else:
                hash_calc = proposal_hash
        finally:
            m.close()
    else:
        hash_calc = proposal_hash
    try:
        pub = auth.ensure_ed25519(author)
    except ValueError as e:
        return {"ok": False, "error": str(e)}
    reg = _register_pubkey_via_monitor(author, pub)
    if not reg.get("ok"):
        return {"ok": False, "error": f"registrar pubkey: {reg.get('detalle') or reg.get('error')}"}
    ts_exp = int(time.time()) + 300
    try:
        signature = auth.sign_vote(author, "voto_accion_gobernada", hash_calc, ts_exp)
    except ValueError as e:
        return {"ok": False, "error": str(e)}
    return _incident_op_via_monitor({"operation_type": "vote_governed_action",
                                      "proposal_hash": proposal_hash,
                                      "author": author, "signature_hex": signature, "ts_exp": ts_exp})


def _actions_gobernadas():
    """PURE READ: pending governed actions + quorum + number of users who can act."""
    m = _memory()
    if m is None:
        return {"available": False, "quorum": 1, "user_count": _n_users_active(),
                "pending": []}
    try:
        return {"available": True, "quorum": m.revocation_quorum(),
                "user_count": _n_users_active(),
                "pending": [_rename_api_fields(action, {"hash_propuesta": "proposal_hash", "tipo_accion": "action_type", "objetivo": "target", "propuesta_por": "proposed_by", "motivo": "reason", "n_votos": "vote_count", "estado": "status"}) for action in m.pending_governed_actions()]}
    finally:
        m.close()


def _inventory():
    """System SBOM (binaries + versions + mathlib + python packages + vulnerabilities)."""
    import inventory as INV
    inv = INV.enumerate_inventory()
    return {"binaries": [_rename_api_fields(binary, {"nombre": "name", "disponible": "available"}) for binary in inv["binarios"]],
            "mathlib_version": inv["mathlib_version"],
            "python_package_count": inv["n_paquetes_python"],
            "vulnerabilities": _rename_api_fields(inv["vulnerabilidades"], {"pip_check_roto": "broken_dependencies"})}


def _inventory_manifest():
    """Generates the FROZEN manifest (JSON + hash) for separate replication/scanning."""
    import inventory as INV
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "resultados",
                        "inventario_manifest.json")
    doc = INV.create_manifest(path)
    return {"ok": True, "hash": doc["hash"], "path": path}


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


class Handler(BaseHTTPRequestHandler):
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

    def _login(self):
        body = self._read_json()
        username = (body.get("username") or "").strip()
        password = body.get("password") or ""
        code = (body.get("code") or "").strip()
        ip = self.client_address[0]
        # anti-brute-force: exponential backoff per (username, IP), checked BEFORE the user
        # lookup so it is symmetric (does not reveal whether the username exists).
        if auth.is_locked(username, ip):
            wait = int(round(auth.backoff_remaining(username, ip)))
            return self._send(423, {"ok": False, "locked": True, "backoff_seconds": wait,
                                   "error": f"too many failed attempts; retry in {wait} s."})
        # (hallazgo: amplificación de CPU) tope por IP independiente del usuario, ANTES de quemar
        # PBKDF2: un atacante que rota usuarios inexistentes no activa el backoff por-usuario y
        # podía quemar ~145 ms de CPU por petición sin límite. 429 solo tras N fallos de ESA IP.
        if auth.ip_locked(ip):
            return self._send(429, {"ok": False, "rate_limited": True,
                                   "error": "too many failed attempts from this IP"})
        u = auth.user(username)
        if u is None or not u["enabled"]:
            # (anti-enumeración) un usuario inexistente quema el MISMO PBKDF2 (timing) y devuelve
            # la MISMA respuesta (401) que un usuario válido con contraseña incorrecta.
            auth._dummy_verify_password(password)
            # se registra para que también cuente en el tope por-IP y en el backoff por-usuario.
            auth.record_attempt(username, ip, success=False, event="usuario_inexistente")
            return self._send(401, {"ok": False, "error": "Invalid credentials"})
        if not auth.authenticate(username, password):
            auth.record_attempt(username, ip, success=False, event="credenciales_invalidas")
            # (H6) global cap — SIGNAL only, NOT a defense. Applied on the FAILED path so a
            # correct password is never blocked (the pre-auth gate re-introduced an account DoS).
            # It only changes 401→429 to signal a distributed brute-force; it does NOT throttle the
            # attacker (same number of attempts). The real defenses are: per-IP exponential backoff
            # (is_locked above), PBKDF2 password hash, and 2FA.
            if auth.failed_count(username) >= auth.MAX_LOGIN_ATTEMPTS * 3:
                return self._send(429, {"ok": False, "rate_limited": True,
                                       "error": "too many global attempts; retry in a few minutes"})
            return self._send(401, {"ok": False, "error": "Invalid credentials"})
        # contraseña correcta: recién acá se evalúa el IP. Solo delata la allowlist a quien ya
        # conoce la contraseña (no hay enumeración por status ni por timing).
        if not auth.check_ip(u, ip):
            return self._send(403, {"ok": False, "error": "IP address not authorized"})
        if u.get("totp_enabled"):
            # loginStep() (frontend) envía SOLO usuario+password para preguntar si falta 2FA:
            # un `code` vacío NO es un fallo de TOTP, es el pedido del código. No se cuenta como
            # intento fallido (antes se registraba 'totp_invalido:sin_match' en cada paso y se
            # inflaba el backoff/lockout, lo que parecía "desincronía").
            if not code:
                return self._send(200, {"ok": False, "need_code": True})
            # (hallazgo 18) los fallos de TOTP también cuentan para el bloqueo, y el éxito se
            # registra SOLO tras la autenticación completa (2FA incluida).
            if not auth.verify_totp_once(username, u["totp_secret"], code):
                off = auth.totp_offset(u["totp_secret"], code)
                ev = "totp_invalido" + (f":offset={off:+d}" if off is not None else ":sin_match")
                auth.record_attempt(username, ip, success=False, event=ev)
                return self._send(401, {"ok": False, "error": "Invalid 2FA code", "need_code": True})
            auth.record_attempt(username, ip, success=True, event="login")
            auth.touch_login(username)
            token = auth.create_session(username)
            return self._send(200, {"ok": True, "user": _public_user(u)},
                              cookie=_cookie_header(token))
        # primer login: forzar activación de 2FA
        secret = auth.ensure_totp_secret(username)
        if not code:
            return self._send(200, {"ok": False, "need_setup": True, "secret": secret,
                                    "otpauth_url": auth.totp_uri(secret, username)})
        if not auth.verify_totp_once(username, secret, code):
            off = auth.totp_offset(secret, code)
            ev = "totp_invalido" + (f":offset={off:+d}" if off is not None else ":sin_match")
            auth.record_attempt(username, ip, success=False, event=ev)
            return self._send(401, {"ok": False, "error": "Invalid 2FA code", "need_setup": True})
        auth.enable_totp(username, secret)
        auth.record_attempt(username, ip, success=True, event="login")
        auth.touch_login(username)
        token = auth.create_session(username)
        return self._send(200, {"ok": True, "user": _public_user(auth.user(username))},
                          cookie=_cookie_header(token))

    def _logout(self):
        tok = self._session_token()
        if tok:
            auth.destroy_session(tok)
        return self._send(200, {"ok": True}, cookie=_cookie_header(None))

    def _change_own_password(self):
        """Own password change (self-service). Clears must_change_password.

        Preserva la sesión ACTUAL (except_token): rotar la contraseña expulsa las demás sesiones
        (cookie robado), pero no desloguea a quien la cambia desde el dashboard."""
        body = self._read_json()
        try:
            auth.change_own_password(self._user["username"],
                                     body.get("old_password", ""),
                                     body.get("new_password", ""),
                                     except_token=self._session_token())
        except ValueError as e:
            return self._send(400, {"ok": False, "error": str(e)})
        return self._send(200, {"ok": True})

    def _llm_config_set(self):
        """Saves the LLM config (panel). Whitelist only; the API key is never overwritten with empty nor
        with the masked placeholder. `api_key: null` DELETES the active provider's key. Admin-only (set the
        LLM connection)."""
        body = self._read_json()
        data = {}
        for k in llm_config.FIELDS:
            if k not in body:
                continue
            v = body[k]
            if k == "api_key":
                if v is None:
                    data["api_key"] = None  # explicit deletion
                elif str(v) and not str(v).startswith("••••"):
                    data["api_key"] = v  # new key
                continue
            data[k] = v
        if "model_type" in data:
            mt = data["model_type"]
            if mt in ("", None, False):
                data["model_type"] = ""
            elif mt not in ("text", "image_in", "image_out", "audio_in", "audio_out",
                            "video", "multimodal"):
                return self._send(400, {"ok": False, "error": "invalid model_type: %s" % mt})
        if "local_llm" in body:
            ll = body["local_llm"]
            if not isinstance(ll, dict):
                return self._send(400, {"ok": False, "error": "local_llm must be an object"})
            try:
                port = int(ll.get("port") or 8080)
            except (TypeError, ValueError):
                return self._send(400, {"ok": False, "error": "invalid local_llm.port"})
            data["local_llm"] = {
                "enabled": bool(ll.get("enabled")),
                "port": max(1, min(port, 65535)),
                "model": str(ll.get("model") or "local").strip() or "local",
            }
        llm_config.save(data)
        return self._send(200, {"ok": True, "config": llm_config.masked()})

    def _llm_key_delete(self):
        """Deletes ONE provider's API key (without changing the active provider). Admin-only.

        Fable (fable_llm_key_perdida): deletion must not go through `save` because `save` would also change
        the active provider."""
        body = self._read_json()
        provider = body.get("provider") or ""
        if not provider:
            return self._send(400, {"ok": False, "error": "provider is required"})
        llm_config.delete_api_key(provider)
        return self._send(200, {"ok": True, "config": llm_config.masked()})

    def _llm_test(self):
        """Tests the provider connection (lists /models). Uses the form values if they come in the body.
        The key is resolved ANTI-LEAK via conn_for: only reuses the provider's saved key if the origin of
        base_url matches the saved one (never sends the key to an arbitrary host)."""
        body = self._read_json()
        base, key, provider = llm_gateway.conn_for(
            body.get("provider"), body.get("base_url"), body.get("api_key"))
        if not key:
            return self._send(400, {"ok": False, "error": "API key is not configured"})
        n, err = llm_gateway.test_models(base, key, provider)
        if err:
            return self._send(502, {"ok": False, "error": err})
        return self._send(200, {"ok": True, "modelos": n,
                                "detalle": "connection OK (%d models)" % n})

    def _restart(self):
        """Restarts the DASHBOARD (not the governed runtime). Admin-only + audited.

        Rootless mechanism: exits with a code != 0 and systemd `Restart=on-failure` relaunches it. Only
        applies when running under hcma-dashboard.service; in dev (python3 app.py) it simply terminates the
        process."""
        import threading
        actor = self._user.get("username") if self._user else "?"
        print(f"[restart] dashboard restart requested by {actor}", flush=True)
        def _do():
            time.sleep(1.0)  # give margin for the response to reach the client
            os._exit(1)      # exit code != 0 => systemd Restart=on-failure relaunches
        threading.Thread(target=_do, daemon=True).start()
        return self._send(200, {"ok": True,
                                "detalle": "restarting dashboard (sign in again in about 5 seconds)"})

    def _service_action(self):
        """Controla el ciclo de vida de un servicio HCMA (relanzar/matar).

        Admin-only. La mutación va por un helper privilegiado con allowlist cerrado
        (sudo NOPASSWD + /usr/local/sbin/hcma-ctl); sin él, falla cerrado."""
        body = self._read_json()
        service = (body.get("service") or "").strip()
        action = (body.get("action") or "").strip()
        if not service or not action:
            return self._send(400, {"ok": False, "error": "service and action are required"})
        actor = self._user.get("username") if self._user else "?"
        print(f"[servicio] {actor} -> {action} {service}", flush=True)
        r = hcma_services.service_action(service, action)
        return self._send(200 if r.get("ok") else 502, r)

    def _vm_config_set(self):
        """Actualiza los parámetros de la VM (vcpu/mem/smt) y la relanza. Admin-only.

        La mutación va por el helper privilegiado (sudo NOPASSWD + /usr/local/sbin/hcma-ctl vm-set):
        valida, reescribe machine-config atómico, regenera el drop-in de límites y reinicia, con
        rollback si falla. Sin el helper, falla cerrado."""
        body = self._read_json()
        actor = self._user.get("username") if self._user else "?"
        print(f"[vm] {actor} -> vcpu={body.get('vcpu_count')} "
              f"mem={body.get('mem_size_mib')} smt={body.get('smt')}", flush=True)
        r = vm_config.vm_config_set(body.get("vcpu_count"),
                                    body.get("mem_size_mib"), body.get("smt"))
        return self._send(200 if r.get("ok") else 502, r)

    def _gateway_authorized(self):
        """OpenAI-compatible gateway auth: Authorization: Bearer <gateway_key>.

        The gateway key is its own (llm_config.gateway_key), distinct from the provider's API key.
        Constant-time comparison over BYTES: hmac.compare_digest rejects non-ASCII str with
        TypeError, so a non-ASCII bearer token (which can never match the ASCII key) is rejected
        as invalid instead of crashing the request."""
        auth = self.headers.get("Authorization", "")
        token = ""
        if auth[:7].lower() == "bearer ":
            token = auth[7:].strip()
        gateway = llm_config.gateway_key()
        try:
            token_b = token.encode("ascii")
        except UnicodeEncodeError:
            token_b = b""
        gateway_b = gateway.encode("ascii", "ignore")
        if not token_b or not hmac.compare_digest(token_b, gateway_b):
            self._send(401, {"error": {"message": "gateway key is invalid or missing",
                                       "type": "invalid_request_error", "code": "invalid_api_key"}})
            return False
        # (issue #31) a shared bearer key must not allow unbounded credit burn.
        if _gateway_rate_limited(self.client_address[0]):
            self._send(429, {"error": {"message": "rate limit exceeded",
                                       "type": "rate_limit_error", "code": "rate_limit_exceeded"}})
            return False
        return True

    def _llm_gateway_chat(self):
        # (dictamen Fable privacidad #1) el body crudo del cliente NO puede elegir `usuario`:
        # el endpoint /v1 solo autentica la gateway key, no la sesión de un usuario.
        body = llm_gateway.no_user_gateway(self._read_json())
        try:
            resp = llm_gateway.chat_completions(body)
        except llm_gateway.GatewayError as e:
            return self._send(e.status, {"error": {"message": e.message,
                                                   "type": "api_error", "code": "gateway_error"}})
        except Exception as e:
            # (hallazgo #6) no filtrar str(e) al cliente (rutas/errores internos del proveedor):
            # se registra server-side y se devuelve un mensaje genérico.
            observabilidad.register_error("gateway", e, self.path, ERROR_LEDGER)
            return self._send(500, {"error": {"message": "internal gateway error",
                                               "type": "api_error", "code": "internal"}})
        return self._send(200, resp)

    def _llm_gateway_key_regenerate(self):
        """Regenerates the gateway key and returns the NEW one in clear (shown ONCE). Admin."""
        key = llm_config.regenerate_gateway_key()
        return self._send(200, {"ok": True, "gateway_key": key})

    def _llm_models(self):
        """Lists the provider's FREE models (catalog /models, pricing=0), with their type.

        GET: uses the saved config. POST: body {provider, base_url, api_key?, type?} to use the current
        form. The key is resolved anti-leak via conn_for (only reuses the saved one if the origin of
        base_url matches the saved one)."""
        body = {}
        if getattr(self, "command", "") == "POST":
            try:
                body = self._read_json() or {}
            except Exception:
                body = {}
        qs = parse_qs(urlparse(self.path).query)
        kind = body.get("type") or qs.get("type", [""])[0] or None
        # `free_only` only makes sense on OpenRouter (the only one with pricing=0). For other
        # providers the frontend sends free_only=False and the catalog returns all.
        free_only = bool(body.get("free_only", True))
        if "free_only" in qs:
            free_only = qs.get("free_only", [""])[0].lower() not in ("0", "false", "no")
        try:
            models = llm_gateway.fetch_models(
                free_only=free_only, type=kind,
                provider=body.get("provider"), base_url=body.get("base_url"),
                api_key=body.get("api_key"))
        except llm_gateway.GatewayError as e:
            return self._send(e.status, {"ok": False, "error": e.message})
        except Exception as e:
            return self._send(500, {"ok": False, "error": str(e)})
        return self._send(200, {"ok": True, "models": models})

    def _chat_attach_pdf(self):
        """Attaches a PDF to the chat: extracts its text (pdftotext) and returns it to the frontend.

        The frontend sends {filename, data(base64)}; the backend returns {text, chars} so the text is
        injected as document context (not memory) in the chat turn."""
        body = self._read_json()
        filename = body.get("filename") or "documento.pdf"
        if not isinstance(filename, str) or not filename.strip():
            filename = "documento.pdf"
        text, err = _extract_pdf_text(body.get("data") or "")
        if err:
            return self._send(400, {"ok": False, "error": err})
        return self._send(200, {"ok": True, "filename": filename,
                                "chars": len(text), "text": text})

    def _chat_ingest(self):
        """Ingests an ORIGIN (PDF, text/other document, or web link) into governed memory.

        Body: {filename?, data(base64)?, url?, texto?}. Creates root doc:<tipo>:<sha256> + facts with
        derived_from (lineage), for legal deletion by inheritance."""
        body = self._read_json()
        filename = body.get("filename") or ""
        user = (self._user or {}).get("username", "desconocido")
        scope = "publico" if body.get("publico") is True else "privado"
        r = _ingest_document(filename, body.get("data") or "",
                              body.get("url") or "", body.get("texto") or "", user,
                              alcance=scope)
        return self._send(200 if r.get("ok") else 400, r)

    def _chat_ingest_pdf(self):
        """Compat: alias of unified ingestion (PDF only)."""
        return self._chat_ingest()

    def _chat_clarify(self):
        """Resuelve una clarificación del denylist: re-envía el write con `intent`
        ('supersede' = valor nuevo / 'relearn' = mismo contenido re-dicho).
        Acepta {id, intent} (clarificación pendiente del writeback) o {key, value, intent} (directa)."""
        body = self._read_json()
        intent = body.get("intent")
        if intent not in ("supersede", "relearn"):
            return self._send(400, {"ok": False, "error": "intent debe ser 'supersede' o 'relearn'"})
        if body.get("id"):
            import writeback_queue as WB
            r = WB.resolve_clarification(body["id"], intent)
            return self._send(200 if r.get("ok") else 400, r)
        key = body.get("key")
        value = body.get("value")
        if not isinstance(key, str) or not key or value is None:
            return self._send(400, {"ok": False, "error": "key y value son requeridos"})
        user = (self._user or {}).get("username", "")
        alcance = "publico" if body.get("publico") is True else "privado"
        r = _incident_op_via_monitor({"tipo": "escribir_hecho", "key": key, "value": value,
                                       "usuario": user, "alcance": alcance, "intent": intent})
        return self._send(200 if r.get("ok") else 400, r)

    def _chat_clarifications(self):
        """Lista las clarificaciones pendientes del writeback (chat asíncrono)."""
        import writeback_queue as WB
        return self._send(200, {"clarifications": WB.pending_clarifications()})

    def _chat(self):
        """Dashboard chat (authenticated session): calls the gateway with optional HCMA memory.

        If `use_memory` is active, besides INJECTING current memory, it extracts the facts declared by the
        user in the last turn and PERSISTS them via the monitor (source usuario), so they remain available
        to any other model/session."""
        body = self._read_json()
        messages = body.get("messages") or []
        if not messages:
            return self._send(400, {"ok": False, "error": "messages are required"})
        user = (self._user or {}).get("username", "")
        # La tilde (destildada=privado, default seguro) del ÚLTIMO turno del usuario rige el
        # alcance del cálculo y de la ingesta; no se deduce del LLM ni del body no autenticado.
        alcance = "privado"
        for _m in reversed(messages or []):
            if (_m or {}).get("role") == "user":
                alcance = "publico" if _m.get("publico") is True else "privado"
                break
        # La marca `publico` (tilde del chat) es metadata de HCMA: no viaja al proveedor LLM.
        msgs_llm = [{k: v for k, v in (m or {}).items() if k != "publico"} for m in messages]
        req = {
            "model": body.get("model") or llm_config.load().get("model"),
            "messages": msgs_llm,
            "hcma_memory": bool(body.get("use_memory")),
            "usuario": user,
            "alcance": alcance,
        }
        if body.get("attachments"):
            req["attachments"] = body["attachments"]
        if body.get("skill"):
            req["skill"] = body["skill"]
        if body.get("crear_skill"):
            req["crear_skill"] = True
        if body.get("reasoning") is not None:
            req["reasoning"] = body["reasoning"]
        if body.get("diseno"):
            # Tilde explícito de diseño/fabricación: no se infiere del texto.
            req["diseno"] = True
        try:
            resp = llm_gateway.chat_completions(req)
        except llm_gateway.GatewayError as e:
            return self._send(e.status, {"ok": False, "error": e.message})
        except Exception as e:
            return self._send(500, {"ok": False, "error": "chat: %s" % e})
        if req["hcma_memory"]:
            try:
                import writeback_queue as WB
                WB.enqueue(messages, user=user)
                cand = resp.get("cache_candidate")
                if cand:
                    WB.enqueue_response(cand)
            except Exception as e:
                observabilidad.register_error("dashboard", e, "writeback_queue", ERROR_LEDGER)
        return self._send(200, {"ok": True, "response": resp})

    def _fabricar_domain(self):
        """Diseño/fabricación: flujo completo gobernado (candidata → gate honesto → PDF).

        El LLM redacta la candidata y la capa determinista la gradúa con honestidad: SIN una spec
        ratificada por humano (fuente ingeniero/usuario) el grado queda en
        'formula_suelta'/'derivado_bajo_supuesto', NUNCA 'fabricable'. El PDF es un entregable
        CANDIDATO (no fabricable). Devuelve la candidata, el gate y el PDF en base64.
        """
        username = (self._user or {}).get("username", "")
        if not _fabricar_rate_ok(username):
            return self._send(429, {"ok": False, "rate_limited": True,
                                   "error": "demasiadas solicitudes de fabricación; reintentá en un minuto"})
        if not _FABRICAR_SEM.acquire(blocking=False):
            return self._send(429, {"ok": False, "rate_limited": True,
                                   "error": "fabricación ocupada; reintentá en unos segundos"})
        try:
            body = self._read_json()
            request = body.get("request")
            if not isinstance(request, str) or not request.strip():
                return self._send(400, {"ok": False, "error": "request is required"})
            request = request.strip()
            # search_web fijado en False (revisión Fable 5.2): determinista y sin red. El cliente NO
            # controla búsqueda web (SSRF de segundo orden + exfiltración del request + costo amplificado).
            # El LLM usa prototype.call_llm (ARQ_CLAUDE), no el LLM del panel — igual que el tilde existente.
            try:
                import domainless as SD
            except Exception as e:
                return self._send(500, {"ok": False, "error": "domainless no disponible: %s" % e})
            try:
                r = SD.resolve(request, use_llm=True, search_web=False)
            except Exception as e:
                return self._send(500, {"ok": False, "error": "resolución de dominio: %s" % e})
            if not isinstance(r, dict):
                return self._send(500, {"ok": False, "error": "resolución de dominio devolvió un resultado inválido"})
            pdf_b64 = None
            pdf_name = None
            try:
                import tempfile
                name_safe = SD._sanitize_filename(str(r.get("dominio_id") or "sin_dominio"))
                # TemporaryDirectory: limpia el .tex/.pdf/.aux (no fuga de disco, revisión Fable 5.2).
                with tempfile.TemporaryDirectory(prefix="hcma_fabricar_") as out_dir:
                    out_tex = os.path.join(out_dir, f"{name_safe}.tex")
                    pdf_path = SD.generate_pdf(r, out_tex)
                    if pdf_path and os.path.exists(pdf_path):
                        import base64
                        with open(pdf_path, "rb") as fh:
                            pdf_b64 = base64.b64encode(fh.read()).decode("ascii")
                        pdf_name = os.path.basename(pdf_path)
            except Exception as e:
                observabilidad.register_error("dashboard", e, "domain_fabricar_pdf", ERROR_LEDGER)
            gate = r.get("gate") or {}
            model = "desconocido"
            try:
                import llm_config as _lc
                model = os.environ.get("ARQ_CLAUDE") or _lc.load().get("model") or "default"
            except Exception:
                pass
            payload = {
                "ok": True,
                "estado": r.get("estado"),
                "dominio_id": r.get("dominio_id"),
                "candidata": r.get("candidata"),
                "gate": gate,
                "canonico": bool(gate.get("es_canonico")),
                "ratificado": False,  # este endpoint nunca ratifica: siempre entregable candidato
                "modelo": model,
                "pdf": pdf_b64,
                "pdf_nombre": pdf_name,
                "honestidad": ("entregable candidato (autor=modelo, sin ratificación humana): "
                               "no es fabricable hasta que un humano ratifique la spec y las "
                               "pruebas doradas pasen de forma determinista."),
            }
            return self._send(200, payload)
        finally:
            _FABRICAR_SEM.release()

    def _users_op(self, path):
        body = self._read_json()
        try:
            if path == "/api/users":
                auth.create_user(body.get("username", ""), body.get("password", ""),
                                 body.get("role", "viewer"), body.get("allowed_ips", ""))
                return self._send(200, {"ok": True})
            if path == "/api/users/update":
                # session_ttl comes in SECONDS (0 or empty => global default)
                ttl = body.get("session_ttl")
                if ttl in ("", None):
                    ttl = None
                auth.update_user(body.get("username", ""), role=body.get("role"),
                                 enabled=body.get("enabled"),
                                 allowed_ips=body.get("allowed_ips"),
                                 session_ttl=ttl)
                return self._send(200, {"ok": True})
            if path == "/api/users/delete":
                auth.delete_user(body.get("username", ""), self._user["username"])
                return self._send(200, {"ok": True})
            if path == "/api/users/reset_password":
                auth.set_password(body.get("username", ""), body.get("password", ""))
                return self._send(200, {"ok": True})
            if path == "/api/users/reset_totp":
                username = body.get("username", "")
                secret = auth.reset_totp(username)
                return self._send(200, {"ok": True, "secret": secret,
                                        "otpauth_url": auth.totp_uri(secret, username)})
            return self._send(404, {"ok": False, "error": "Unknown user operation"})
        except ValueError as e:
            return self._send(400, {"ok": False, "error": str(e)})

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

    def _incident_action(self, action):
        # PRODUCTION: the mutation goes through the MONITOR (single writer), via socket. The
        # dashboard is read-only over the store; it never writes incidents directly. `accion` ∈
        # {rehabilitar (direct), parchar (remove threat and rehabilitate), eliminar (terminal)}.
        try:
            n = int(self.headers.get("Content-Length", 0) or 0)
            if n < 0 or n > MAX_BODY_BYTES:
                return self._send(413, {"ok": False, "error": "body too large"})
            body = json.loads(self.rfile.read(n) or b"{}")
            iid = body.get("id")
            if not isinstance(iid, str) or not iid:
                return self._send(400, {"ok": False, "error": "id is required"})
            author = getattr(self, "_user", {}).get("username", "desconocido")
            # (issue #207) security-degrading actions (de-quarantine / delete / patch-and-remove)
            # require multi-signature quorum when there is more than one user who can act — the SAME
            # gate as /api/actions/propose. Without this a `user` could bypass the quorum by calling
            # this direct route. `quarantine` (a NEW restriction) stays direct.
            if action in ("rehabilitate", "patch", "delete") and _n_users_active() > 1:
                reason = body.get("reason", "")
                if not isinstance(reason, str) or not reason.strip():
                    return self._send(400, {"ok": False, "error": "reason is required for quorum"})
                action_type = {"rehabilitate": "rehabilitate_incident",
                               "patch": "patch_rehabilitate_incident",
                               "delete": "delete_incident"}[action]
                payload = {}
                if action == "patch":
                    payload = {"mitigation": body.get("mitigation", "mitigado por humano")}
                elif action == "delete":
                    payload = {"reason": reason}
                r = _propose_action_governed_via_monitor(action_type, iid, author, reason, payload)
                return self._send(200 if r.get("ok") else 400, r)
            if action == "rehabilitate":
                r = _rehabilitar_directo_via_monitor(iid)
            elif action == "patch":
                r = _patch_and_rehabilitate_via_monitor(iid, body.get("mitigation", "mitigado por humano"))
            elif action == "quarantine":
                r = _incident_op_via_monitor({"operation_type": "quarantine_incident", "id": iid,
                                                "reason": body.get("reason", "cuarentena manual")})
            elif action == "delete":
                r = _delete_via_monitor(iid, body.get("reason", "eliminado por humano"))
            else:
                return self._send(400, {"ok": False, "error": "unknown action"})
            return self._send(200 if r.get("ok") else 400, r)
        except Exception as e:
            return self._send(400, {"ok": False, "error": str(e)})

    def _revocaciones_visibles(self):
        """Propuestas de revocación pendientes visibles para el usuario actual (no-admin incluido).

        (dictamen Fable #12) un validador no-admin debe poder VOTAR informado: se filtran las
        propuestas propias (no se vota a uno mismo) y, para keys privadas ajenas, las que no puede
        tocar. El admin ve todo."""
        u = getattr(self, "_user", None) or {}
        username = u.get("username", "")
        pend = _revocations_pending()
        if not pend.get("available"):
            return pend
        visibles = []
        for p in pend.get("pendientes", []):
            if p.get("propuesta_por") == username:
                continue
            if u.get("role") == "admin" or self._puede_tocar_key(p.get("key")):
                visibles.append(p)
        return {"available": pend.get("available"), "quorum": pend.get("quorum"),
                "pendientes": visibles}

    def _puede_tocar_key(self, key):
        """Una key privada `u:<dueño>:*` solo la toca su dueño o el admin."""
        import sqlite_memory as SM
        dueno = SM.owner_from_key(key)
        if dueno is None:
            return True
        u = getattr(self, "_user", None) or {}
        if u.get("role") == "admin":
            return True
        try:
            return SM.canonical_owner_id(u.get("username")) == dueno
        except ValueError:
            return False

    def _memory_delete(self, action):
        # HUMAN governance ACTION over MEMORY. "delete" PROPOSES the multi-signature deletion (does
        # not execute until quorum); "restore" removes the denylist. Goes over the MONITOR (single
        # writer) via socket. The author is the authenticated user; the MOTIVO is mandatory to
        # propose deletion (it remains immutable in the hash chain).
        try:
            n = int(self.headers.get("Content-Length", 0) or 0)
            if n < 0 or n > MAX_BODY_BYTES:
                return self._send(413, {"ok": False, "error": "body too large"})
            body = json.loads(self.rfile.read(n) or b"{}")
            key = body.get("key")
            if not isinstance(key, str) or not key:
                return self._send(400, {"ok": False, "error": "key is required"})
            if not self._puede_tocar_key(key):
                return self._send(403, {"ok": False, "error": "access denied"})
            reason = body.get("reason", "")
            category = body.get("category", "otro")
            author = getattr(self, "_user", {}).get("username", "desconocido")
            if action == "delete":
                if not isinstance(reason, str) or not reason.strip():
                    return self._send(400, {"ok": False, "error": "reason for deletion is required"})
                import sqlite_memory as SM
                if SM.deletion_route(key, author, _n_users_active()) == "direct":
                    # self-deletion del dueño (o mono-usuario sin co-validador) → sin quorum
                    r = _delete_fact_via_monitor(key, author, reason, category)
                else:
                    # tercero (ofensivo / orden judicial / otro) → quorum multi-firma
                    r = _propose_revocation_via_monitor(key, author, reason, category)
            else:
                r = _restore_fact_via_monitor(key, author, reason)
            return self._send(200 if r.get("ok") else 400, r)
        except Exception as e:
            return self._send(400, {"ok": False, "error": str(e)})

    def _memory_vote(self):
        # STEP 2 of multi-signature deletion: a validator DIFFERENT from the proposer approves. Goes
        # over the MONITOR via socket. The author is the authenticated user (never self-approves).
        try:
            n = int(self.headers.get("Content-Length", 0) or 0)
            if n < 0 or n > MAX_BODY_BYTES:
                return self._send(413, {"ok": False, "error": "body too large"})
            body = json.loads(self.rfile.read(n) or b"{}")
            key = body.get("key")
            if not isinstance(key, str) or not key:
                return self._send(400, {"ok": False, "error": "key is required"})
            if not self._puede_tocar_key(key):
                return self._send(403, {"ok": False, "error": "access denied"})
            author = getattr(self, "_user", {}).get("username", "desconocido")
            r = _vote_revocation_via_monitor(key, author)
            return self._send(200 if r.get("ok") else 400, r)
        except Exception as e:
            return self._send(400, {"ok": False, "error": str(e)})

    def _memory_quorum(self):
        # ADMIN: configures how many distinct validators are required to execute a deletion. Goes
        # over the MONITOR via socket (single writer). Audited in the hash chain.
        try:
            n = int(self.headers.get("Content-Length", 0) or 0)
            if n < 0 or n > MAX_BODY_BYTES:
                return self._send(413, {"ok": False, "error": "body too large"})
            body = json.loads(self.rfile.read(n) or b"{}")
            q = body.get("quorum")
            author = getattr(self, "_user", {}).get("username", "desconocido")
            r = _set_quorum_revocation_via_monitor(q, author)
            return self._send(200 if r.get("ok") else 400, r)
        except Exception as e:
            return self._send(400, {"ok": False, "error": str(e)})

    def _tool_action(self):
        # HUMAN tool-governance ACTION (approve installation/cabling, mark installed, reject). Goes
        # over the MONITOR (single writer) via socket. The agent does not trigger it: only the human
        # operates the dashboard.
        try:
            n = int(self.headers.get("Content-Length", 0) or 0)
            if n < 0 or n > MAX_BODY_BYTES:
                return self._send(413, {"ok": False, "error": "body too large"})
            body = json.loads(self.rfile.read(n) or b"{}")
            tool_id = body.get("tool_id")
            action = body.get("action")
            if not isinstance(tool_id, str) or not tool_id:
                return self._send(400, {"ok": False, "error": "tool_id requerido"})
            author = getattr(self, "_user", {}).get("username", "desconocido")
            # (issue #207) approve_installation / approve_wiring open NEW attack surface: require
            # multi-signature quorum in multi-user mode (same gate as /api/actions/propose). The
            # rest (reject/scan/mark) are not security-degrading and stay direct.
            if action in ("approve_installation", "approve_wiring") and _n_users_active() > 1:
                reason = body.get("reason", "")
                if not isinstance(reason, str) or not reason.strip():
                    return self._send(400, {"ok": False, "error": "reason is required for quorum"})
                action_type = ("approve_tool_installation" if action == "approve_installation"
                               else "approve_tool_wiring")
                r = _propose_action_governed_via_monitor(action_type, tool_id, author, reason, {})
                return self._send(200 if r.get("ok") else 400, r)
            mapping = {
                "approve_installation": ("approve_tool_installation", {}),
                "scan_install": ("scan_install_tool",
                                      {"path": body.get("path", ""),
                                       "origin": body.get("origin", "repo_privado")}),
                "mark_installed": ("mark_tool_installed",
                                     {"origin": body.get("origin", "repo_privado"),
                                      "hash_scan": body.get("hash_scan", "")}),
                "approve_wiring": ("approve_tool_wiring", {}),
                "reject": ("reject_tool", {"reason": body.get("reason", "")}),
            }
            if action not in mapping:
                return self._send(400, {"ok": False, "error": f"acción desconocida: {action}"})
            type_op, extra = mapping[action]
            r = _tool_action_via_monitor(tool_id, type_op, extra)
            return self._send(200 if r.get("ok") else 400, r)
        except Exception as e:
            return self._send(400, {"ok": False, "error": str(e)})

    def _mcp_action(self):
        # HUMAN MCP-catalog governance ACTION (discover/register/revoke/mark_drift directos; pin con
        # quórum si hay >1 validador). Va por el MONITOR (single writer). `ingest_mcp` NO va por acá:
        # exige una autorización humana firmada fuera del dashboard (frontera UID hcma-signer).
        try:
            n = int(self.headers.get("Content-Length", 0) or 0)
            if n < 0 or n > MAX_BODY_BYTES:
                return self._send(413, {"ok": False, "error": "body too large"})
            body = json.loads(self.rfile.read(n) or b"{}")
            action = body.get("action")
            server_id = body.get("server_id")
            if not isinstance(action, str) or not isinstance(server_id, str) or not server_id:
                return self._send(400, {"ok": False, "error": "action y server_id requeridos"})
            author = getattr(self, "_user", {}).get("username", "desconocido")
            # acciones directas (sin quórum): descubrir/registrar/revocar/marcar deriva
            direct = {
                "discover_server": {"operation_type": "discover_mcp_server",
                                     "descripcion": body.get("descripcion", "")},
                "register_tool": {"operation_type": "register_mcp_tool",
                                  "tool": body.get("tool"),
                                  "input_schema": body.get("input_schema"),
                                  "descripcion": body.get("descripcion", ""),
                                  "riesgo": body.get("riesgo", 1)},
                "revoke_server": {"operation_type": "revoke_mcp_server",
                                  "reason": body.get("reason", "")},
                "revoke_tool": {"operation_type": "revoke_mcp_tool",
                                "tool": body.get("tool"),
                                "reason": body.get("reason", "")},
                "mark_drift": {"operation_type": "mark_mcp_tool_drift",
                               "tool": body.get("tool"),
                               "reason": body.get("reason", "")},
            }
            if action in direct:
                op = {"server_id": server_id}
                op.update(direct[action])
                r = _incident_op_via_monitor(op)
                return self._send(200 if r.get("ok") else 400, r)
            # pin: abre superficie nueva => quórum multi-firma si hay co-validador, directo si no.
            if action in ("pin_server", "pin_tool"):
                action_type = "pin_mcp_server" if action == "pin_server" else "pin_mcp_tool"
                payload = {}
                if action == "pin_tool":
                    tool = body.get("tool")
                    input_schema = body.get("input_schema")
                    # Validación ANTES de proponer: no crear una propuesta de quórum con un contrato
                    # vacío/malformado (el hash_schema ataría un contrato degenerado).
                    if not isinstance(tool, str) or not tool:
                        return self._send(400, {"ok": False, "error": "tool requerido (pin_tool)"})
                    if not isinstance(input_schema, dict):
                        return self._send(400, {"ok": False, "error": "input_schema requerido (dict)"})
                    payload = {"tool": tool, "input_schema": input_schema,
                               "descripcion": body.get("descripcion", ""),
                               "riesgo": body.get("riesgo", 1)}
                if _n_users_active() <= 1:
                    r = _action_directa_via_monitor(action_type, server_id, author, payload)
                    r["direct"] = True
                    return self._send(200 if r.get("ok") else 400, r)
                reason = body.get("reason", "")
                if not isinstance(reason, str) or not reason.strip():
                    return self._send(400, {"ok": False, "error": "reason requerido para quórum"})
                r = _propose_action_governed_via_monitor(action_type, server_id, author, reason, payload)
                return self._send(200 if r.get("ok") else 400, r)
            return self._send(400, {"ok": False, "error": f"acción MCP desconocida: {action}"})
        except Exception as e:
            return self._send(400, {"ok": False, "error": str(e)})

    def _action_propose(self):
        # SECURITY ACTION with quorum (de-quarantine/delete/patch incident, approve tool
        # installation/cabling). If there is ONE single user who can act, it executes DIRECTLY
        # (audited) because there is no co-validator; otherwise it PROPOSES and waits for N distinct
        # validators (active-scheme multi-signature). The dashboard never executes: it goes to the MONITOR.
        try:
            n = int(self.headers.get("Content-Length", 0) or 0)
            if n < 0 or n > MAX_BODY_BYTES:
                return self._send(413, {"ok": False, "error": "body too large"})
            body = json.loads(self.rfile.read(n) or b"{}")
            type_action = body.get("action_type")
            objective = body.get("target")
            reason = body.get("reason", "")
            payload = body.get("payload") or {}
            if not isinstance(type_action, str) or not type_action:
                return self._send(400, {"ok": False, "error": "action_type required"})
            if not isinstance(objective, str) or not objective:
                return self._send(400, {"ok": False, "error": "target required"})
            author = getattr(self, "_user", {}).get("username", "desconocido")
            if _n_users_active() <= 1:
                r = _action_directa_via_monitor(type_action, objective, author, payload)
                r["direct"] = True
                return self._send(200 if r.get("ok") else 400, _rename_api_fields(r, {"directa": "direct", "ejecutada": "executed", "ejecutable": "executable", "tipo_accion": "action_type", "objetivo": "target", "n_votos": "vote_count", "hash_propuesta": "proposal_hash", "estado": "status", "detalle": "detail", "resultado": "result"}))
            if not isinstance(reason, str) or not reason.strip():
                return self._send(400, {"ok": False, "error": "reason for execution is required"})
            r = _propose_action_governed_via_monitor(type_action, objective, author, reason, payload)
            return self._send(200 if r.get("ok") else 400, _rename_api_fields(r, {"directa": "direct", "ejecutada": "executed", "ejecutable": "executable", "tipo_accion": "action_type", "objetivo": "target", "n_votos": "vote_count", "hash_propuesta": "proposal_hash", "estado": "status", "detalle": "detail", "resultado": "result"}))
        except Exception as e:
            return self._send(400, {"ok": False, "error": str(e)})

    def _action_vote(self):
        # STEP 2: SIGNED vote from a validator DIFFERENT from the proposer. At quorum, the MONITOR
        # executes the domain (rehabilitate/delete/cable...) and marks it executed.
        try:
            n = int(self.headers.get("Content-Length", 0) or 0)
            if n < 0 or n > MAX_BODY_BYTES:
                return self._send(413, {"ok": False, "error": "body too large"})
            body = json.loads(self.rfile.read(n) or b"{}")
            hash_proposal = body.get("proposal_hash")
            if not isinstance(hash_proposal, str) or not hash_proposal:
                return self._send(400, {"ok": False, "error": "proposal_hash required"})
            author = getattr(self, "_user", {}).get("username", "desconocido")
            r = _vote_action_governed_via_monitor(hash_proposal, author)
            return self._send(200 if r.get("ok") else 400, _rename_api_fields(r, {"directa": "direct", "ejecutada": "executed", "ejecutable": "executable", "tipo_accion": "action_type", "objetivo": "target", "n_votos": "vote_count", "hash_propuesta": "proposal_hash", "estado": "status", "detalle": "detail", "resultado": "result"}))
        except Exception as e:
            return self._send(400, {"ok": False, "error": str(e)})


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
