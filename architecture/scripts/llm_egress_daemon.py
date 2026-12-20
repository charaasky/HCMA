#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Governed HTTPS egress daemon for the LLM gateway.

The hardened hcma-proxy only permits GET/HEAD without a body and returns a hash. This separate
process, UID, socket and nftables rule support POST prompts and provider response bodies without
changing those invariants. Only public-IP validation is shared via hcma_proxy._validate_unblocked_ip.

Guarantees:
1. A root-controlled destination allowlist specifies exact hosts, ports, methods and path regexes.
2. The daemon constructs credentials in headers; clients can supply only allowed headers.
3. Optional root-owned key custody overrides request-supplied keys; without custody the dashboard
   UID already holds the request key, so custody protection does not apply.
4. DNS must resolve exclusively to public IPs; connect to a validated pinned IP with certificate
   and hostname verification. No redirects or streaming. Bound requests to 2 MiB, responses to
   16 MiB, and total time to the deadline.
5. Audit trace ID, peer UID, host/path, status, sizes, hashes and timings, never body or key.

SO_PEERCRED authenticates a UID. If the dashboard shares the desktop user's UID, that entire
user is authorized; stronger enforcement requires a dedicated dashboard UID and skuid rule.
"""
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import struct
import sys
import threading
import time

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import llm_egress_proto as P  # noqa: E402
import hcma_proxy as PX       # noqa: E402  (only for _validate_unblocked_ip / ProxyError)

VERSION = "1.0"
SOCKET_PATH = os.environ.get("HCMA_LLM_EGRESS_SOCK", "/run/hcma-llm-egress/llm.sock")
CONFIG_PATH = os.environ.get("HCMA_LLM_EGRESS_CONFIG", "/etc/hcma/llm-egress.json")
KEYS_DIR = os.environ.get("HCMA_LLM_KEYS_DIR", "/etc/hcma/llm-keys")
AUDIT_PATH = os.environ.get("HCMA_LLM_EGRESS_AUDIT", "/var/lib/hcma-llm-egress/audit.jsonl")
AUDIT_MAX_BYTES = 10 << 20
MAX_CONCURRENT = int(os.environ.get("HCMA_LLM_EGRESS_MAX_CONC", "8"))

# Seven panel-provider defaults. A configuration file, if present, replaces this table.
DEFAULT_HOSTS = {
    "openrouter.ai": {"auth": "bearer", "port": 443, "methods": ["GET", "POST"],
                      "paths": [r"/api/v1/(chat/completions|models)"]},
    "api.openai.com": {"auth": "bearer", "port": 443, "methods": ["GET", "POST"],
                       "paths": [r"/v1/(chat/completions|models)"]},
    "api.groq.com": {"auth": "bearer", "port": 443, "methods": ["GET", "POST"],
                     "paths": [r"/openai/v1/(chat/completions|models)"]},
    "api.deepseek.com": {"auth": "bearer", "port": 443, "methods": ["GET", "POST"],
                         "paths": [r"/(v1/)?(chat/completions|models)"]},
    "api.moonshot.ai": {"auth": "bearer", "port": 443, "methods": ["GET", "POST"],
                        "paths": [r"/v1/(chat/completions|models)"]},
    "api.anthropic.com": {"auth": "x-api-key", "port": 443, "methods": ["GET", "POST"],
                          "paths": [r"/v1/(messages|models)"]},
    "generativelanguage.googleapis.com": {
        "auth": "x-goog-api-key", "port": 443, "methods": ["GET", "POST"],
        "paths": [r"/v1(beta)?/models", r"/v1(beta)?/models/[A-Za-z0-9._-]+:generateContent"]},
}

AUTH_STYLES = ("bearer", "x-api-key", "x-goog-api-key")
FIELDS_REQ = {"v", "op", "trace_id", "method", "host", "path", "headers", "key", "timeout_s"}
HEADERS_OK = {"content-type", "accept", "anthropic-version", "http-referer", "x-title"}
_RE_TRACE = re.compile(r"^[0-9a-f]{8,32}\Z")
_RE_PATH = re.compile(r"^/[A-Za-z0-9._~/:-]{0,200}\Z")
_RE_HOST = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?\Z")


class BlockedRequest(Exception):
    """Request rejected by policy before reaching the network."""


class Upstream(Exception):
    """Network, TLS or protocol failure (stage = dns|connect|tls|timeout|io|protocolo|excede_tope)."""

    def __init__(self, stage, msg):
        super().__init__(msg)
        self.stage = stage


# ─────────────────────────────────────────────────────────────────────────────
# Config (allowlist) con recarga por mtime
# ─────────────────────────────────────────────────────────────────────────────
def _compile_hosts(raw):
    """Validate and compile the host table; raise ValueError if invalid (fail closed)."""
    if not isinstance(raw, dict) or not raw:
        raise ValueError("config: 'hosts' must be a non-empty object")
    out = {}
    for host, cfg in raw.items():
        if not isinstance(host, str) or not _RE_HOST.match(host):
            raise ValueError("config: invalid host %r" % (host,))
        if not isinstance(cfg, dict):
            raise ValueError("config[%s]: must be an object" % host)
        extra = set(cfg) - {"auth", "port", "methods", "paths"}
        if extra:
            raise ValueError("config[%s]: unknown fields %s" % (host, sorted(extra)))
        auth = cfg.get("auth")
        if auth not in AUTH_STYLES:
            raise ValueError("config[%s]: auth must be one of %s" % (host, AUTH_STYLES))
        port = cfg.get("port", 443)
        if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
            raise ValueError("config[%s]: invalid port" % host)
        methods = cfg.get("methods", ["GET", "POST"])
        if not methods or any(m not in ("GET", "POST") for m in methods):
            raise ValueError("config[%s]: methods must contain only GET/POST" % host)
        paths = cfg.get("paths")
        if not paths or not isinstance(paths, list):
            raise ValueError("config[%s]: paths is required (list of regexes)" % host)
        out[host] = {"auth": auth, "port": port, "methods": set(methods),
                     "paths": [re.compile(p) for p in paths]}
    return out


_CFG_CACHE = {"mtime": None, "hosts": None}
_CFG_LOCK = threading.Lock()


def load_hosts(path=None):
    """Return the current host table. Missing file uses DEFAULT_HOSTS; an invalid startup file
    raises ValueError, while an invalid reload keeps the previous table and logs a warning."""
    path = path or CONFIG_PATH
    with _CFG_LOCK:
        try:
            mt = os.stat(path).st_mtime
        except OSError:
            mt = None
        if _CFG_CACHE["hosts"] is not None and _CFG_CACHE["mtime"] == mt:
            return _CFG_CACHE["hosts"]
        if mt is None:
            hosts = _compile_hosts(DEFAULT_HOSTS)
        else:
            try:
                with open(path, encoding="utf-8") as f:
                    hosts = _compile_hosts(json.load(f).get("hosts"))
            except (ValueError, OSError, AttributeError) as e:
                if _CFG_CACHE["hosts"] is None:
                    raise ValueError("invalid config (%s): %s" % (path, e))
                print("[llm-egress] WARNING: reload of %s failed (%s); keeping previous configuration"
                      % (path, e), file=sys.stderr, flush=True)
                _CFG_CACHE["mtime"] = mt
                return _CFG_CACHE["hosts"]
        _CFG_CACHE.update(mtime=mt, hosts=hosts)
        return hosts


# ─────────────────────────────────────────────────────────────────────────────
# Request validation (everything not allowed is rejected)
# ─────────────────────────────────────────────────────────────────────────────
def _without_control(s, name, maxlen):
    if not isinstance(s, str) or not s or len(s) > maxlen:
        raise BlockedRequest("invalid %s" % name)
    if any(ord(c) < 0x20 or ord(c) >= 0x7F for c in s):
        raise BlockedRequest("%s contains control or non-ASCII bytes" % name)
    return s


def validate_request(meta, body, hosts):
    """Validate metadata and body against the allowlist; return a normalized dictionary or raise BlockedRequest."""
    extra = set(meta) - FIELDS_REQ
    if extra:
        raise BlockedRequest("unknown field: %s" % sorted(extra))
    if meta.get("v") != 1:
        raise BlockedRequest("unsupported protocol version")
    tid = meta.get("trace_id") or "0" * 16
    if not isinstance(tid, str) or not _RE_TRACE.match(tid):
        raise BlockedRequest("invalid trace_id")
    method = meta.get("method")
    if method not in ("GET", "POST"):
        raise BlockedRequest("method not allowed: %r" % (method,))
    host = meta.get("host")
    if not isinstance(host, str) or host.lower() not in hosts:
        raise BlockedRequest("host outside allowlist: %r (edit %s as root)" % (host, CONFIG_PATH))
    host = host.lower()
    cfg = hosts[host]
    if method not in cfg["methods"]:
        raise BlockedRequest("method %s is not allowed for %s" % (method, host))
    path = meta.get("path")
    if not isinstance(path, str) or not _RE_PATH.match(path):
        raise BlockedRequest("invalid path")
    if not any(rx.fullmatch(path) for rx in cfg["paths"]):
        raise BlockedRequest("path outside allowlist for %s: %s" % (host, path))
    # Headers: allowlisted names only, with no control bytes in values.
    headers = {}
    for k, v in (meta.get("headers") or {}).items():
        kl = str(k).lower()
        if kl not in HEADERS_OK:
            raise BlockedRequest("header not allowed: %s" % k)
        headers[kl] = _without_control(v, "header " + kl, 200)
    # body
    if method == "GET":
        if body:
            raise BlockedRequest("GET does not accept a body")
    else:
        if not body or len(body) > P.MAX_REQ_BODY:
            raise BlockedRequest("body is missing or exceeds the limit")
        try:
            obj = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, RecursionError):
            raise BlockedRequest("body is not valid JSON")
        if not isinstance(obj, dict):
            raise BlockedRequest("body must be a JSON object")
        if obj.get("stream"):
            raise BlockedRequest("stream:true is not supported (no streaming)")
        headers.setdefault("content-type", "application/json")
    key = meta.get("key")
    if key is not None:
        key = _without_control(key, "key", 512)
    timeout_s = meta.get("timeout_s", 60)
    if not isinstance(timeout_s, (int, float)) or isinstance(timeout_s, bool) or not (1 <= timeout_s <= 600):
        raise BlockedRequest("timeout_s is outside [1,600]")
    return {"trace_id": tid, "method": method, "host": host, "port": cfg["port"], "path": path,
            "headers": headers, "key": key, "auth": cfg["auth"], "timeout_s": float(timeout_s)}


def _credential(host, key_req, keys_dir=None):
    """Return (key, source); the root-owned custody file overrides the request key."""
    keys_dir = keys_dir or KEYS_DIR
    p = os.path.join(keys_dir, host)   # host already allowlisted; no traversal
    try:
        with open(p, encoding="utf-8") as f:
            k = f.read().strip()
        if k:
            return _without_control(k, "key custodiada", 512), "custodia"
    except OSError:
        pass
    return key_req, ("request" if key_req else None)


def _place_credential(headers, auth, key):
    if not key:
        return
    if auth == "bearer":
        headers["authorization"] = "Bearer " + key
    elif auth == "x-api-key":
        headers["x-api-key"] = key
    else:
        headers["x-goog-api-key"] = key


# ─────────────────────────────────────────────────────────────────────────────
# Egress: validated DNS, pinned connection and verified TLS, with stage timings
# ─────────────────────────────────────────────────────────────────────────────
def resolve_public(host, port):
    """Resolve IPv4 addresses for host; all must be public (default deny). Raises BlockedRequest or Upstream(dns)."""
    try:
        infos = socket.getaddrinfo(host, port, family=socket.AF_INET, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise Upstream("dns", "DNS did not resolve %s: %s" % (host, e))
    ips = []
    for info in infos:
        ip = info[4][0]
        if ip not in ips:
            try:
                PX._validate_unblocked_ip(ip)
            except PX.ProxyError as e:
                raise BlockedRequest("destination is not public: %s" % e)
            ips.append(ip)
    if not ips:
        raise Upstream("dns", "no IPs for %s" % host)
    return ips


class _ConnPinned(http.client.HTTPSConnection):
    """HTTPS connection to a validated pinned IP with certificate/hostname checks and connect/TLS timing."""

    def __init__(self, host, port, ip, ctx, timeout, st):
        super().__init__(host, port, timeout=timeout, context=ctx)
        self._ip = ip
        self._st = st

    def connect(self):
        st = self._st
        st["phase"] = "connect"
        t = time.monotonic()
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        st["connect_ms"] = (time.monotonic() - t) * 1000
        st["phase"] = "tls"
        t = time.monotonic()
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        st["tls_ms"] = (time.monotonic() - t) * 1000
        st["phase"] = "request"


def _send_upstream(req, key, resolver=None, ssl_context=None):
    """Execute a validated request and return (status, content_type, body, timings)."""
    resolver = resolver or resolve_public
    ctx = ssl_context or ssl.create_default_context()
    st = {"phase": "dns"}
    t0 = time.monotonic()
    deadline = t0 + req["timeout_s"]
    conn = None
    try:
        t = time.monotonic()
        ips = resolver(req["host"], req["port"])
        st["dns_ms"] = (time.monotonic() - t) * 1000
        # (issue #225) la conexión/TLS se acotan al tiempo RESTANTE tras el DNS, no al timeout
        # total: una resolución lenta ya no regala otro timeout_s completo a connect()/TLS.
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise socket.timeout("total deadline exceeded after DNS")
        conn = _ConnPinned(req["host"], req["port"], ips[0], ctx, remaining, st)
        headers = {"accept": "application/json", "user-agent": "hcma-llm-egress/" + VERSION,
                   "connection": "close"}
        headers.update(req["headers"])
        _place_credential(headers, req["auth"], key)
        body = req.get("body") or None
        t_req = time.monotonic()
        conn.request(req["method"], req["path"], body=body, headers=headers)
        st["phase"] = "response"
        # (issue #225) deadline no inflable: una vez conectado (conn.request), acotar cada
        # read al tiempo RESTANTE en vez de reiniciar el timeout total. conn.sock es None antes
        # de conectar, por eso setttimeout se aplica sólo cuando el socket ya existe.
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise socket.timeout("total deadline exceeded before response")
        if conn.sock is not None:
            conn.sock.settimeout(remaining)
        resp = conn.getresponse()
        st["ttfb_ms"] = (time.monotonic() - t_req) * 1000
        chunks, total = [], 0
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise socket.timeout("total deadline exceeded while reading response")
            if conn.sock is not None:
                conn.sock.settimeout(remaining)
            fact = resp.read(65536)
            if not fact:
                break
            chunks.append(fact)
            total += len(fact)
            if total > P.MAX_RESP_BODY:
                raise Upstream("excede_tope", "response exceeds %d bytes" % P.MAX_RESP_BODY)
        status = resp.status
        ctype = (resp.getheader("Content-Type") or "")[:128]
    except (BlockedRequest, Upstream):
        raise
    except socket.timeout as e:
        raise Upstream("timeout", "timeout in phase %s: %s" % (st["phase"], e))
    except ssl.SSLError as e:
        raise Upstream("tls", "TLS: %s" % e)
    except socket.gaierror as e:
        raise Upstream("dns", "DNS: %s" % e)
    except (http.client.HTTPException, ValueError) as e:
        raise Upstream("protocolo", "%s: %s" % (type(e).__name__, e))
    except OSError as e:
        raise Upstream("connect" if st["phase"] in ("connect", "dns") else "io",
                       "%s en fase %s: %s" % (type(e).__name__, st["phase"], e))
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    st["total_ms"] = (time.monotonic() - t0) * 1000
    tim = {k: (round(st[k], 1) if k in st else None)
           for k in ("dns_ms", "connect_ms", "tls_ms", "ttfb_ms", "total_ms")}
    return status, ctype, b"".join(chunks), tim


# ─────────────────────────────────────────────────────────────────────────────
# Auditoría propia (sin body ni key)
# ─────────────────────────────────────────────────────────────────────────────
_AUDIT_LOCK = threading.Lock()


def _audit(rec, path=None):
    path = path or AUDIT_PATH
    try:
        with _AUDIT_LOCK:
            try:
                if os.path.getsize(path) > AUDIT_MAX_BYTES:
                    os.replace(path, path + ".1")
            except OSError:
                pass
            with open(path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except Exception as e:   # observar no puede romper lo observado
        print("[llm-egress] WARNING: audit log is not writable: %s" % e, file=sys.stderr, flush=True)


def handle_request(meta, body, peer_uid=None, hosts=None, resolver=None, ssl_context=None,
            keys_dir=None, audit_path=None):
    """Process one request and return (response metadata, response body); never raise."""
    t0 = time.monotonic()
    hosts = hosts or load_hosts()
    tid = meta.get("trace_id") if isinstance(meta.get("trace_id"), str) else None
    rec = {"ts": round(time.time(), 3), "trace_id": tid, "peer_uid": peer_uid,
           "method": meta.get("method"), "host": meta.get("host"), "path": meta.get("path"),
           "n_out": len(body), "sha256_out": hashlib.sha256(body).hexdigest() if body else None}
    try:
        if meta.get("op") == "ping":
            return ({"ok": True, "version": VERSION, "hosts": sorted(hosts),
                     "custodia": sorted(h for h in hosts if os.path.exists(os.path.join(keys_dir or KEYS_DIR, h)))},
                    b"")
        if meta.get("op") != "request":
            raise BlockedRequest("unknown operation")
        req = validate_request(meta, body, hosts)
        req["body"] = body
        key, source = _credential(req["host"], req["key"], keys_dir)
        rec["key_source"] = source
        status, ctype, resp, tim = _send_upstream(req, key, resolver=resolver, ssl_context=ssl_context)
        rec.update(status=status, ok=True, stage=None, n_in=len(resp),
                   sha256_in=hashlib.sha256(resp).hexdigest(), **tim)
        _audit(rec, audit_path)
        return ({"ok": True, "status": status, "content_type": ctype, "trace_id": req["trace_id"],
                 "timings": tim, "bytes_in": len(resp), "bytes_out": len(body),
                 "key_source": source}, resp)
    except (BlockedRequest, Upstream) as e:
        stage = "bloqueado" if isinstance(e, BlockedRequest) else e.stage
        rec.update(ok=False, stage=stage, error=str(e)[:300],
                   total_ms=round((time.monotonic() - t0) * 1000, 1))
        _audit(rec, audit_path)
        return ({"ok": False, "stage": stage, "error": str(e)[:300], "trace_id": tid,
                 "timings": {"total_ms": rec["total_ms"]}}, b"")
    except Exception as e:   # noexcept: cualquier excepción => denegación
        rec.update(ok=False, stage="interno", error="%s: %s" % (type(e).__name__, e),
                   total_ms=round((time.monotonic() - t0) * 1000, 1))
        _audit(rec, audit_path)
        return ({"ok": False, "stage": "interno", "error": rec["error"][:300], "trace_id": tid,
                 "timings": {"total_ms": rec["total_ms"]}}, b"")


# ─────────────────────────────────────────────────────────────────────────────
# Servidor (unix socket, un hilo por conexión, tope de concurrencia)
# ─────────────────────────────────────────────────────────────────────────────
def _peer_uid(conn):
    try:
        cred = conn.getsockopt(socket.SOL_SOCKET, 17, struct.calcsize("3i"))  # SO_PEERCRED
        return struct.unpack("3i", cred)[1]
    except Exception:
        return None


def _uids_authorized():
    raw = os.environ.get("HCMA_LLM_CLIENT_UIDS", "")
    return {int(x) for x in raw.split(",") if x.strip().isdigit()}


def _serve_connection(conn, uids, sem, **kw):
    try:
        conn.settimeout(30.0)
        uid = _peer_uid(conn)
        if uid is None or uid not in uids:
            P.send_frame(conn, {"ok": False, "stage": "bloqueado",
                            "error": "peer not authorized (uid=%s)" % uid})
            return
        try:
            meta, body = P.receive_frame(conn)
        except P.ProtoError as e:
            P.send_frame(conn, {"ok": False, "stage": "protocolo", "error": str(e)})
            return
        conn.settimeout(None)
        rmeta, rbody = handle_request(meta, body, peer_uid=uid, **kw)
        P.send_frame(conn, rmeta, rbody)
    except (OSError, P.ProtoError):
        pass
    finally:
        sem.release()
        try:
            conn.close()
        except OSError:
            pass


def _create_socket(path):
    if os.path.exists(path):
        os.unlink(path)
    d = os.path.dirname(path)
    if d and not os.path.isdir(d):
        os.makedirs(d, mode=0o750, exist_ok=True)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(path)
    try:
        os.chmod(path, 0o660)
    except OSError:
        os.chmod(path, 0o600)
    s.listen(32)
    return s


def main():
    uids = _uids_authorized()
    if not uids:
        print("HCMA-LLM-EGRESS EXITING: HCMA_LLM_CLIENT_UIDS is empty (fail-closed)", file=sys.stderr)
        sys.exit(1)
    try:
        hosts = load_hosts()
    except ValueError as e:
        print("HCMA-LLM-EGRESS EXITING: %s" % e, file=sys.stderr)
        sys.exit(1)
    s = _create_socket(SOCKET_PATH)
    sem = threading.BoundedSemaphore(MAX_CONCURRENT)
    print("hcma-llm-egress %s uid=%d listening on %s (uids=%s, hosts=%d, custodia=%s)"
          % (VERSION, os.getuid(), SOCKET_PATH, sorted(uids), len(hosts),
             sorted(h for h in hosts if os.path.exists(os.path.join(KEYS_DIR, h)))), flush=True)
    try:
        while True:
            try:
                conn, _ = s.accept()
            except OSError:
                continue
            if not sem.acquire(blocking=False):
                # (#230) fijar timeout de escritura y cerrar en finally: un peer que no drena no debe
                # bloquear el hilo accept() ni filtrar el FD si send falla.
                try:
                    conn.settimeout(2.0)
                    P.send_frame(conn, {"ok": False, "stage": "saturado", "error": "too many connections"})
                except (OSError, P.ProtoError):
                    pass
                finally:
                    try:
                        conn.close()
                    except OSError:
                        pass
                continue
            threading.Thread(target=_serve_connection, args=(conn, uids, sem), daemon=True).start()
    finally:
        try:
            s.close()
            os.unlink(SOCKET_PATH)
        except OSError:
            pass


if __name__ == "__main__":
    main()
