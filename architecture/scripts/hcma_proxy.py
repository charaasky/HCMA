#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""hcma_proxy.py — LOGIC of the egress network proxy (Fable design A, DISENO_RED_MCP.md).

The network proxy is the ONLY process with egress network access. It receives ONLY already-decided
intents from the monitor (never from the agent), and:

  1. Validates the canonical intent (canonical_intent) for defense in depth.
  2. Applies a default-deny EGRESS FIREWALL (loopback, RFC1918, link-local, metadata).
  3. Resolves DNS with EXACT host (no wildcards) and validates the resulting IP.
  4. Assembles the request ONLY from the intent components (no composite URL: avoids the parser
     differential -> SSRF), with no agent headers, no body, no following redirects.
  5. Always verifies TLS (https).
  6. Returns a hashed SNAPSHOT (raw bytes + status + content-type + intent hash + ts).

This module is PURE LOGIC (importable, testable without systemd). The daemon that wraps it in a
Unix socket and the systemd unit live in hcma_proxy_daemon.py + hcma-proxy.service.

IMPORTANT: this process has NO access to the store nor the key. Only bounded network egress.
"""
import hashlib
import ipaddress
import json
import socket
import ssl
import threading
import time

SCRIPTS = None  # set en _import_intent() para no acoplar rutas en import

# ─────────────────────────────────────────────────────────────────────────────
# Egress firewall: global unicast ALLOWLIST (real default-deny, not denylist).
# Fable milestone 2: "a denylist is not default-deny, it is default-allow with exceptions."
# Here we invert: only public global unicast IPv4 is allowed. Everything else (loopback,
# RFC1918, CGNAT, link-local, metadata, multicast, TEST-NET, IPv4-mapped, broadcast, etc.)
# falls by default (there is no code path that allows it).
#
# We use ipaddress.is_global (which already encodes the IANA registry) and SUBTRACT from it the
# ranges that is_global does NOT cover but that we must still reject by policy (shared/RFC6598,
# etc.). It is more robust and maintainable than enumerating /8 by hand.
# ─────────────────────────────────────────────────────────────────────────────
# v1: IPv4-only (declarable simplification; a hostile AAAA is not resolved/used).
_IPV6_ALLOWED = False

# Fuente única del criterio (hallazgo 8/16/17): ip_global_v4.is_ip_allowed. Antes esta lógica
# estaba duplicada acá y divergía del set nft GLOBAL_V4 de los firewall (huecos/sobrebloqueo).
_EXCLUDED_IPV4 = None  # retrocompat: la lista real vive en ip_global_v4.EXCLUDED_IPV4


def _import_ip_global():
    import os
    import sys
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)
    import ip_global_v4 as IPG
    return IPG


def _ip_allowed(ip):
    """Returns True only if `ip` is allowed public global unicast IPv4. Default-deny."""
    return _import_ip_global().is_ip_allowed(ip)


class ProxyError(ValueError):
    """Proxy error (deny). Any exception => denial, never egress without validating."""


def import_intent():
    """Imports canonical_intent from the proxy's own dir (runtime) or scripts (dev)."""
    import os
    import sys
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)
    # in production, the proxy deploys canonical_intent.py alongside hcma_proxy.py in its lib/
    import canonical_intent as IC
    return IC


def _validate_unblocked_ip(ip_str):
    """Returns True if the IP is ALLOWED (public global unicast). Real default-deny."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        raise ProxyError(f"IP inválida: {ip_str!r}")
    if not _ip_allowed(ip):
        raise ProxyError(f"IP NO permitida (default-deny): {ip}")
    return True


def resolve_exact_host(host, timeout=5.0):
    """Resolves ONE exact host (IPv4-only) to IPs and validates they are public global unicast.

    Exact host (no wildcard): a subdomain chosen by the agent is DNS exfiltration.
    We explicitly request ONLY AF_INET (declarable IPv4-only, Fable milestone 2): a hostile AAAA
    is not resolved/used by accident.
    """
    # host was already normalized to punycode by canonical_intent; here we request only AF_INET.
    # getaddrinfo is a blocking C call that ignores socket timeouts, so it runs in a daemon thread
    # joined with `timeout`: a slow/malicious DNS server cannot hang the egress channel beyond it.
    result = {}
    def _resolve():
        try:
            result["infos"] = socket.getaddrinfo(host, 443, family=socket.AF_INET,
                                                 type=socket.SOCK_STREAM)
        except socket.gaierror as e:
            result["err"] = e
    t = threading.Thread(target=_resolve, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        raise ProxyError(f"DNS timeout resolviendo {host!r} (>{timeout}s)")
    if "err" in result:
        raise ProxyError(f"DNS no resolvió {host!r}: {result['err']}")
    infos = result.get("infos") or []
    ips = []
    for info in infos:
        ip = info[4][0]
        if ip not in ips:
            _validate_unblocked_ip(ip)
            ips.append(ip)
    if not ips:
        raise ProxyError(f"sin IP permitida para {host!r}")
    return ips


def _without_bytes_control(s, name):
    """Asserts that `s` carries no CR/LF/spaces nor control bytes (prevents header injection in
    the hand-assembled HTTP request)."""
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in s):
        raise ProxyError(f"{name} contiene bytes de control (CRLF/header injection): {s!r}")
    return s


def ensamblar_request(intent):
    """Assembles the HTTP request ONLY from the intent components. Does not return a byte outside
    the intent: scheme/host/port/path/query are rebuilt here (no composite URL, no agent headers)."""
    IC = import_intent()
    intent = IC.validate_http(intent)
    scheme = intent["scheme"]
    host = intent["host"]
    port = intent["puerto"]
    path = intent["path"]
    query = intent["query"]

    # build the sorted query string (canonical, deterministic, with safe encoding)
    parts = []
    for q in query:
        from urllib.parse import quote
        key = quote(_without_bytes_control(q["clave"], "query.clave"), safe="")
        if q["tipo"] == "string":
            # quote() already escapes spaces/control from the value; we validate raw that it does not inject
            _without_bytes_control(q["valor"], "query.valor")
            value = quote(q["valor"], safe="")
        else:
            value = quote(str(q["valor"]), safe="")
        parts.append(f"{key}={value}")
    query_str = ("?" + "&".join(parts)) if parts else ""

    # CRLF/header injection: path and host must be free of control bytes (the request is assembled
    # by hand below). The host was already punycode-normalized, but we reaffirm it.
    path = _without_bytes_control(path, "path")
    host = _without_bytes_control(host, "host")
    return {
        "scheme": scheme,
        "host": host,
        "puerto": port,
        "path": path,
        "query_str": query_str,
        "metodo": intent["metodo"],
        "host_header": host if port == 443 else f"{host}:{port}",
    }


def egresar(intent, max_bytes=1 << 20, timeout=15.0, _sent=None):
    """Executes the HTTP/HTTPS egress (v1: https, GET/HEAD) and returns the snapshot.

    Uses the stdlib (http.client) WITHOUT following redirects and with TLS verification. The host
    is validated by exact DNS + firewall; the request is assembled ONLY from the intent. Returns
    the hashed snapshot (evidence, not truth).

    `max_bytes` is the cap of bytes read from the network (anti-DoS / bounds exfiltration).
    """
    import http.client  # noqa: F401  (usado por _egresar_manual para tipos/centinelas)

    IC = import_intent()
    intent = IC.validate_http(intent)
    req = ensamblar_request(intent)

    # 1. resolve and validate IP (exact DNS, firewall)
    ips = resolve_exact_host(req["host"])

    # 2. manual egress: raw socket + TLS (host pinning) + HTTP/1.1 request without redirects.
    #    We use the FIRST allowed IP (validated in resolve_exact_host).
    ip = ips[0]
    return _egresar_manual(intent, req, ip, ips, max_bytes, timeout, _sent=_sent)


def _egresar_manual(intent, req, ip, ips, max_bytes, timeout, _sent=None):
    """Manual egress: raw socket + ssl (TLS with server_hostname=req['host']) + HTTP/1.1 request
    without following redirects. Returns snapshot. It is the implementation that guarantees exact
    validated IP and host TLS-pinning. Total wall-clock deadline (Fable milestone 2: a server that
    drips one byte per timeout hangs the proxy without a deadline)."""
    # build the request in bytes (only from req: nothing outside the intent)
    method = req["metodo"]
    objective = req["path"] + req["query_str"]
    host_header = req["host_header"]
    lines = [
        f"{method} {objective} HTTP/1.1",
        f"Host: {host_header}",
        "Connection: close",
        "User-Agent: hcma-proxy/1.0",
        "Accept: */*",
        "",
        "",
    ]
    payload = ("\r\n".join(lines)).encode("ascii")

    # total deadline: never exceed 2× wall-clock timeout even if the peer drips bytes
    deadline = time.monotonic() + timeout

    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.settimeout(timeout)
    try:
        # TLS with hostname verification = req['host'] (host pinning, not IP pinning).
        # create_default_context() enforces CERT_REQUIRED + check_hostname (NEVER TLS-stripping).
        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        tls = ctx.wrap_socket(raw, server_hostname=req["host"])
        tls.settimeout(timeout)
        tls.connect((ip, req["puerto"]))
        tls.sendall(payload)
        # The request is now on the wire. Mark it so the caller records the egress in the ledger
        # even if the response later exceeds the cap or times out (audit truth, not just success).
        if _sent is not None:
            _sent["enviado"] = True

        # read response until EOF or byte cap (without following redirects); total deadline
        chunks = []
        total = 0
        while True:
            if time.monotonic() > deadline:
                raise ProxyError("deadline total excedido leyendo respuesta")
            try:
                fact = tls.recv(65536)
            except socket.timeout:
                raise ProxyError("timeout leyendo respuesta")
            if not fact:
                break
            chunks.append(fact)
            total += len(fact)
            if total > max_bytes:
                raise ProxyError(f"respuesta excede tope {max_bytes} bytes")
        body = b"".join(chunks)
    finally:
        raw.close()

    return _snapshot(intent, req, body)


def _dechunk(body):
    """Decodes an HTTP/1.1 `Transfer-Encoding: chunked` body into its raw content.

    Returns the raw `body` unchanged if the framing is malformed (fail-open for hashing the
    exact bytes received, but never a crash)."""
    out = bytearray()
    data = body
    try:
        while True:
            i = data.find(b"\r\n")
            if i < 0:
                return body
            try:
                raw = data[:i].split(b";")[0].strip()
                # (#229) el tamaño chunk es HEX puro; rechazar signo explícito (-/+), espacio o
                # cualquier char no-hex (int("-1", 16) sería -1 y distorsionaría el slicing).
                if not raw or any(c not in b"0123456789abcdefABCDEF" for c in raw):
                    return body
                size = int(raw, 16)
            except ValueError:
                return body
            if size < 0:
                return body
            rest = data[i + 2:]
            if size == 0:
                return bytes(out)
            if len(rest) < size + 2:
                return body
            out += rest[:size]
            if rest[size:size + 2] != b"\r\n":
                return body
            data = rest[size + 2:]
    except Exception:
        return body


def _snapshot(intent, req, body_bytes):
    """Builds the hashed snapshot (content-addressed evidence).

    Marks 3xx status as 'redirect not followed' (the 3xx is a RESULT; it is never followed).
    Separates header from body at the first CRLFCRLF so a hostile body cannot forge Content-Type.
    The content hash is over the BODY only (issue #33): the raw response includes transient
    headers (Date, Set-Cookie, ETag) that change between fetches, so hashing the whole raw
    response was NOT reproducible (same content -> different hash)."""
    IC = import_intent()
    canon = IC.canon_intent(intent)
    status = None
    content_type = None
    redirect_no_seguido = False
    # separate header (up to CRLFCRLF) from body, skipping 1xx preliminary responses
    head_bytes = body_bytes
    body_content = body_bytes
    if b"\r\n\r\n" in body_bytes:
        head_bytes, body_content = body_bytes.split(b"\r\n\r\n", 1)
    # (#229) bucle ACOTADO: un peer hostil no debe hacernos saltar N preliminares 1xx sin fin.
    _prelim = 0
    while _prelim < 8:
        lines = head_bytes.split(b"\r\n")
        if lines and lines[0].startswith(b"HTTP/"):
            parts = lines[0].split(b" ", 2)
            if len(parts) >= 2:
                try:
                    status = int(parts[1])
                except ValueError:
                    status = None
        # (#229) saltar respuestas preliminares 1xx (p.ej. "100 Continue"): el estado real y los
        # headers del 200 OK van DESPUÉS, no deben entrar en el cuerpo hasheado.
        if status is not None and 100 <= status < 200 and b"\r\n\r\n" in body_content:
            head_bytes, body_content = body_content.split(b"\r\n\r\n", 1)
            _prelim += 1
            continue
        break
    # (#229) fail-closed: una respuesta sin estado HTTP final (truncada, no-HTTP, o solo 1xx) no
    # debe reportarse como `ok: True` hasheando bytes crudos.
    if status is None or (100 <= status < 200):
        return {"ok": False, "blocked": True,
                "detail": "proxy: respuesta sin estado HTTP final (truncada o no-HTTP)"}
    if status is not None and 300 <= status < 400:
        redirect_no_seguido = True
    chunked = False
    for line in lines[1:]:
        low = line.lower()
        if content_type is None and low.startswith(b"content-type:"):
            content_type = line.split(b":", 1)[1].strip().decode("ascii", "replace")[:128]
        elif low.startswith(b"transfer-encoding:") and b"chunked" in low:
            chunked = True
    if chunked:
        body_content = _dechunk(body_content)
    # (issue #33) content hash over the BODY only (reproducible); n_bytes keeps the total raw
    # size for the byte-cap/audit metric.
    dig = hashlib.sha256(body_content).hexdigest()
    return {
        "ok": True,
        "snapshot": {
            "hash_bytes": dig,
            "n_bytes": len(body_bytes),
            "status": status,
            "content_type": content_type,
            "redirect_not_followed": redirect_no_seguido,
            "hash_intent": hashlib.sha256(canon.encode("utf-8")).hexdigest(),
            "timestamp": int(time.time()),
        },
        "detail": "egreso completado (snapshot hasheado)",
    }


import functools as _state_compat_functools


def _accept_legacy_state_keyword(function):
    """Preserve the historical estado keyword."""
    @_state_compat_functools.wraps(function)
    def wrapper(*args, **kwargs):
        if "estado" in kwargs:
            if "state" in kwargs:
                raise TypeError(f"{function.__name__} received both estado and state")
            kwargs["state"] = kwargs.pop("estado")
        return function(*args, **kwargs)
    return wrapper


@_accept_legacy_state_keyword
def _register_egreso_ledger(intent, nonce, epoch, action_hash, state="completado"):
    """Records the ACTUALLY-executed egress in the external ledger (Fable P0).

    The intent hash is computed by the proxy (canon_intent); nonce/epoch/hash_accion are passed by
    the MONITOR via separate frame fields (they do NOT go inside the intent: the canonical intent
    does not admit descriptive or extra fields). If the ledger is not configured, it does not
    record; if it is configured and not writable, it warns on stderr (egress already happened:
    audit gap).
    """
    import execution_ledger as LE
    import sys as _sys
    IC = import_intent()
    if action_hash is None:
        action_hash = hashlib.sha256(IC.canon_intent(intent).encode("utf-8")).hexdigest()
    try:
        LE.register_if_configured("http", action_hash, nonce, epoch, estado=state)
    except OSError as e:
        print(f"[proxy] AVISO: ledger de ejecución no escribible: {e}", file=_sys.stderr)


def egresar_intent(intent, nonce=None, epoch=None, action_hash=None):
    """Proxy entry point: validates the intent, executes the egress, returns snapshot.

    Any exception => {ok:False, bloqueado:True, detalle}. The proxy never returns unvalidated bytes
    nor follows redirects. After a successful egress, it records the execution in the external
    ledger (if configured).
    """
    _sent = {"enviado": False}
    try:
        result = egresar(intent, _sent=_sent)
    except ProxyError as e:
        if _sent["enviado"]:
            # The request already reached the wire; record the egress (audit truth) even though the
            # response failed (too large / timed out). Without this, a successful exfiltration whose
            # response is oversized would be reported 'bloqueado' and vanish from the ledger.
            _register_egreso_ledger(intent, nonce, epoch, action_hash, estado="enviado")
        return {"ok": False, "blocked": True, "detail": f"proxy: {e}"}
    except Exception as e:  # noexcept: any exception => denial
        if _sent["enviado"]:
            _register_egreso_ledger(intent, nonce, epoch, action_hash, estado="enviado")
        return {"ok": False, "blocked": True,
                "detail": f"proxy: {type(e).__name__}: {e}"}
    if result.get("ok"):
        _register_egreso_ledger(intent, nonce, epoch, action_hash, estado="completado")
    elif _sent["enviado"]:
        # (#229) el request ya llegó al servidor pero la respuesta fue malformada (p.ej. truncada o
        # sin línea HTTP/ en _snapshot): registrarlo como 'enviado' (audit truth), no desaparecer del
        # ledger. Sin este elif, un egreso real que devolvió ok:False quedaría sin registro.
        _register_egreso_ledger(intent, nonce, epoch, action_hash, estado="enviado")
    return result


if __name__ == "__main__":
    # smoke test without real network (only validates assembly + firewall on a blocked local host)
    import json
    print("ensamblar_request:", json.dumps(ensamblar_request({
        "schema": 1, "tipo": "http", "metodo": "GET", "scheme": "https",
        "host": "api.example.com", "puerto": 443, "path": "/v1/data",
        "query": [{"clave": "q", "valor": "h ola", "tipo": "string", "max_len": 256}],
    }), ensure_ascii=False))
    print("firewall 127.0.0.1 =>", end=" ")
    try:
        _validate_unblocked_ip("127.0.0.1")
        print("PERMITIDA (bug)")
    except ProxyError as e:
        print("BLOQUEADA:", e)
    print("firewall 169.254.169.254 =>", end=" ")
    try:
        _validate_unblocked_ip("169.254.169.254")
        print("PERMITIDA (bug)")
    except ProxyError as e:
        print("BLOQUEADA:", e)
