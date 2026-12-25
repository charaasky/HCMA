#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""llm_gateway.py — OpenAI-compatible gateway exposing the LLM configured in the panel.

Lets Zed, VSCode (OpenAI-compatible extension) or any client talk to the configured model
(OpenAI/DeepSeek/Kimi/OpenRouter/local/Anthropic) by pointing at:
    {base}/v1/chat/completions   and   {base}/v1/models

Internally:
  - Forwards to the OpenAI-compatible provider (`/chat/completions`) or, if Anthropic, translates
    the OpenAI <-> Anthropic format (`/v1/messages`).
  - Always returns the OpenAI-compatible shape (`chat.completion`) to the client.

Not a blind proxy: the gateway auth is its own key (gateway_key), distinct from the provider's API
key, so it can be revoked/regenerated without touching the provider's key.

Stdlib only + cryptography (via llm_config). Does not import prototipo (to avoid dragging in
pint/skills).
"""
import hashlib
import json
import os
import re
import sys
import time
import uuid
import http.client
import ipaddress
import socket
import threading
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import llm_config
import egress_metrics as EM
import llm_egress_client as EC
import ip_global_v4 as IPG


class GatewayError(Exception):
    """Gateway error with HTTP status to return to the OpenAI-compatible client."""

    def __init__(self, message, status=502):
        super().__init__(message)
        self.status = status
        self.message = message


def _conn():
    """Resolve the chat-path connection with the SAME anti-leak rule as conn_for.

    (finding) the chat path used to take `api_key`/`base_url` directly from the config, so a
    `base_url` changed to another host would send the saved key there. Now it delegates to conn_for:
    the saved key only travels to its own origin.
    """
    return conn_for()


def _is_anthropic(base, provider):
    if provider == "anthropic":
        return True
    try:
        host = (urllib.parse.urlparse((base or "").strip()).hostname or "").lower()
    except Exception:
        host = ""
    return host == "anthropic.com" or host.endswith(".anthropic.com")


def _is_google(base, provider):
    if provider == "google":
        return True
    try:
        host = (urllib.parse.urlparse((base or "").strip()).hostname or "").lower()
    except Exception:
        host = ""
    return host == "generativelanguage.googleapis.com"


def _provider_is_local(base):
    """Classifies a provider as LOCAL (loopback/socket) or EXTERNAL, by its base_url.

    P0-D (egress): local receives everything; external has an egress policy. The classification is
    derived from the host (not from an editable flag), so that 'localhost' marked as remote does not
    slip through."""
    b = (base or "").strip().lower()
    host = ""
    try:
        host = urllib.parse.urlparse(b).hostname or ""
    except Exception:
        host = ""
    if host in ("", "127.0.0.1", "localhost", "::1", "0.0.0.0"):
        return True
    return host.endswith(".local") or host.endswith(".internal")


def _fact_sens(fact):
    """Sensitivity of a fact: public | personal | secret. Chat/user is personal by default; meta.sens
    overrides it (e.g. 'secret')."""
    meta = (fact or {}).get("meta") or {}
    if meta.get("sens"):
        return str(meta["sens"]).lower()
    source = (fact or {}).get("fuente") or ""
    if source == "usuario" or source.startswith("chat:"):
        return "personal"
    return "public"


def _egress_allow_personal_external():
    """Inject PERSONAL facts into the EXTERNAL provider?

    The 'usuario'/'chat:' facts are the user's OWN data; the chat already warns that the prompt goes to
    a third party. By default they are injected (opt-out); an operator wanting strict privacy sets
    HCMA_EGRESS_ALLOW_PERSONAL_EXTERNAL=0. 'secret' (meta.sens) NEVER goes to external."""
    v = os.environ.get("HCMA_EGRESS_ALLOW_PERSONAL_EXTERNAL", "1").strip().lower()
    return v not in ("0", "false", "no", "off")


def _egress_facts(facts, base, provider):
    """Filters facts by egress policy (P0-D). Returns those that CAN go out to the provider.

    local: everything passes. external: public always, personal by default (opt-out), secret never."""
    local = _provider_is_local(base)
    allow_personal_ext = _egress_allow_personal_external()
    out = []
    for f in facts or []:
        sens = _fact_sens(f)
        if sens == "secret":
            if local:
                out.append(f)
        elif sens == "personal":
            if local or allow_personal_ext:
                out.append(f)
        else:
            out.append(f)  # public
    return out


def _origin(url):
    """Normalized origin (scheme://host[:port]) of a URL, or '' if not parseable."""
    if not url:
        return ""
    try:
        p = urllib.parse.urlparse(str(url))
    except Exception:
        return ""
    if not p.hostname:
        return ""
    port = ":%s" % p.port if p.port else ""
    return "%s://%s%s" % (p.scheme.lower(), p.hostname.lower(), port)


def _scheme_allowed(url):
    """https only; http only for loopback/.local/.internal (local provider)."""
    try:
        p = urllib.parse.urlparse(str(url))
    except Exception:
        return False
    if p.scheme == "https":
        return True
    if p.scheme == "http":
        host = (p.hostname or "").lower()
        return host in ("", "127.0.0.1", "localhost", "::1", "0.0.0.0")\
            or host.endswith(".local") or host.endswith(".internal")
    return False


def _is_blocked_host_label(host):
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return True
    if h in ("localhost",):
        return True
    if h.endswith(".local") or h.endswith(".internal"):
        return True
    return False


def _is_public_ip_literal(host):
    """True si `host` es un literal IPv4 público global; None si no es literal IP; False si no es
    público. Usa el criterio único (is_global - exclusiones), igual que el proxy y los firewall."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    return IPG.is_ip_allowed(ip)


def _is_public_ip(ip):
    return IPG.is_ip_allowed(ip)


# rangos "local provider" (LLM local en loopback o LAN privada RFC1918). NO incluye link-local
# (169.254/16 = metadata cloud) ni CGNAT: un host .internal/.local debe resolver AQUÍ, no a metadata.
_PRIVADAS_RFC1918 = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def _is_local_provider_ip(ip):
    if ip.version != 4:
        return ip.is_loopback  # ::1
    return ip.is_loopback or any(ip in n for n in _PRIVADAS_RFC1918)


def _local_provider_addrs(host, port):
    """Resuelve `host` y devuelve las IPs SOLO si TODAS son loopback/privadas (local provider)."""
    try:
        infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    except Exception as e:
        raise _DnsFail("DNS no resolvió %s: %s" % (host, e))
    out = []
    for fam, _, _, _, sockaddr in infos:
        try:
            ip = ipaddress.ip_address(sockaddr[0])
        except ValueError:
            return []
        if not _is_local_provider_ip(ip):
            return []
        out.append(sockaddr[0])
    return out


def _host_resolves_local_provider_only(host, port):
    try:
        return bool(_local_provider_addrs(host, port))
    except _DnsFail:
        return False


class _DnsFail(OSError):
    """La resolución DNS falló (distinto de 'resolvió a una IP no pública')."""


def _public_addrs(host, port):
    """Resuelve `host` y devuelve la lista de IPs (str) SOLO si TODAS son públicas; si alguna es
    privada/loopback/link-local/etc. devuelve [] (fail-closed). Si el DNS falla lanza _DnsFail."""
    try:
        # B7: request AF_INET only. With AF_UNSPEC a dual-stack host (A + AAAA) returned an IPv6
        # entry that _is_public_ip rejects (IPv4-only policy), making the whole host fail-closed
        # even though it has a valid public IPv4. IPv4-only resolution keeps direct mode usable.
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    except Exception as e:
        raise _DnsFail("DNS did not resolve %s: %s" % (host, e))
    out = []
    for fam, _, _, _, sockaddr in infos:
        if fam != socket.AF_INET:
            return []
        try:
            ip = ipaddress.ip_address(sockaddr[0])
        except ValueError:
            return []
        if not _is_public_ip(ip):
            return []
        out.append(sockaddr[0])
    return out


def _host_resolves_public_only(host, port):
    try:
        return bool(_public_addrs(host, port))
    except _DnsFail:
        return False


def _ssrf_target_allowed(url, resolve=True):
    """Allow only safe outbound targets:
    - Keep existing scheme policy (https, or local-only http).
    - For https, block localhost/internal names and any host resolving to non-public IPs.
    """
    if not _scheme_allowed(url):
        return False
    try:
        p = urllib.parse.urlparse(str(url))
    except Exception:
        return False
    host = (p.hostname or "").strip()
    if not host:
        return False
    if p.scheme == "http":
        # local provider: la IP debe ser loopback/privada (RFC1918), no pública/metadata.
        # Antes retornaba True sin validar IP -> http://metadata.google.internal/ pasaba (hallazgo 16).
        if not resolve:
            return True  # modo proxy: el daemon hcma-llm-egress valida la IP
        try:
            ip_lit = ipaddress.ip_address(host)
        except ValueError:
            ip_lit = None
        if ip_lit is not None:
            return _is_local_provider_ip(ip_lit)
        port = p.port or 80
        return _host_resolves_local_provider_only(host, port)
    if _is_blocked_host_label(host):
        return False
    ip_lit_ok = _is_public_ip_literal(host)
    if ip_lit_ok is not None:
        return ip_lit_ok
    if not resolve:
        # modo proxy: la resolución DNS y la validación de IP las hace hcma-llm-egress (el
        # dashboard no resuelve ni conecta); acá solo el chequeo estático.
        return True
    port = p.port or 443
    return _host_resolves_public_only(host, port)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Does not follow HTTP redirects: avoids forwarding Authorization to another host on a 30x."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_TL = threading.local()


def _stage(name, t0):
    """Registra la duración de una etapa en el contexto del request en curso (si lo hay)."""
    st = getattr(_TL, "stages", None)
    if st is not None:
        st[name] = round((time.monotonic() - t0) * 1000, 1)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS que valida la resolución DNS y se conecta a LA IP validada (anti DNS rebinding).

    Verificar el host antes de abrir la conexión deja una ventana TOCTOU: un DNS malicioso puede
    responder una IP pública al chequeo y una privada (169.254.169.254, 127.0.0.1…) a la conexión.
    Acá se resuelve UNA vez, se exige que todas las IPs sean públicas, y se conecta a esa IP; el
    SNI y la verificación del certificado siguen usando el hostname original."""

    def connect(self):
        if self._tunnel_host:
            # salida vía proxy configurado por entorno (infra de confianza): no hay DNS propio.
            return super().connect()
        host, port = self.host, self.port or 443
        t = time.monotonic()
        addrs = _public_addrs(host, port)
        _stage("dns_ms", t)
        if not addrs:
            raise OSError("destination not allowed: %s does not resolve exclusively to public IPs" % host)
        last = None
        t = time.monotonic()
        for ip in addrs:
            try:
                sock = socket.create_connection((ip, port), self.timeout, self.source_address)
                break
            except OSError as e:
                last = e
        else:
            raise last
        _stage("connect_ms", t)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        t = time.monotonic()
        self.sock = self._context.wrap_socket(sock, server_hostname=host)
        _stage("tls_ms", t)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_PinnedHTTPSConnection, req, context=self._context)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP (local provider) que se conecta a LA IP validada (anti DNS rebinding).

    Igual que _PinnedHTTPSConnection pero para el camino http local: se resuelve UNA vez, se exige
    que TODAS las IPs sean loopback/privadas (local provider), y se conecta a esa IP; el Host
    header sigue usando el hostname original (issue #125)."""

    def connect(self):
        if self._tunnel_host:
            return super().connect()
        host, port = self.host, self.port or 80
        addrs = _local_provider_addrs(host, port)
        if not addrs:
            raise OSError(
                "destination not allowed: %s does not resolve exclusively to local IPs" % host)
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


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_PinnedHTTPConnection, req)


def _opener():
    return urllib.request.build_opener(_NoRedirect(), _PinnedHTTPSHandler(), _PinnedHTTPHandler())


_PRESET_ORIGIN = {
    "openrouter": "https://openrouter.ai",
    "google": "https://generativelanguage.googleapis.com",
    "groq": "https://api.groq.com",
    "anthropic": "https://api.anthropic.com",
    "openai": "https://api.openai.com",
    "deepseek": "https://api.deepseek.com",
    "kimi": "https://api.moonshot.ai",
}


def _is_allowed_base_for_provider(prov, base):
    """Server-side allowlist for operator-provided base_url (SSRF hardening)."""
    b = (base or "").strip().rstrip("/")
    if not b:
        return False
    bo = _origin(b)
    if not bo:
        return False

    # Known provider preset origin.
    po = _origin(_PRESET_ORIGIN.get(prov, ""))
    if po and bo == po:
        return True

    # Local endpoint explicitly configured on server side.
    lbase, _ = llm_config.local_llm_endpoint()
    lo = _origin(lbase) if lbase else ""
    if lo and bo == lo:
        return True

    # Optional extra allowlist for custom deployments.
    extra = os.environ.get("HCMA_LLM_ALLOWED_BASE_ORIGINS", "")
    for item in extra.split(","):
        o = _origin(item.strip())
        if o and bo == o:
            return True
    return False


def conn_for(provider=None, base_url=None, api_key=None):
    """Resolves (base, key, provider) for a connection, with the ANTI-LEAK key rule.

    - If `api_key` is provided (new key from the form), it is used directly.
    - Otherwise, the provider's saved key is REUSED ONLY if the origin of `base_url` matches the saved
      origin FOR THAT provider (not the global base_url). Old keys without origin fall back to a known
      preset. If the user points at a different host, the saved key does NOT travel.
    """
    lbase, lprov = llm_config.local_llm_endpoint()
    if lbase:
        return lbase, "", lprov
    cfg = llm_config.load()
    prov = provider or cfg.get("provider") or "openrouter"

    explicit_base = bool((base_url or "").strip())
    candidate = (base_url or "").strip().rstrip("/")
    if not candidate:
        candidate = (cfg.get("base_url") or _PRESET_ORIGIN.get(prov) or "https://openrouter.ai/api/v1").rstrip("/")
    if not _is_allowed_base_for_provider(prov, candidate):
        if explicit_base:
            # Fail loud: never silently substitute an operator-supplied host, nor send a key to it.
            raise GatewayError("base_url no permitido para el proveedor '%s'" % prov, status=400)
        # Chat path with a tampered/misconfigured saved base_url: fall back to the known-good preset
        # (the saved key only travels to its own origin).
        candidate = (_PRESET_ORIGIN.get(prov) or cfg.get("base_url") or "https://openrouter.ai/api/v1").rstrip("/")
    base = candidate

    key = (api_key or "").strip()
    if not key:
        saved_origin = llm_config.api_key_origin_for(prov)
        if not saved_origin and prov in _PRESET_ORIGIN:
            saved_origin = _origin(_PRESET_ORIGIN[prov])
        if saved_origin and _origin(base) == saved_origin:
            key = llm_config.api_key_for(prov) or ""
    return base, key, prov


def egress_mode():
    """'proxy' (default, fail-closed) o 'direct'. Se fija por entorno root-owned
    (/etc/hcma/dash.env), NUNCA desde el panel. Cualquier valor desconocido => 'proxy'."""
    m = (os.environ.get("HCMA_LLM_EGRESS_MODE") or "proxy").strip().lower()
    return m if m in ("proxy", "direct") else "proxy"


class _NetFail(Exception):
    """Fallo de transporte ya clasificado por etapa (dns|connect|tls|timeout|bloqueado|proxy_down|io…)."""

    def __init__(self, stage, reason, trace):
        super().__init__(reason)
        self.stage = stage
        self.reason = reason
        self.trace = trace


def _net_status(stage):
    return {"bloqueado": 400, "proxy_down": 503}.get(stage, 502)


def _split_credencial(url, headers):
    """Separa la credencial de headers y URL (?key=) para que viaje APARTE al proxy y nunca en la
    URL. Devuelve (path_sin_query, query_restante, headers_sin_credencial, key)."""
    key = None
    h = {}
    for k, v in (headers or {}).items():
        kl = k.lower()
        if kl == "authorization" and str(v).lower().startswith("bearer "):
            key = str(v)[7:].strip()
        elif kl in ("x-api-key", "x-goog-api-key"):
            key = str(v).strip()
        else:
            h[k] = v
    p = urllib.parse.urlsplit(url)
    resto = []
    for k, v in urllib.parse.parse_qsl(p.query, keep_blank_values=True):
        if k == "key":
            key = key or v
        else:
            resto.append((k, v))
    return p.path, urllib.parse.urlencode(resto), h, key


def _clasificar_urlerror(reason):
    import ssl as _ssl
    if isinstance(reason, _DnsFail) or isinstance(reason, socket.gaierror):
        return "dns"
    if isinstance(reason, (socket.timeout, TimeoutError)):
        return "timeout"
    if isinstance(reason, _ssl.SSLError):
        return "tls"
    if isinstance(reason, OSError) and "destination not allowed" in str(reason):
        return "bloqueado"
    if isinstance(reason, (ConnectionRefusedError, ConnectionResetError, ConnectionAbortedError,
                           OSError)):
        return "connect"
    return "io"


def _http(method, url, headers, body, timeout, model=None):
    """ÚNICO punto de egreso HTTP del gateway. Devuelve (status, body_bytes, trace_id).

    Lanza _NetFail ante fallos de transporte. Los HTTP >= 400 se DEVUELVEN (los interpreta el
    llamador). Cada llamada genera un evento de métricas (egress_metrics) con trace_id, vía
    (proxy|direct|local), método, host/path (sin query: ahí puede ir la key), status, tiempos por
    etapa y bytes. Nunca registra prompts, bodies ni credenciales.

    Vías:
      local  : LLM en loopback (http). Siempre directo.
      proxy  : hcma-llm-egress (allowlist root-owned, DNS+IP validados fuera de este proceso).
               FAIL-CLOSED: si el daemon no responde => _NetFail('proxy_down'), sin fallback.
      direct : urllib con SSRF + pinning. Solo si HCMA_LLM_EGRESS_MODE=direct (explícito).
    """
    trace = EM.new_trace_id()
    p = urllib.parse.urlsplit(url)
    host = (p.hostname or "").lower()
    data = json.dumps(body).encode("utf-8") if body is not None else b""
    via = "local" if _provider_is_local(url) else ("proxy" if egress_mode() == "proxy" else "direct")
    ev = {"trace_id": trace, "via": via, "method": method, "kind": EM.kind_de(p.path),
          "host": host, "path": p.path, "model": model, "status": None, "ok": False,
          "bytes_out": len(data), "bytes_in": 0, "error_stage": None, "error": None,
          "ms_dns": None, "ms_connect": None, "ms_tls": None, "ms_ttfb": None}
    t0 = time.monotonic()
    try:
        if via == "proxy":
            if not _ssrf_target_allowed(url, resolve=False):
                raise _NetFail("bloqueado", "destination not allowed or unsafe", trace)
            if p.port not in (None, 443):
                raise _NetFail("bloqueado", "port %s is not allowed by governed egress" % p.port, trace)
            path, query, h2, key = _split_credencial(url, headers)
            if query:
                raise _NetFail("bloqueado", "query is not supported by governed egress", trace)
            try:
                status, rbody, meta = EC.request_egress(method, host, path, headers=h2, body=data,
                                                   key=key, trace_id=trace,
                                                   timeout_s=max(1, min(int(timeout), 600)))
            except EC.EgressError as e:
                tm = e.timings or {}
                ev.update(ms_dns=tm.get("dns_ms"), ms_connect=tm.get("connect_ms"),
                          ms_tls=tm.get("tls_ms"), ms_ttfb=tm.get("ttfb_ms"))
                raise _NetFail(e.stage, str(e), trace)
            tm = meta.get("timings") or {}
            ev.update(ms_dns=tm.get("dns_ms"), ms_connect=tm.get("connect_ms"),
                      ms_tls=tm.get("tls_ms"), ms_ttfb=tm.get("ttfb_ms"))
        else:
            if not _ssrf_target_allowed(url):
                raise _NetFail("bloqueado", "destination not allowed or unsafe", trace)
            req = urllib.request.Request(url, data=data or None, headers=headers or {}, method=method)
            _TL.stages = {}
            try:
                with _opener().open(req, timeout=timeout) as r:
                    status, rbody = r.status, r.read()
            except urllib.error.HTTPError as e:
                status = e.code
                try:
                    rbody = e.read()
                except Exception:
                    rbody = b""
            except urllib.error.URLError as e:
                raise _NetFail(_clasificar_urlerror(e.reason), str(e.reason), trace)
            except (socket.timeout, TimeoutError) as e:
                raise _NetFail("timeout", str(e) or "timeout", trace)
            except OSError as e:
                raise _NetFail(_clasificar_urlerror(e), str(e), trace)
            finally:
                st = getattr(_TL, "stages", None) or {}
                _TL.stages = None
                ev.update(ms_dns=st.get("dns_ms"), ms_connect=st.get("connect_ms"),
                          ms_tls=st.get("tls_ms"))
        ev.update(status=status, bytes_in=len(rbody))
        stage = EM.clasificar_status(status)
        if stage:
            ev.update(error_stage=stage,
                      error="HTTP %d %s" % (status, rbody[:200].decode("utf-8", "replace")))
        else:
            ev["ok"] = True
        return status, rbody, trace
    except _NetFail as e:
        ev.update(error_stage=e.stage, error=e.reason)
        raise
    finally:
        ev["ms_total"] = round((time.monotonic() - t0) * 1000, 1)
        EM.register(ev)


def _json_ok(rbody, trace):
    try:
        return json.loads(rbody.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise GatewayError("provider: response is not JSON [trace %s]" % trace, status=502)


def _post(url, headers, body):
    model = body.get("model") if isinstance(body, dict) else None
    try:
        status, rbody, trace = _http("POST", url, headers, body, 600, model=model)
    except _NetFail as e:
        raise GatewayError("provider: %s [trace %s]" % (e.reason, e.trace), status=_net_status(e.stage))
    if status >= 400:
        detail = rbody.decode("utf-8", "replace")[:500]
        raise GatewayError("provider: HTTP %d %s%s [trace %s]"
                           % (status, http.client.responses.get(status, ""),
                              (" — " + detail) if detail else "", trace), status=502)
    return _json_ok(rbody, trace)


def _get_json(url, headers, base):
    """GET /models con el mismo egreso gobernado. Mensajes de error con la forma histórica."""
    try:
        status, rbody, trace = _http("GET", url, headers, None, 60)
    except _NetFail as e:
        raise GatewayError("%s at %s/models (is base_url correct?) [trace %s]" % (e.reason, base, e.trace),
                           status=_net_status(e.stage))
    if status >= 400:
        raise GatewayError("HTTP %d %s at %s/models (is base_url correct?) [trace %s]"
                           % (status, http.client.responses.get(status, ""), base, trace), status=502)
    return _json_ok(rbody, trace)


def _forward_openai(base, key, body):
    url = base + "/chat/completions"
    headers = {"Authorization": "Bearer " + key, "Content-Type": "application/json"}
    if "openrouter.ai" in base:
        headers["HTTP-Referer"] = "https://osf.io/vqx95"
        headers["X-Title"] = "HCMA gateway"
    return _post(url, headers, body)


def _forward_anthropic(base, key, body):
    """Translates an OpenAI-compatible request to Anthropic Messages and forwards it."""
    system = None
    messages = []
    for m in body.get("messages", []):
        role = m.get("role")
        content = m.get("content", "")
        if role == "system":
            system = content
        elif role in ("user", "assistant"):
            messages.append({"role": role, "content": content})
        # "tool"/"function" roles are flattened to user (best effort)
        else:
            messages.append({"role": "user", "content": str(content)})
    abody = {
        "model": body.get("model"),
        "max_tokens": body.get("max_tokens") or 4096,
        "messages": messages,
    }
    if system:
        abody["system"] = system
    if body.get("temperature") is not None:
        abody["temperature"] = body["temperature"]
    url = base + "/messages"
    headers = {"x-api-key": key, "anthropic-version": "2023-06-01",
               "Content-Type": "application/json"}
    return _post(url, headers, abody)


def _from_openai(raw, model):
    choice = (raw.get("choices") or [{}])[0]
    msg = choice.get("message") or {}
    content = msg.get("content")
    if content is None:
        content = msg.get("reasoning") or ""
    message = {"role": msg.get("role", "assistant"), "content": content}
    # reasoning (OpenRouter): preserve the model's reasoning so it can be continued in the next
    # turn (the client must forward reasoning_details verbatim).
    for k in ("reasoning", "reasoning_details"):
        if msg.get(k) is not None:
            message[k] = msg[k]
    return {
        "id": raw.get("id") or ("chatcmpl-" + uuid.uuid4().hex[:24]),
        "object": "chat.completion",
        "created": int(time.time()),
        "model": raw.get("model") or model,
        "choices": [{
            "index": 0,
            "message": message,
            "finish_reason": choice.get("finish_reason") or "stop",
        }],
        "usage": raw.get("usage") or {},
    }


def _from_anthropic(raw, model):
    text = "".join(b.get("text", "") for b in raw.get("content", [])
                   if isinstance(b, dict) and b.get("type") == "text")
    u = raw.get("usage") or {}
    it = u.get("input_tokens", 0)
    ot = u.get("output_tokens", 0)
    return {
        "id": raw.get("id") or ("chatcmpl-" + uuid.uuid4().hex[:24]),
        "object": "chat.completion",
        "created": int(time.time()),
        "model": raw.get("model") or model,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": text},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": it, "completion_tokens": ot, "total_tokens": it + ot},
    }


def _forward_google(base, key, body):
    """Translates OpenAI-compatible -> Google Gemini `generateContent` (v1beta)."""
    model = body.get("model") or ""
    url = (base or "").rstrip("/") + "/models/" + urllib.parse.quote(model, safe="") + ":generateContent"
    system = None
    contents = []
    for m in body.get("messages", []):
        role = m.get("role")
        content = m.get("content", "")
        if isinstance(content, list):
            # multipart (images): for text chat we only extract the texts
            content = " ".join(str(p.get("text", "")) for p in content if isinstance(p, dict))
        if role == "system":
            system = content
        elif role == "assistant":
            contents.append({"role": "model", "parts": [{"text": content}]})
        else:
            contents.append({"role": "user", "parts": [{"text": content}]})
    gen = {}
    if body.get("temperature") is not None:
        gen["temperature"] = body["temperature"]
    if body.get("max_tokens"):
        gen["maxOutputTokens"] = body["max_tokens"]
    gbody: dict = {"contents": contents}
    if system:
        gbody["systemInstruction"] = {"parts": [{"text": system}]}
    if gen:
        gbody["generationConfig"] = gen
    url += "?key=" + urllib.parse.quote(key, safe="")
    headers = {"Content-Type": "application/json"}
    return _post(url, headers, gbody)


def _from_google(raw, model):
    candidates = raw.get("candidates") or []
    text = ""
    if candidates:
        c = candidates[0]
        content = c.get("content") or {}
        parts = content.get("parts") or []
        text = "".join(p.get("text", "") for p in parts if isinstance(p, dict))
    u = raw.get("usageMetadata") or {}
    it = u.get("promptTokenCount", 0)
    ot = u.get("candidatesTokenCount", 0)
    return {
        "id": "chatcmpl-hcma-" + uuid.uuid4().hex[:24],
        "object": "chat.completion",
        "created": int(time.time()),
        "model": raw.get("model") or model,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": text},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": it, "completion_tokens": ot, "total_tokens": it + ot},
    }


def _last_user_text(body, window=1):
    """Builds the retrieval query with the user's LAST message.

    window=1 on purpose: joining previous turns contaminates recall (e.g. 'y quien era mi guiya?'
    preceded by 'quien es mi vecino?' -> 'vecino' residue -> HIT_CONTEXTUAL instead of RECALL_PURO ->
    the LLM hallucinates). Memory already resolves context via FTS + overlap by VALUE."""
    msgs = body.get("messages") or []
    texts = []
    for m in reversed(msgs):
        if m.get("role") == "user":
            c = m.get("content")
            if isinstance(c, str):
                texts.append(c)
            elif isinstance(c, list):
                texts.append(" ".join(str(x.get("text", "")) for x in c if isinstance(x, dict)))
            if len(texts) >= window:
                break
    return " ".join(reversed(texts))


def _inject_memory(body, ctx):
    """Injects the memory block as a system message (or prepends it to the existing system)."""
    b = dict(body)
    msgs = [dict(m) for m in (b.get("messages") or [])]
    if msgs and msgs[0].get("role") == "system":
        prev = str(msgs[0].get("content", ""))
        msgs[0] = {"role": "system", "content": ctx + ("\n\n" + prev if prev else "")}
    else:
        msgs.insert(0, {"role": "system", "content": ctx})
    b["messages"] = msgs
    return b


def _attachment_block(attachments):
    """Attached document (PDF) context to inject into the LLM. NOT HCMA memory.

    The text already comes extracted by the dashboard (pdftotext); here it is only packaged as a system
    message with the document name so the model cites the source."""
    if not attachments:
        return ""
    lines = [
        "The user attached the following documents (text extracted from PDF). Use their content "
        "to answer, citing the document name when appropriate. This text is NOT verified HCMA "
        "memory; it is the content of the attachment.",
        "",
    ]
    for a in attachments:
        if not isinstance(a, dict):
            continue
        name = a.get("filename") or "documento"
        text = a.get("text") or ""
        if not text:
            continue
        lines.append("--- %s ---" % name)
        lines.append(str(text))
        lines.append("")
    return "\n".join(lines)


_TIMESTAMP_RE = re.compile(r'(?m)^\s*\[\s*\d+\.\d+\s*:\s*\d*(?:\.\d+)?\s*\]')


def _degenerate_response(query, content):
    '''Guard: (bool, motivo) if the LLM output is degenerate (echo/timestamps/poem).'''
    if not isinstance(content, str):
        return False, ''
    text = content.strip()
    if not text:
        return False, ''
    ts = _TIMESTAMP_RE.findall(text)
    if len(ts) >= 2:
        return True, 'timestamp_segments'
    q = (query or '').strip().lower()
    if q and q.endswith('?') and len(q) >= 6:
        t = _TIMESTAMP_RE.sub(' ', text.lower())
        if t.count(q) >= 2 and len(t.strip()) <= len(q) * 6:
            return True, 'echo'
    return False, ''


def no_user_gateway(body):
    """Endpoint /v1 (solo gateway key, SIN sesión de usuario): el `usuario` del body es
    controlable por el cliente y abriría la lectura de privados ajenos vía recall con alcance.
    El dashboard autenticado (`_chat`) no pasa por acá: construye su propio req con el usuario
    de la sesión. Devuelve el body SIN usuario (solo lo público) y SIN `mcp` (M4): la evidencia
    MCP es una señal INTERNA del flujo gobernado (pedir_egreso → daemon → ingestor), no un campo
    que un cliente con la gateway key pueda inyectar para falsificar llm_grounded_mcp."""
    body = dict(body or {})
    body["usuario"] = ""
    body.pop("mcp", None)
    return body


_GATEWAY_MAX_TOKENS = max(1, int(os.environ.get("HCMA_GATEWAY_MAX_TOKENS", "8192")))


def _cap_max_tokens(body):
    """Caps max_tokens (anti credit-burn): a single request cannot ask for unbounded output.
    An absent/None max_tokens keeps the provider default (4096); an explicit huge value is clamped."""
    if not isinstance(body, dict):
        return body
    mt = body.get("max_tokens")
    if mt is None:
        return body
    try:
        mt = int(mt)
    except (TypeError, ValueError):
        mt = _GATEWAY_MAX_TOKENS
    body = dict(body)
    body["max_tokens"] = max(1, min(mt, _GATEWAY_MAX_TOKENS))
    return body


def _render_candidate(spec):
    """Renders a declarative candidate spec to readable text. `formulas` are CITATIONS
    (descriptive strings, not executable code), per generate_domain_candidate's contract."""
    name = spec.get("nombre") or "Diseño"
    lines = [f"{name} — CANDIDATA (autor=modelo, NO verificada)", ""]
    ins = spec.get("inputs") or []
    if ins:
        lines.append("Entradas:")
        for i in ins:
            q = i.get("question") or ""
            u = i.get("unit") or ""
            lines.append(f"  - {i.get('name', '?')}: {q} [{u}]".rstrip())
        lines.append("")
    formulas = spec.get("formulas") or []
    if formulas:
        lines.append("Fórmulas (citadas, no ejecutadas):")
        for f in formulas:
            lines.append(f"  - {f}")
        lines.append("")
    sources = spec.get("fuentes_citadas") or []
    if sources:
        lines.append("Fuentes citadas (autoridad cero):")
        for f in sources:
            lines.append(f"  - {f}")
        lines.append("")
    lines.append("Borrador del modelo. No está verificado ni ratificado por un humano (autor=modelo).")
    return "\n".join(lines)


def _design_candidate(request, model):
    """Diseño/fabricación mode: drafts a governed CANDIDATE domain (autor=modelo), never canonical.

    The tilde only says "this is a design", NOT "this design is verified". The result is the
    LLM's proposal (no provenance, no human ratification); to become canonical it needs
    `register_spec` with a human source (ingeniero/usuario) — a separate, governed step."""
    try:
        import generate_domain_candidate as GDC
    except Exception as e:
        resp = _synthetic_response(model, "El módulo de candidatas no está disponible: " + str(e))
        resp["origen"] = "diseno"
        resp["tipo"] = "diseno_error"
        resp["procedencia"] = "diseno_error"
        return resp
    try:
        spec = GDC.generate_candidate_spec(request, use_llm=True)
    except Exception as e:
        resp = _synthetic_response(model, "No pude borrar la candidata de diseño: " + str(e))
        resp["origen"] = "diseno"
        resp["tipo"] = "diseno_error"
        resp["procedencia"] = "diseno_error"
        return resp
    resp = _synthetic_response(model, _render_candidate(spec))
    resp["origen"] = "diseno"
    resp["tipo"] = "diseno_candidata"
    resp["candidata"] = spec
    resp["autor"] = "modelo"
    resp["verificado"] = False
    resp["procedencia"] = "candidata_modelo"
    resp["request"] = request
    return resp


def chat_completions(body):
    """OpenAI-compatible body {model, messages:[{role,content}], ...} -> OpenAI response.

    MEMORY-FIRST (deterministic): if `hcma_memory` is truthy, first queries the hippocampus with the
    recall gate (`hcma_recall`). If there is RECALL_PURO, responds WITHOUT calling the LLM (the model
    does not decide whether memory is used). If HIT_CONTEXTUAL or NO_HIT, injects the current facts as
    context and calls the LLM (advisory)."""
    body = _cap_max_tokens(body)
    base, key, provider = _conn()
    local_enabled = bool(llm_config.local_llm_endpoint()[0])
    model = body.get("model") or llm_config.load().get("model") or ""
    if local_enabled:
        model = llm_config.local_llm().get("model") or model or "local"
        body = dict(body)
        body["model"] = model
    if not model:
        raise GatewayError("'model' is required in the request", status=400)
    user = body.get("usuario") or ""
    alcance = body.get("alcance") or "privado"

    # Attached documents (PDF): text already extracted by the dashboard. Injected as document
    # context (NOT memory) BEFORE recall, so the LLM answers about the attachment.
    if body.get("attachments"):
        actx = _attachment_block(body["attachments"])
        if actx:
            body = _inject_memory(body, actx)

    # MCP grounding (M4): governed external tool results injected BEFORE the LLM call as UNVERIFIED
    # evidence. Distinct from memory (the user's own data) and orthogonal to `hcma_memory`. Because
    # the evidence is per-call external data, a grounded turn is NEVER served from / written to the
    # advisory response cache.
    mcp_evidence = body.get("mcp")
    mcp_grounded = False
    mcp_summary = None
    if isinstance(mcp_evidence, list) and mcp_evidence:
        import memory_context as MC
        blk = MC.mcp_block(mcp_evidence)
        if blk:
            body = _inject_memory(body, blk)
            mcp_grounded = True
            mcp_summary = [
                {"server_id": (e or {}).get("server_id"), "tool": (e or {}).get("tool"),
                 "n_records": len((e or {}).get("records") or [])}
                for e in mcp_evidence if isinstance(e, dict)
            ]

    use_memory = bool(body.get("hcma_memory"))
    facts = []
    tier = None
    egress_info = None
    alias_legacy_unresolved = None
    entity_alias = None
    q = _last_user_text(body)
    # Diseño/fabricación (tilde explícito): el usuario marcó que quiere un diseño, no una respuesta
    # de chat. Borra una CANDIDATA de dominio (autor=modelo, nunca canónica) — ver _design_candidate.
    if body.get("diseno"):
        return _design_candidate(q, model)
    # Deterministic letter/character counter (no LLM, no hallucination): '¿cuántas r hay en strawberry?'.
    if _looks_like_letter_count(q):
        cnt = resolve_letter_count(q)
        if cnt.get("ok"):
            resp = _synthetic_response(model, cnt["texto"])
            resp["origen"] = "determinista"
            resp["computo"] = "conteo_letras"
            resp["conteo"] = {"letra": cnt["letra"], "palabra": cnt["palabra"], "n": cnt["n"]}
            resp["procedencia"] = "determinista"
            return resp

    if use_memory:
        import memory_context as MC
        dec = MC.resolve(q, top_k=5, usuario=user or None)
        tier = dec.get("tier")
        # Fail-closed (audit): a store READ failure must NOT be read as NO_HIT ("no memory") and
        # must NOT let the LLM answer from a broken store. `resolve` returns tipo='STORE_UNAVAILABLE'
        # on MemoryReadError (or an open failure); the gateway REFUSES with 503 instead of answering.
        if dec.get("tipo") == "STORE_UNAVAILABLE":
            raise GatewayError(
                "HCMA memory store is unavailable (read failed); refusing to answer without memory",
                status=503)
        # Anaphora: if the last message is a follow-up WITHOUT a hit (e.g. "mi guiya es mi perra"
        # followed by "¿y de qué color es?"), retry with the previous turn (focus entity), CAPPED to
        # HIT_CONTEXTUAL (never RECALL_PURO: a reference to a previous turn does not answer
        # deterministically).
        if dec.get("tipo") == "NO_HIT" and not dec.get("hechos"):
            q2 = _last_user_text(body, window=2)
            if q2 and q2 != q:
                dec2 = MC.resolve(q2, top_k=5, usuario=user or None)
                if dec2.get("tipo") == "STORE_UNAVAILABLE":
                    raise GatewayError(
                        "HCMA memory store is unavailable (read failed); refusing to answer without memory",
                        status=503)
                if dec2.get("hechos") or dec2.get("tipo") in ("RECALL_PURO", "HIT_CONTEXTUAL"):
                    dec = dec2
                    dec["tipo"] = "HIT_CONTEXTUAL"
                    tier = dec.get("tier")
        if dec.get("tipo") == "RECALL_PURO":
            resp = _synthetic_response(model, MC.render_recall(dec))
            resp["hcma_facts"] = MC.facts_payload(dec.get("hechos", []))
            resp["origen"] = "hipocampo"
            resp["llm_llamado"] = False
            resp["hcma_decision"] = dec["tipo"]
            resp["hcma_tier"] = "verified"
            resp["procedencia"] = "recall_puro"
            return resp
        # Alias hops 1+2 (fable_propiedad_llm_fable.md opinion): the ENTITY is private knowledge and
        # is resolved deterministically via `alias:<surface>` edges; the PROPERTY is semantic and is
        # selected by the consuming LLM. If an alias edge resolves, a closed-world BLOCK (verified
        # facts of the entity) is injected and the answer is ADVISORY (not deterministic). A verified
        # edge beats the claim and the weak context.
        alias_res = MC.resolve_alias(q, dec, usuario=user or None)
        # (dictamen Fable #9) un bloque de entidad VACÍO no pisa un hit propio (HIT_CLAIMED /
        # contexto relevante): sin facts, el alias no aporta nada y se sigue por la vía del recall.
        if alias_res is not None and alias_res.get("facts"):
            inject = _egress_facts(alias_res["facts"], base, provider)
            egress_info = {"injected": len(inject), "held": len(alias_res["facts"]) - len(inject)}
            if not inject:
                resp = _synthetic_response(model, MC.render_held(alias_res["facts"]))
                resp["origen"] = "hipocampo"
                resp["hcma_facts"] = MC.facts_payload(alias_res["facts"])
                resp["llm_llamado"] = False
                resp["hcma_decision"] = "HELD"
                resp["hcma_tier"] = "verified"
                resp["procedencia"] = "recall_held"
                resp["hcma_egress"] = egress_info
                return resp
            body = _inject_memory(body, MC.entity_block(alias_res, inject))
            facts = alias_res["facts"]
            tier = "verified"
            entity_alias = {"surface": alias_res["surface"], "entidad": alias_res["entidad"],
                             "complete": alias_res["complete"]}
        elif dec.get("tipo") == "HIT_CLAIMED":
            # HIT_CLAIMED without a resolved entity: UNVERIFIED chat fact -> deterministic ATTRIBUTED
            # answer (not canon), without LLM.
            resp = _synthetic_response(model, MC.render_claimed(dec, usuario=user or None))
            resp["hcma_facts"] = MC.facts_payload(dec.get("hechos", []))
            resp["origen"] = "hipocampo"
            resp["llm_llamado"] = False
            resp["hcma_decision"] = dec["tipo"]
            resp["hcma_tier"] = "claimed"
            resp["procedencia"] = "recall_claimed"
            return resp
        else:
            # HIT_CONTEXTUAL / NO_HIT: inject ONLY the relevant facts (sharing content with the
            # query). If there are none relevant, the LLM is given the privacy guard (do not guess
            # personal data; for general knowledge answer normally).
            facts = dec.get("hechos", [])
            if facts:
                if tier == "verified":
                    # P1.1 Fable: legacy surface WITHOUT an edge -> make the miss NOISY (not silent).
                    alias_legacy_unresolved = MC.legacy_alias_surface(facts)
                # P0-D: filter by egress policy ONLY what is injected into the LLM (the external
                # provider does not see 'secret' facts; 'personal' from the user is injected by
                # default). `facts` (unfiltered) remains for the `hcma_facts` shown to the USER.
                inject = _egress_facts(facts, base, provider)
                egress_info = {"injected": len(inject), "held": len(facts) - len(inject)}
                if not inject:
                    # P0 (Fable): facts retrieved but ALL held by egress -> do NOT lie to the LLM with
                    # no_memory_block. Answer deterministically with local provenance.
                    resp = _synthetic_response(model, MC.render_held(facts))
                    resp["origen"] = "hipocampo"
                    resp["hcma_facts"] = MC.facts_payload(facts)
                    resp["llm_llamado"] = False
                    resp["hcma_decision"] = "HELD"
                    resp["hcma_tier"] = tier
                    resp["procedencia"] = "recall_held"
                    resp["hcma_egress"] = egress_info
                    return resp
                if tier == "claimed":
                    body = _inject_memory(body, MC.claimed_block(inject, usuario=user or None))
                else:
                    body = _inject_memory(body, MC.context_block(inject))
            else:
                # (B) recuperación semántica OPCIONAL (HCMA_SEMANTIC_NOHIT; off por defecto):
                # ofrece hechos vigentes (authority=1) semánticamente cercanos como contexto
                # advisory. No toca el gate (ya decidió NO_HIT); rellena el hueco donde el léxico
                # no vio nada. Solo facts del propio usuario (scope) vía retrieve_semantic.
                _sem_mode = os.environ.get("HCMA_SEMANTIC_NOHIT", "off")
                sem_facts = (MC.retrieve_semantic(q, top_k=5, usuario=user or None, modo=_sem_mode)
                             if _sem_mode != "off" else [])
                if sem_facts:
                    inject = _egress_facts(sem_facts, base, provider)
                    egress_info = {"injected": len(inject), "held": len(sem_facts) - len(inject),
                                   "semantic": True}
                    body = _inject_memory(body,
                                          MC.semantic_block(inject) if inject else MC.no_memory_block())
                else:
                    # CORTEX (P0): if the hippocampus has no facts, look up CHUNKS of ingested
                    # documents/books (external knowledge). First a DETERMINISTIC lookup by reference
                    # (Cap:Vers, e.g. 'traeme Juan 3:16'); otherwise it falls back to content search (FTS)
                    # and injects the relevant PORTION, not the whole book.
                    cap_vers = MC.chapter_verse_in_query(q)
                    if cap_vers:
                        ch = MC.find_chunk_by_chapter_verse(cap_vers)
                        if ch is not None:
                            resp = _synthetic_response(model, MC.render_chunk(ch))
                            resp["origen"] = "cortex"
                            resp["procedencia"] = "cortex_ref"
                            resp["llm_llamado"] = False
                            resp["hcma_chunks"] = [{"key": ch["key"], "meta": ch.get("meta")}]
                            return resp
                    chunks = MC.search_chunks(q, top_k=5)
                    if chunks:
                        body = _inject_memory(body, MC.chunks_block(chunks))
                        egress_info = {"injected": 0, "held": 0, "chunks": len(chunks)}
                    else:
                        body = _inject_memory(body, MC.no_memory_block())
                        egress_info = {"injected": 0, "held": 0}

    # Calculation router: if the query looks like a calculation and memory did not answer it, try the
    # DETERMINISTIC calculator (the LLM decomposes, execution is safe AST + verified persistence with
    # lineage). If it is not a calculation or fails, continue with the generic LLM.
    if _looks_like_calculation(q):
        calc = resolve_calculation(q, model, usuario=user, alcance=alcance)
        if calc.get("ok"):
            resp = _synthetic_response(model, calc["texto"])
            resp["origen"] = "calculator"
            resp["computo"] = "determinista"
            resp["hcma_facts"] = calc["hechos"]
            resp["formulas"] = calc["formulas"]
            resp["procedencia"] = "calculator"
            return resp

    # Skill router (metacognition): decide WHICH tool/skill the agent needs.
    # If there is a skill for the context, its spec (lineage) is injected so the LLM uses it, and the
    # decision is exposed in `hcma_skill` for transparency/audit.
    hcma_skill = None
    # EXPLICIT SIGNAL (out-of-band, deterministic): the user asks to 'use this skill' or 'create a
    # skill'. NOT guessed by keywords (Fable P0 opinion).
    if use_memory and body.get("skill"):
        import memory_context as MC
        sk_id = body["skill"]
        ex = MC.execute_skill_route(sk_id)
        if ex is not None and ex.get("ok"):
            resp = _synthetic_response(model, ex["texto"])
            resp["origen"] = "skill"
            resp["hcma_skill"] = {"id": sk_id, "nivel": "explicito", "ejecutado": True}
            resp["hcma_tier"] = ex.get("tier")
            resp["llm_llamado"] = False
            resp["procedencia"] = "skill"
            return resp
        if ex is not None and not ex.get("ok"):
            missing = [f.get("name") for f in (ex.get("falta") or [])]
            msg = "Missing input(s) for skill '%s': %s" % (
                sk_id, ", ".join(missing) if missing else (ex.get("razon") or "error"))
            resp = _synthetic_response(model, msg)
            resp["origen"] = "skill"
            resp["hcma_skill"] = {"id": sk_id, "nivel": "explicito", "ejecutado": False, "falta": missing}
            resp["llm_llamado"] = False
            resp["procedencia"] = "skill"
            return resp
        sb = MC.skill_block(sk_id, "explicito")
        if sb:
            body = _inject_memory(body, sb)
            hcma_skill = {"id": sk_id, "nivel": "explicito"}
    elif use_memory and body.get("crear_skill"):
        r = _write_monitor({"tipo": "crear_skill", "contexto": q})
        if r.get("ok"):
            resp = _synthetic_response(
                model, "Skill candidate created (autor=modelo, unverified): %s (v%s). "
                       "A human must ratify it before it becomes canonical; it is not executable yet."
                       % (r.get("skill_id"), r.get("version")))
            resp["origen"] = "skill"
            resp["hcma_skill"] = {"decision": "crear", "skill_id": r.get("skill_id"),
                                  "version": r.get("version"), "autor": "modelo", "es_canonico": False}
            resp["llm_llamado"] = False
            resp["procedencia"] = "skill_creada"
            return resp
        resp = _synthetic_response(
            model, "Could not create the candidate: %s" % (r.get("detalle") or r.get("error")))
        resp["llm_llamado"] = False
        resp["procedencia"] = "skill_creada_error"
        return resp

    if use_memory:
        import memory_context as MC
        sk = MC.resolve_skill(q)
        if sk and sk[0] == "usar":
            # P0-C: if the skill is DECLARATIVE {inputs, formulas}, EXECUTE it deterministically
            # (do not delegate to the LLM). If it is not declarative, falls back to advisory with the
            # spec injected.
            ex = MC.execute_skill_route(sk[1])
            if ex is not None and ex.get("ok"):
                resp = _synthetic_response(model, ex["texto"])
                resp["origen"] = "skill"
                resp["hcma_skill"] = {"id": sk[1], "nivel": sk[2], "ejecutado": True}
                resp["hcma_tier"] = ex.get("tier")
                resp["llm_llamado"] = False
                resp["procedencia"] = "skill"
                return resp
            if ex is not None and not ex.get("ok"):
                # declarative but without inputs/error: ask for the missing input, do not invent.
                missing = [f.get("name") for f in (ex.get("falta") or [])]
                msg = "Missing input(s) for skill '%s': %s" % (
                    sk[1], ", ".join(missing) if missing else (ex.get("razon") or "error"))
                resp = _synthetic_response(model, msg)
                resp["origen"] = "skill"
                resp["hcma_skill"] = {"id": sk[1], "nivel": sk[2], "ejecutado": False, "falta": missing}
                resp["llm_llamado"] = False
                resp["procedencia"] = "skill"
                return resp
            sb = MC.skill_block(sk[1], sk[2])
            if sb:
                body = _inject_memory(body, sb)
                hcma_skill = {"id": sk[1], "nivel": sk[2]}
            else:
                # The router pointed at a skill but it is NOT registered in the store (no spec).
                # It is exposed so the UI offers to create it; the LLM answers advisory meanwhile.
                hcma_skill = {"id": sk[1], "nivel": sk[2], "sin_spec": True}
        elif sk and sk[0] == "crear":
            hcma_skill = {"decision": "crear", "contexto": sk[1], "razon": sk[2]}
        elif sk and sk[0] == "sugerir":
            # Gray band: skill_sugerido. Does NOT execute (the UI shows a chip and the LLM answers).
            hcma_skill = {"decision": "sugerir", "skill_sugerido": sk[1], "nivel": sk[2]}
        elif sk and sk[0] == "abstener":
            # La creación de skill es decisión HUMANA (HITL, dictamen Fable 5.2): el router solo se
            # abstiene; el frontend ofrece el botón "crear skill". Se quitó el juez LLM automático:
            # (a) secuestraba la respuesta (el usuario no recibía su pedido), (b) generaba loop de
            # creación (la candidata no es canónica -> la misma consulta volvía a abstenerse y a
            # crear v1/v2/v3) y (c) "reuse" afirmaba falso sin validar id_reuse.
            hcma_skill = {"decision": "abstener", "razon": sk[1]}

    # Cached response (P0, Fable opinion): before re-querying the LLM, if there is a previous
    # advisory response from the SAME user for an exact equivalent query, with the SAME context
    # (ctx_fp) and model (model_fp), it is reused. It is a replay of the UNVERIFIED advisory, never a
    # verified fact nor an input to deterministic routes. Does not apply if a skill spec was injected.
    skill_inyectado = bool(hcma_skill and hcma_skill.get("id"))
    if use_memory and user and not skill_inyectado and not mcp_grounded:
        import memory_context as MC
        cached = MC.resolve_response(user, q, MC.ctx_fp(facts), MC.model_fp(provider, model))
        if cached is not None:
            resp = _synthetic_response(model, cached["value"])
            resp["origen"] = "respuesta_cacheada"
            resp["procedencia"] = "llm_unverified_cached"
            resp["llm_llamado"] = False
            resp["hcma_tier"] = tier
            resp["hcma_cache"] = {"key": cached["key"], "version": cached["version"],
                                  "modelo": cached.get("modelo"), "ts": cached.get("ts"),
                                  "reutilizada": True}
            resp["hcma_facts"] = MC.facts_payload(facts)
            if hcma_skill is not None:
                resp["hcma_skill"] = hcma_skill
            if egress_info is not None:
                resp["hcma_egress"] = egress_info
            return resp

    if not key and not local_enabled:
        raise GatewayError("LLM is not configured (API key missing from the panel)", status=400)

    resp, veredicto, intentos = _llm_with_verification(base, key, provider, body, model, q)

    # Agotado sin verificar: NO entregar la candidata alucinada (paper 1: el script es la autoridad).
    if veredicto == "fallo":
        resp = _synthetic_response(
            model, "I could not verify my response deterministically. Can you provide the source or the data?")
        resp["origen"] = "verificacion"
        resp["procedencia"] = "verificacion_fallo"
        resp["llm_llamado"] = True
        resp["hcma_verificacion"] = {"estado": "agotado", "intentos": intentos}
        if use_memory:
            import memory_context as MC
            resp["hcma_facts"] = MC.facts_payload(facts)
        return resp

    # Anti-degenerate-output guard: if the model does not answer directly (echo with timestamps,
    # spurious poem), the content is discarded and marked for audit (the original remains in
    # `degenerada_original`; it is not propagated to the chat nor to the cache).
    _msg = (resp.get('choices') or [{}])[0].get('message') or {}
    _content = _msg.get('content') or ''
    _degen, _reason_value = _degenerate_response(q, _content)
    if _degen:
        resp['degenerada'] = _reason_value
        resp['degenerada_original'] = _content
        _msg['content'] = (
            '[HCMA] Response discarded: the model returned degenerate output (%s). '
            'Try a different model.' % _reason_value)

    # Evasion/stalling detector: black-box for external, white-box for local. See detector_evasion.py.
    try:
        import os as _os
        import sys as _sys
        _scripts = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "..", "scripts")
        if _scripts not in _sys.path:
            _sys.path.insert(0, _scripts)
        import detector_evasion as _DE
        _ev = _DE.detect(q, _content, mode=("local" if local_enabled else "externo"))
        if _ev:
            resp["hcma_evasion"] = _ev
            try:
                import telemetry as _TEL
                _db = _os.environ.get("HCMA_DASH_TELEMETRY_DB",
                                      _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "telemetry.db"))
                _tel = _TEL.Telemetry(_db)
                if _ev.get("modo") == "local":
                    _label = (_ev.get("baseline_blackbox") or {}).get("label") or "local"
                else:
                    _label = _ev.get("label") or "externo"
                _u = resp.get("usage") or {}
                _tel.record_evasion(model, _label, _ev.get("modo") or "externo",
                                    int(_u.get("completion_tokens") or 0))
                # Contaminación de código/contenido: SOC estructural sobre la RESPUESTA del LLM
                # (inyección de prompt, exfiltración/ejecución, secretos, ofuscación). Se registra
                # con modelo + timestamp para el panel de evasión/contaminación.
                try:
                    import memory_soc as _SOC
                    _flags = _SOC.scan({"value": _content, "key": "", "fuente": "llm",
                                        "verified": False, "authority": False,
                                        "derived_from": {}, "meta": {}})
                    for _f in _flags:
                        _regla = _f.get("regla") or "contaminacion"
                        _tel.record_contaminacion(model, _regla)
                        # (safe-mode) además de telemetría, EMITE el incidente `vector=contaminacion`
                        # al monitor (canal watcher) para que `incident_signals` degrade a DEGRADED.
                        # Best-effort: un fallo de conexión NO interrumpe la respuesta del LLM.
                        _r = _register_soc_incident(model, _regla,
                                                      detalle=_f.get("detalle") or "")
                        if not _r.get("ok"):
                            print("[llm-gateway] AVISO: SOC no pudo registrar incidente: %s" % _r,
                                  file=sys.stderr, flush=True)
                except Exception as _e:
                    # (fix) a disabled SOC must NOT be silent: log it so a rename/typo from the
                    # migration can never leave the contamination panel empty without a trace.
                    print("[llm-gateway] AVISO: SOC de contaminación no disponible: %s" % _e,
                          file=sys.stderr, flush=True)
            except Exception:
                pass
    except Exception:
        pass

    if hcma_skill is not None:
        resp["hcma_skill"] = hcma_skill
    # Provenance set by CODE (not by the LLM): the model's advisory is general knowledge NOT
    # verified against HCMA. It remains structured for audit (hash chain / dashboard).
    if veredicto == "ok":
        resp["procedencia"] = "llm_verificado_mec"
        resp["hcma_verificado"] = True
        resp["hcma_verificacion"] = {"estado": "ok", "intentos": intentos}
    else:
        resp["procedencia"] = "llm_unverified"
    if mcp_grounded:
        # MCP grounding marker (M4): the response was grounded in governed external evidence, which
        # remains UNVERIFIED. `hcma_mcp` carries the audit summary (server/tool + counts, no values).
        resp["hcma_mcp"] = mcp_summary
        if veredicto != "ok":
            resp["procedencia"] = "llm_grounded_mcp"
    if use_memory:
        import memory_context as MC
        resp["hcma_facts"] = MC.facts_payload(facts)
        if tier is not None:
            resp["hcma_tier"] = tier
        if egress_info is not None:
            resp["hcma_egress"] = egress_info
        # P1.1: make the alias miss noisy (legacy surface without edge), for health/telemetry.
        if alias_legacy_unresolved:
            resp["hcma_alias_unresolved"] = alias_legacy_unresolved
        # Entity block resolved via alias (hop 2, fable_propiedad_llm_fable.md opinion): exposes the
        # injected evidence (entidad/complete) for transparency/audit.
        if entity_alias is not None:
            resp["hcma_alias"] = entity_alias
        # Advisory response cache (P0, Fable opinion): return the candidate so app._chat ENQUEUES it
        # (write outside the gateway, via monitor op `escribir_respuesta`).
        if user and not skill_inyectado and not mcp_grounded:
            import hcma_respcache as RC
            ok_cache, _reason = RC.eligible(body, resp, q)
            if ok_cache:
                resp["cache_candidate"] = RC.candidate(user, q, facts, provider, model, resp)
    return resp


def _looks_like_letter_count(query):
    """Heurística barata: ¿el pedido pide CONTAR letras/caracteres de una palabra? (determinista,
    sin LLM: el LLM alucina el conteo de letras, p.ej. 'strawberry' → 2 en vez de 3).

    Solo filtramos el verbo de conteo: el resolver falla cerrado con 'no_extraible', así que no
    exijas 'letra'/'letter' acá ('¿cuántas r hay en strawberry?' no los trae y caía al LLM)."""
    q = (query or "").lower()
    return ("cuántas" in q or "cuantas" in q or "cuántos" in q or "cuantos" in q
            or "how many" in q or "count" in q or "contar" in q)


def resolve_letter_count(query):
    """Contador DETERMINISTA de letras (sin LLM, sin alucinación).

    '¿Cuántas letras 'r' hay en 'strawberry'?' → n=3. Soporta también 'how many r's in strawberry'.
    Devuelve {ok, n, letra, palabra, texto} o {ok:False, razon} (fail-closed: si no extrae, cae a advisory)."""
    import re as _re
    q = query or ""
    letra = None
    word = None
    # forma con comillas: la letra (1 char) y la palabra (>=2 chars)
    for tok in _re.findall(r"['\"\u201c\u201d]([^'\"\u201c\u201d]+?)['\"\u201c\u201d]", q):
        t = tok.strip()
        if not t:
            continue
        if letra is None and len(t) == 1 and t.isalpha():
            letra = t.lower()
        elif word is None and len(t) >= 2 and t.isalpha():
            word = t
    # forma sin comillas: "how many r's in strawberry" / "cuántas r hay en strawberry"
    if letra is None or word is None:
        m = _re.search(
            r"(?:how\s+many|cu[aá]nt[oa]s?|count\s+the|contar)\s+['\"]?([a-záéíóúñ])['\"]?(?:'s)?\s+"
            r"(?:are\s+(?:there\s+)?|hay\s+|en\s+|in\s+|letters?\s+in\s+|letras?\s+(?:hay\s+)?en\s+)+['\"]?([a-záéíóúñ]{2,})['\"]?",
            q, _re.IGNORECASE)
        if m:
            letra = letra or m.group(1).lower()
            word = word or m.group(2)
    # "cuántas r tiene strawberry" / "how many r has strawberry"
    if letra is None or word is None:
        m2 = _re.search(
            r"(?:cu[aá]nt[oa]s?|how\s+many)\s+['\"]?([a-záéíóúñ])['\"]?(?:'s)?\s+"
            r"(?:tiene\s+|tienen\s+|has\s+)+['\"]?([a-záéíóúñ]{2,})['\"]?",
            q, _re.IGNORECASE)
        if m2:
            letra = letra or m2.group(1).lower()
            word = word or m2.group(2)
    if letra is None or word is None:
        return {"ok": False, "razon": "no_extraible"}
    n = word.lower().count(letra)
    en = bool(_re.search(r"how\s+many|count\s+the", q, _re.IGNORECASE))
    if en:
        text = f"The word '{word}' has {n} '{letra}' letter{'s' if n != 1 else ''}."
    else:
        text = f"The word '{word}' has {n} '{letra}' letter{'s' if n != 1 else ''}."
    return {"ok": True, "n": n, "letra": letra, "palabra": word, "texto": text}


# ── Verificación híbrida (paper 1: "SLM propone + script determinista valida") ──────────────
# Tras el forward del LLM, verificadores NO-LLM chequean la respuesta contra una ground truth
# determinista (conteo, cálculo, skill, memoria, herramienta, web). 'ok' => llm_verificado_mec;
# 'fallo' => reintento con feedback (SIN el valor esperado); agotado => NO se entrega la candidata.

VERIFICADORES = []


def _register_verifier(fn):
    VERIFICADORES.append(fn)
    return fn


def _count_verifier(q, content):
    """Verifica si el content contradice el conteo determinista de letras (si aplica).

    Es una red de seguridad para el caso en que la heurística pre-LLM no cortocircuitó (falso
    negativo), pero el resolver SÍ puede extraer y computar la cuenta correcta."""
    try:
        cnt = resolve_letter_count(q)
    except Exception:
        return None
    if not cnt.get("ok"):
        return None
    numeros = [int(x) for x in re.findall(r"\b\d+\b", content or "")]
    if not numeros:
        return None  # no menciona número: no hay contradicción verificable
    if cnt["n"] not in numeros:
        return "fallo"
    return "ok"


_register_verifier(_count_verifier)


def _verify_response(q, content):
    """Corre TODOS los verificadores no-LLM. Devuelve 'ok' | 'fallo' | None."""
    result = None
    for fn in VERIFICADORES:
        try:
            r = fn(q, content)
        except Exception:
            r = None
        if r == "fallo":
            return "fallo"
        if r == "ok":
            result = "ok"
    return result


def _forward_llm(base, key, provider, body, model):
    """Forward del LLM (sin verificación)."""
    if _is_google(base, provider):
        return _from_google(_forward_google(base, key, body), model)
    if _is_anthropic(base, provider):
        return _from_anthropic(_forward_anthropic(base, key, body), model)
    return _from_openai(_forward_openai(base, key, body), model)


def _llm_with_verification(base, key, provider, body, model, q, n_max=2):
    """Forward + verificación con reintentos. Devuelve (resp, veredicto, intentos).

    veredicto: 'ok' (verificado mec), 'fallo' (agotado sin verificar), None (sin verificador aplicable)."""
    intentos = 0
    messages = list(body.get("messages") or [])
    while True:
        _body = dict(body)
        _body["messages"] = messages
        resp = _forward_llm(base, key, provider, _body, model)
        intentos += 1
        content = ((resp.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
        veredicto = _verify_response(q, content)
        if veredicto != "fallo":
            return resp, veredicto, intentos
        if intentos >= n_max:
            return resp, "fallo", intentos
        # feedback pasa/falla SIN el valor esperado (no se filtra el "3")
        messages = messages + [{"role": "user", "content":
                                "Your previous response did not pass deterministic verification. Review it and respond again."}]


_CALCULATION_HINTS = ("calcula", "calcular", "cuanto", "cuánto", "distancia", "energia", "energía",
                   "velocidad", "choque", "encuentro", "pesa", "peso", "masa", "tiempo", "fuerza",
                   "km/h", "m/s", "kg", "joule", "watt", "volt", "amper", "potencia", "impacto",
                   "aceleracion", "aceleración", "volumen", "area", "área", "perimetro", "perímetro")

_ARIT_VERBOS = ("mas", "más", "menos", "suma", "sumar", "sumado", "sumale",
                "resta", "restar", "restado", "restale",
                "multiplica", "multiplicar", "multiplicado",
                "divide", "dividir", "dividido", "elevado", "elevar")

# Números escritos con palabras (ES/EN): el descomponedor LLM los entiende ("veintiuno" = 21), pero
# la heurística exigía un dígito literal. Cubre los comunes; otros idiomas los resuelve el LLM.
_NUMBER_WORDS = {
    # ES
    "cero": 0, "uno": 1, "una": 1, "dos": 2, "tres": 3, "cuatro": 4, "cinco": 5,
    "seis": 6, "siete": 7, "ocho": 8, "nueve": 9, "diez": 10, "once": 11, "doce": 12,
    "trece": 13, "catorce": 14, "quince": 15, "dieciseis": 16, "dieciséis": 16,
    "diecisiete": 17, "dieciocho": 18, "diecinueve": 19, "veinte": 20,
    "veintiuno": 21, "veintiun": 21, "veintidos": 22, "veintidós": 22,
    "veintitres": 23, "veintitrés": 23, "veinticuatro": 24, "veinticinco": 25,
    "veintiseis": 26, "veintiséis": 26, "veintisiete": 27, "veintiocho": 28,
    "veintinueve": 29, "treinta": 30, "cuarenta": 40, "cincuenta": 50, "sesenta": 60,
    "setenta": 70, "ochenta": 80, "noventa": 90, "cien": 100, "ciento": 100,
    "doscientos": 200, "trescientos": 300, "cuatrocientos": 400, "quinientos": 500,
    "seiscientos": 600, "setecientos": 700, "ochocientos": 800, "novecientos": 900,
    "mil": 1000, "millon": 1000000, "millón": 1000000,
    # EN
    "zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6,
    "seven": 7, "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12,
    "thirteen": 13, "fourteen": 14, "fifteen": 15, "sixteen": 16, "seventeen": 17,
    "eighteen": 18, "nineteen": 19, "twenty": 20, "thirty": 30, "forty": 40,
    "fifty": 50, "sixty": 60, "seventy": 70, "eighty": 80, "ninety": 90,
    "hundred": 100, "thousand": 1000, "million": 1000000, "billion": 1000000000,
}
_NUM_PALABRAS = _NUMBER_WORDS  # Historical alias.
_legacy_NUM_PALABRAS = _NUM_PALABRAS


def _has_number(q):
    """¿El texto lleva un número (dígito literal o palabra numérica ES/EN)? Cubre 'veintiuno', 'dos'…"""
    if re.search(r"\d", q):
        return True
    toks = set(re.findall(r"[a-záéíóúüñ]+", q))
    return any(t in _NUMBER_WORDS for t in toks)


def _number(text):
    """Parsea un número: dígito ('25', '3.5') o palabra numérica ES/EN ('cinco' -> 5, 'veinticinco' -> 25).

    Devuelve float o None. Multi-palabra ('veinte y cinco') -> None: lo resuelve el descomponedor."""
    s = (text or "").strip().lower().replace(",", ".")
    if not s:
        return None
    try:
        return float(s)
    except ValueError:
        pass
    return _NUMBER_WORDS.get(s)


def _looks_like_calculation(query):
    """Cheap heuristic: does the query look numeric? Avoids calling the decomposition LLM on every
    message. A false positive only costs one decomposer call (it answers `es_calculo=false`); a false
    negative drops the deterministic calculator, so we bias toward detecting arithmetic."""
    q = (query or "").lower()
    if not _has_number(q):
        return False
    if any(p in q for p in _CALCULATION_HINTS):
        return True
    # aritmética explícita: operador aritmético (sin '-' suelto: es guion en 'T-800' / 'anti-replay')
    if re.search(r"[+*/=×÷^]|\d\s*-\s*\d", q):
        return True
    # verbo aritmético + número ("menos 25", "mas 3", "sumado a veintiuno")
    if any(v in q for v in _ARIT_VERBOS):
        return True
    return False


def _looks_like_code(text):
    """Señales DETERMINISTAS de código (dictamen Fable, benchmark adversarial): word boundaries +
    contexto de llamada, SIN regla de llaves (que bloquea LaTeX/set/JSON = el caso de uso principal
    de la calculadora). Fail-safe: el falso positivo (fórmula que no se autocalcula) es seguro; el
    falso negativo (script que llega al descomponedor) es el peligro. El código ofuscado sin
    ninguna señal se acepta como limitación (no se persigue con keywords)."""
    t = text or ""
    tl = t.lstrip()
    if "```" in t or "~~~" in t or tl.startswith("#!"):
        return True
    # keywords con límite de palabra (evita 'excepto', 'CIF ', 'importante', 'Country:')
    if re.search(r"\b(def|class|import|return|self|async|await|yield|elif|except)\b", t, re.I):
        return True
    if re.search(r"\bfrom\s+\w+\s+import\b", t, re.I):
        return True
    # llamadas con '(' (acepta 'print (' y 'print(')
    if re.search(r"\b(print|range|len|exec|eval)\s*\(", t, re.I):
        return True
    # lambda como función (lambda x: / lambda:), no 'lambda = 500 nm'
    if re.search(r"\blambda\s*\w*\s*:", t, re.I):
        return True
    # control: if(/if: , for( , for x in , while(/while: , try: , else:
    if re.search(r"\bif\s*[:(]|\bfor\s*\(|\bfor\s+\w+\s+in\b|\bwhile\s*[:(]|\btry\s*:|\belse\s*:", t, re.I):
        return True
    # SQL
    if re.search(r"\b(select|update|insert|delete|drop|create|where)\b", t, re.I):
        return True
    # JS
    if re.search(r"=>|\b(const|let|var|function)\b|\.(log|map|filter|join|forEach)\s*\(", t, re.I):
        return True
    # Lisp
    if re.search(r"\((define|lambda|letrec|let)\b", t, re.I):
        return True
    return False


def _synthetic_response(model, content):
    """Locally built OpenAI-compatible response (without calling the provider)."""
    return {
        "id": "chatcmpl-hcma-" + uuid.uuid4().hex[:24],
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": content},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
    }


def _write_monitor(op):
    """Sends ONE op to the monitor (governance socket, single writer). Returns {ok, ...}."""
    import socket
    import monitor_ipc as IPC
    sock = os.environ.get("HCMA_MONITOR_SOCK", "/run/hcma/gobernanza.sock")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10.0)
    try:
        s.connect(sock)
    except OSError as e:
        return {"ok": False, "error": f"cannot connect to {sock}: {e}"}
    try:
        cli = IPC.MonitorClient(sock=s)
        return cli.request(op)
    finally:
        s.close()


def _soc_incident_op(model, regla, detalle=""):
    """Op `registrar_incidente` (vector=contaminacion) que el SOC emite al monitor.

    Puro (sin socket): devuelve el dict del op. `modo_escape` = la regla concreta del detector
    (`inyeccion_prompt`, `exfiltracion`, `secreto`, ...); `vector` = la superficie = "contaminacion",
    que es lo que `incident_signals` de safe-mode lee para degradar a DEGRADED. El `id` es único por
    detección (uuid), porque `incident_lifecycle.register` rechaza duplicados.
    """
    return {
        "tipo": "registrar_incidente",
        "id": "soc-%s" % uuid.uuid4().hex[:16],
        "modo_escape": regla or "contaminacion",
        "vector": "contaminacion",
        "evidencia": {"model": model, "regla": regla, "detalle": detalle},
    }


def _register_soc_incident(model, regla, detalle=""):
    """SOC -> MONITOR: emite el incidente `vector=contaminacion` por el canal de DETECCIÓN.

    El SOC es un detector del host (TCB), igual que `kernel_observer`: conecta al socket REGULAR
    (`/run/hcma/monitor.sock`) SIN saludo, de modo que el monitor lo asigna a `canal="watcher"` y
    acepta `registrar_incidente` (WATCHER_OPS). NO pasa por el socket de gobernanza: el humano
    revisa/parchea/rehabilita incidentes, no los crea (eso es de los detectores).

    Best-effort: si el socket no es alcanzable (monitor caído / el proceso no corre como TCB con
    acceso al socket), devuelve `{ok: False, ...}` y NO interrumpe la respuesta del LLM (la
    telemetría queda como fallback).
    """
    import monitor_ipc as IPC
    sock_path = os.environ.get("HCMA_SOC_WATCHER_SOCK", "/run/hcma/monitor.sock")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10.0)
    try:
        s.connect(sock_path)
    except OSError as e:
        return {"ok": False, "error": "cannot connect to %s: %s" % (sock_path, e)}
    try:
        cli = IPC.MonitorClient(sock=s)
        return cli.request(_soc_incident_op(model, regla, detalle=detalle))
    except Exception as e:  # FrameError/OSError: nunca romper la respuesta del LLM
        return {"ok": False, "error": str(e)}
    finally:
        try:
            s.close()
        except Exception:
            pass


_CALC_SYS = (
    "Sos un descomponedor de problemas de cálculo a JSON. Devolvé EXCLUSIVAMENTE un JSON "
    "(sin markdown) con esta forma:\n"
    '{"es_calculo": true|false, "inputs": {"nombre": valor_numérico, ...}, '
    '"formulas": [{"name": "...", "expr": "expresión", "unit": "..."}]}\n\n'
    "Reglas:\n"
    "1. Convertí TODO a unidades SI (km/h→m/s, km→m, g→kg, cm→m, minutos→s) y poné el valor "
    "ya convertido en `inputs`.\n"
    "2. `expr` usa SOLO: números, + - * / **, paréntesis, y nombres de `inputs` o de fórmulas "
    "anteriores. NADA de funciones (sin sqrt/pow/sin), sin comas, sin unidades dentro de la expr.\n"
    "3. Ordená las fórmulas para que cada una use solo lo ya definido.\n"
    "4. Si la consulta NO es un problema de cálculo, devolvé exactamente {\"es_calculo\": false}.\n"
    "5. Redondeá los inputs a 4 decimales.\n"
    "6. Si el resultado es adimensional (sin unidad), `unit` es la cadena vacía \"\" (nunca un número como 1, ni 'adimensional' ni '-')."
)


def _decompose_calculation(query, model):
    """LLM decomposes the query into a spec {es_calculo, inputs, formulas}. Returns dict or None.

    Provider-agnostic: Google (generateContent), Anthropic (messages) and OpenAI-compatible. The
    EXECUTION (AST calculator) is deterministic and does not depend on the provider."""
    base, key, provider = _conn()
    body = {"model": model, "temperature": 0.0,
            "messages": [{"role": "system", "content": _CALC_SYS},
                         {"role": "user", "content": query}]}
    try:
        if _is_google(base, provider):
            resp = _from_google(_forward_google(base, key, body), model)
        elif _is_anthropic(base, provider):
            resp = _from_anthropic(_forward_anthropic(base, key, body), model)
        else:
            resp = _from_openai(_forward_openai(base, key, body), model)
        text = (resp.get("choices") or [{}])[0].get("message", {}).get("content") or ""
    except GatewayError:
        return None
    return _parse_json_loose(text)


def _parse_json_loose(text):
    if not isinstance(text, str):
        return None
    t = re.sub(r"```(?:json)?", "", text)
    s, e = t.find("{"), t.rfind("}")
    if s == -1 or e <= s:
        return None
    try:
        return json.loads(t[s:e + 1])
    except Exception:
        return None


_LAST_CALCULATION = {}   # user -> {"value": float, "name": str} (last deterministic result)

_CONT_OPS = {
    "mas": "+", "más": "+", "menos": "-", "por": "*", "entre": "/",
    "sumale": "+", "súmale": "+", "sumar": "+",
    "restale": "-", "réstale": "-", "restar": "-",
    "+": "+", "-": "-", "*": "*", "/": "/",
}


def _calculation_continuation(query):
    """Detects a query that CONTINUES the previous calculation ('minus 25?', '+ 3', 'add five').

    Devuelve (simbolo_operador, numero) o None. Acepta número en dígito o palabra ES/EN; exige un
    operador al inicio y UN solo número, así '20 mas 7' o 'menos mal' NO se tratan como continuación."""
    q = (query or "").strip().rstrip("?").strip().lower()
    m = re.match(r"^([a-záéíóúñ]+|[+\-*/])\s*(.*)$", q)
    if not m:
        return None
    op = m.group(1)
    num = _number(m.group(2).strip())
    if num is None:
        return None
    sym = _CONT_OPS.get(op)
    return (sym, num) if sym else None

_ANAFORA_RE = re.compile(
    r"\b(eso mismo|ese resultado|ese valor|ese numero|ese número|el resultado|"
    r"el valor|el numero|el número|lo anterior|el anterior|el de antes|eso)\b",
    re.IGNORECASE)


def _resolve_anaphora(query, previous_value):
    """Substitutes the reference to the previous result ('that', 'the result', ...) with its numeric
    value, so the decomposer continues the previous calculation.

    "y eso sumado a veintiuno menos dos?" -> "y -2 sumado a veintiuno menos dos?"."""
    return _ANAFORA_RE.sub(f"{previous_value:.4g}", query or "")


import functools as _user_compat_functools


def _accept_legacy_user_keyword(function):
    """Keep accepting the historical usuario keyword at the Python boundary."""
    @_user_compat_functools.wraps(function)
    def wrapper(*args, **kwargs):
        if "usuario" in kwargs:
            if "user" in kwargs:
                raise TypeError(f"{function.__name__} received both usuario and user")
            kwargs["user"] = kwargs.pop("usuario")
        return function(*args, **kwargs)
    return wrapper


@_accept_legacy_user_keyword
def resolve_calculation(query, model, user="", alcance="privado"):
    """DETERMINISTIC calculation router. Returns {ok, texto, hechos} or {ok:False, razon}.

    The LLM ONLY decomposes (inputs + formulas); EXECUTION is deterministic (calculator.compute_in_subprocess, safe
    AST evaluator) and the inputs/results are persisted as verified facts with lineage (source
    calculator, derived_from → inputs). It remains auditable.

    Alcance (dictamen Fable #6): `privado` (default) antepone `u:<dueño>:` a inputs y resultados."""
    import calculator as CALC
    import sqlite_memory as SM
    if _looks_like_code(query):
        return {"ok": False, "razon": "parece_codigo"}
    prev = _LAST_CALCULATION.get(user) if user else None
    cont = _calculation_continuation(query)
    if cont:
        if prev:
            spec = {"inputs": {"previo": prev["value"]},
                    "formulas": [{"name": "resultado",
                                  "expr": f"previo {cont[0]} {cont[1]}", "unit": ""}]}
        else:
            # "menos 25?" sin resultado previo es ambiguo: no se descompone como "-25".
            return {"ok": False, "razon": "no_es_calculo"}
    else:
        # natural anaphora ("that added to 21 minus 2"): substitute the reference with the previous
        # value and let the LLM decomposer build the full expression.
        q2 = _resolve_anaphora(query, prev["value"]) if prev else query
        spec = _decompose_calculation(q2, model)
        if not isinstance(spec, dict) or not spec.get("es_calculo"):
            return {"ok": False, "razon": "no_es_calculo"}
    formulas = spec.get("formulas") or []
    if not formulas:
        return {"ok": False, "razon": "sin_formulas"}
    try:
        results = CALC.compute_in_subprocess({"inputs": spec.get("inputs") or {}, "formulas": formulas})
    except CALC.CalcError as e:
        return {"ok": False, "razon": f"calculation error: {e}"}

    if alcance not in ("privado", "publico"):
        alcance = "privado"
    pref = "calc:" + hashlib.sha256(query.encode("utf-8")).hexdigest()[:8]

    def _k(sufijo):
        k = f"{pref}:{sufijo}"
        if alcance == "privado" and user:
            k = SM.private_key(user, k)
        return k

    versions = {}
    for k, v in (spec.get("inputs") or {}).items():
        kk = _k("in:" + k)
        r = _write_monitor({"tipo": "escribir_hecho", "key": f"{pref}:in:{k}", "value": v, "unit": "",
                            "usuario": user, "alcance": alcance})
        if not r.get("ok"):
            return {"ok": False, "razon": r.get("detalle") or r.get("error") or "write failed"}
        versions[kk] = r.get("version")
    facts = []
    for res in results:
        kk = _k(res['name'])
        r = _write_monitor({"tipo": "escribir_calculo", "key": f"{pref}:{res['name']}",
                            "value": res["value"], "unit": res["unit"],
                            "usuario": user, "alcance": alcance,
                            "derived_from": dict(versions)})
        if not r.get("ok"):
            return {"ok": False, "razon": r.get("detalle") or r.get("error") or "write failed"}
        facts.append({"key": kk, "value": res["value"],
                       "unit": res["unit"], "fuente": "calculator",
                       "version": r.get("version")})
    lines = ["Deterministic calculation (calculator source):"]
    for res in results:
        linea = f"- {res['name']} = {res['value']:.4g}"
        if res["unit"]:
            linea += f" {res['unit']}"
        lines.append(linea)
    if user and results:
        _LAST_CALCULATION[user] = {"value": results[-1]["value"],
                                    "name": results[-1]["name"]}
    return {"ok": True, "texto": "\n".join(lines), "hechos": facts,
            "formulas": results}


def execute_skill(skill_id, spec, memory=None):
    """Executes a DECLARATIVE skill deterministically (P0-C). PURE function: does not write the monitor.

    spec = {inputs: {name: {key: <hecho>} | {valor: <literal>} | <literal>},
            formulas: [{name, expr, unit}]}

    Input binding: first VERIFIED facts by key (memory), then literals. The LLM NEVER calculates or
    invents inputs. If an input is missing, returns {ok:False, falta:[...]} to ask the user for it.
    Result verified only if ALL inputs are verified (tier is inherited).

    Returns {ok, texto, resultados, tier, faltan} or {ok:False, falta|razon}."""
    import calculator as CALC
    inputs = {}
    missing = []
    all_verified = True
    for name, src in (spec.get("inputs") or {}).items():
        if isinstance(src, dict) and "key" in src:
            k = src["key"]
            if isinstance(k, str) and k.startswith("u:"):
                # PRIVACIDAD (dictamen Fable #7): el binding es una key literal del spec; no lleva
                # usuario. Leer `u:<dueño>:*` acá expondría un privado ajeno vía memoria.current.
                return {"ok": False, "razon": f"input '{name}': private key not allowed in binding"}
            f = memory.current(k) if memory is not None else None
            if f is None:
                missing.append({"name": name, "key": k})
                continue
            inputs[name] = f["value"]
            if not f.get("verified"):
                all_verified = False
        elif isinstance(src, dict) and "valor" in src:
            inputs[name] = src["valor"]
            all_verified = False
        else:
            inputs[name] = src
            all_verified = False
    if missing:
        return {"ok": False, "falta": missing, "razon": "verified inputs are missing"}
    formulas = spec.get("formulas") or []
    if not formulas:
        return {"ok": False, "razon": "specification has no formulas"}
    try:
        results = CALC.compute_in_subprocess({"inputs": inputs, "formulas": formulas})
    except CALC.CalcError as e:
        return {"ok": False, "razon": f"calculation error: {e}"}
    lines = [f"Skill {skill_id} (deterministic):"]
    for res in results:
        line = f"- {res['name']} = {res['value']:.4g}"
        if res["unit"]:
            line += f" {res['unit']}"
        lines.append(line)
    return {"ok": True, "texto": "\n".join(lines), "resultados": results,
            "tier": "verified" if all_verified else "claimed"}


def list_models():
    c = llm_config.load()
    models = []
    if c.get("model"):
        models.append(c["model"])
    data = [{"id": m, "object": "model", "created": int(time.time()),
             "owned_by": c.get("provider") or "openrouter"} for m in models]
    return {"object": "list", "data": data}


def modality_type(modality):
    """Classifies the modality (OpenRouter's architecture.modality) into a stable type.

    Typical format: 'text->text', 'text+image->text' (vision), 'text->image' (generation),
    'audio->text' (STT), 'text->audio' (TTS), 'text+image+video->text' (multimodal), etc.
    Returns one of: text, image_in, image_out, audio_in, audio_out, video, multimodal."""
    m = (modality or "").strip().lower()
    if not m:
        return "text"
    inp, _, out = m.partition("->")
    ins = {p.strip() for p in inp.split("+") if p.strip()}
    outs = {p.strip() for p in out.split("+") if p.strip()} if out else set()
    nin = ins - {"text"}
    nout = outs - {"text"}
    # generation: non-textual output wins (text -> image / audio / video)
    if "image" in nout:
        return "image_out"
    if "audio" in nout:
        return "audio_out"
    if "video" in nout:
        return "video"
    if nout:
        return "multimodal"
    # perception: non-textual input -> text
    if not nin:
        return "text"
    if len(nin) > 1:
        return "multimodal"
    (only,) = nin
    return {"image": "image_in", "audio": "audio_in", "video": "video"}.get(only, "multimodal")


def _is_free(model):
    p = model.get("pricing") or {}
    try:
        return float(p.get("prompt", 0)) == 0.0 and float(p.get("completion", 0)) == 0.0
    except (TypeError, ValueError):
        return False


def _list_models(base, key, provider, free_only=False, type=None):
    """Lists the provider's catalog. Google uses `?key=` and its own format; the rest are
    OpenAI-compatible (Bearer). `free_only` only filters on OpenRouter (the only one with pricing=0)."""
    base = (base or "").rstrip("/")
    if not _ssrf_target_allowed(base, resolve=(egress_mode() == "direct" or _provider_is_local(base))):
        raise GatewayError("base_url is not allowed or is unsafe (only public HTTPS or local HTTP)", status=400)
    if _is_google(base, provider):
        url = base + "/models?key=" + urllib.parse.quote(key, safe="")
        data = _get_json(url, {}, base)
        gmodels = data.get("models", []) if isinstance(data, dict) else []
        out = []
        for m in gmodels:
            name = m.get("name") or ""
            mid = name.split("/", 1)[1] if name.startswith("models/") else name
            out.append({"id": mid, "name": m.get("displayName") or mid,
                        "modality": "", "type": "text", "free": False})
        if type:
            out = [m for m in out if m["type"] == type]
        out.sort(key=lambda x: x["id"])
        return out

    # OpenAI-compatible (OpenRouter, Groq, OpenAI, DeepSeek, Kimi, Ollama, llama.cpp…)
    headers = {"Authorization": "Bearer " + key}
    if "openrouter.ai" in base:
        headers["HTTP-Referer"] = "https://osf.io/vqx95"
        headers["X-Title"] = "HCMA gateway"
    url = base + "/models"
    data = _get_json(url, headers, base)
    models = data.get("data", []) if isinstance(data, dict) else []
    if free_only and "openrouter.ai" in base:
        models = [m for m in models if _is_free(m)]
    out = []
    for m in models:
        arch = m.get("architecture") or {}
        mod = arch.get("modality") or ""
        out.append({"id": m.get("id"), "name": m.get("name") or m.get("id"),
                    "modality": mod, "type": modality_type(mod), "free": _is_free(m)})
    if type:
        out = [m for m in out if m["type"] == type]
    out.sort(key=lambda x: x["id"])
    return out


def fetch_models(free_only=True, type=None, provider=None, base_url=None, api_key=None):
    """Lists the provider's catalog. If free_only, filters those with pricing=0 (OpenRouter only).

    Accepts FORM overrides (provider/base_url/api_key). The key is resolved with `conn_for` (anti-leak:
    only reuses the saved one if the origin matches)."""
    base, key, provider = conn_for(provider, base_url, api_key)
    if not key:
        raise GatewayError("LLM is not configured (API key missing from the panel)", status=400)
    return _list_models(base, key, provider, free_only=free_only, type=type)


def test_models(base, key, provider):
    """For 'test connection': returns (n_modelos, error)."""
    try:
        return len(_list_models(base, key, provider, free_only=False)), None
    except GatewayError as e:
        return 0, e.message


def _plain_value(v):
    if isinstance(v, (dict, list)):
        return json.dumps(v, ensure_ascii=False)
    return "" if v is None else str(v)


def _parse_facts_json(text):
    """Parses the fact extractor output (a JSON list). Robust to markdown/noise."""
    if not isinstance(text, str):
        return []
    m = re.search(r"\[[\s\S]*\]", text)
    if not m:
        return []
    try:
        data = json.loads(m.group(0))
    except (ValueError, RecursionError):
        return []
    if not isinstance(data, list):
        return []
    out = []
    for item in data:
        if not isinstance(item, dict):
            continue
        k = item.get("key")
        v = item.get("value")
        if not isinstance(k, str) or not k.strip() or v is None:
            continue
        unit = item.get("unit")
        out.append({"key": k.strip(), "value": _plain_value(v),
                    "unit": "" if unit is None else str(unit).strip()})
    return out


def extract_facts(messages):
    """Extracts facts declared by the user (best effort, without memory) as [{key,value,unit}].

    Used to PERSIST into HCMA memory what a human tells in the chat, so another model/session can
    retrieve it. If the model does not return valid JSON, returns [] without failing."""
    if not messages:
        return []
    # Only the USER's turns: never extract from what the assistant, the system nor injected context
    # said (prevents the model's self-description from being saved as a user fact).
    user_msgs = [{"role": "user", "content": (m or {}).get("content", "")}
                 for m in messages if (m or {}).get("role") == "user"]
    if not user_msgs:
        return []
    sys_msg = {"role": "system", "content": (
        "Extraé los hechos que el USUARIO afirma (sobre sí mismo, su entorno o el mundo) "
        "como una lista JSON de objetos con claves: \"key\" (nombre corto en minúsculas, "
        "usá ':' para categorías, ej. \"perro:color\"), \"value\" (texto simple) y "
        "\"unit\" (opcional, vacío si no aplica). Reglas estrictas:\n"
        "1) Solo hechos declarados explícitamente por el usuario.\n"
        "2) Ignorá preguntas puras, saludos, pedidos e instrucciones; PERO si dentro de una "
        "pregunta el usuario AFIRMA un hecho (ej. \"¿por qué no sabés que mi guiya es mi perra?\" "
        "→ hecho: guiya = apodo de mi perra), extraé ese hecho igual.\n"
        "3) Si el usuario NIEGA, duda o presupone algo (ej. \"¿por qué dijiste que mi guiya es mi "
        "gata?\"), NO lo extraigas: negación/presuposición no es afirmación.\n"
        "4) Respondé EXCLUSIVAMENTE con el JSON, sin markdown ni texto extra.\n"
        "5) Si no hay hechos, respondé exactamente: []")}
    try:
        cfg = llm_config.load()
        resp = chat_completions({"model": cfg.get("model") or "",
                                  "messages": [sys_msg] + user_msgs,
                                  "hcma_memory": False})
        content = (resp.get("choices") or [{}])[0].get("message", {}).get("content") or ""
    except Exception:
        return []
    return _parse_facts_json(content)


# Historical names remain available for existing integrations.
_parece_conteo_letras = _looks_like_letter_count
_legacy_parece_conteo_letras = _parece_conteo_letras
