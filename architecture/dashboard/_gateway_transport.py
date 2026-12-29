# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""LLM gateway SSRF/DNS-pinning HTTP transport, provider wire adapters, and model catalog.

Extracted from llm_gateway.py; dynamic hooks (`_ssrf_target_allowed`, `_opener`) resolve
through `_gw()` so test monkeypatches on `llm_gateway` remain 100% effective.
"""
import http.client
import ipaddress
import json
import os
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import egress_metrics as EM  # noqa: E402
import ip_global_v4 as IPG  # noqa: E402
import llm_config  # noqa: E402
import llm_egress_client as EC  # noqa: E402

_GW_MOD = None


def _bind_gateway(mod):
    global _GW_MOD
    _GW_MOD = mod


def _gw():
    return _GW_MOD or sys.modules.get("llm_gateway") or sys.modules[__name__]


class GatewayError(Exception):
    """Gateway error with HTTP status to return to the OpenAI-compatible client."""

    def __init__(self, message, status=502):
        super().__init__(message)
        self.status = status
        self.message = message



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
            if not _gw()._ssrf_target_allowed(url, resolve=False):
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
            if not _gw()._ssrf_target_allowed(url):
                raise _NetFail("bloqueado", "destination not allowed or unsafe", trace)
            req = urllib.request.Request(url, data=data or None, headers=headers or {}, method=method)
            _TL.stages = {}
            try:
                with _gw()._opener().open(req, timeout=timeout) as r:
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


def _cache_info(raw):
    """Extracts prompt-cache metrics from a raw provider response (or None).

    llama-server (llama.cpp): `timings.cache_n` (tokens servidos desde KV-cache). OpenAI/OpenRouter:
    `usage.prompt_tokens_details.cached_tokens`. Anthropic: `usage.cache_creation_input_tokens` /
    `usage.cache_read_input_tokens`. Se captura ANTES de la normalización (que descarta el `usage`
    crudo) para medir el impacto del prefijo estable (Tramo 2a).
    """
    if not isinstance(raw, dict):
        return None
    out = {}
    timings = raw.get("timings")
    if isinstance(timings, dict):
        for k in ("cache_n", "prompt_n"):
            if isinstance(timings.get(k), (int, float)):
                out[k] = timings[k]
    usage = raw.get("usage")
    if isinstance(usage, dict):
        ptd = usage.get("prompt_tokens_details")
        if isinstance(ptd, dict) and isinstance(ptd.get("cached_tokens"), (int, float)):
            out["cached_tokens"] = ptd["cached_tokens"]
        for k in ("cache_creation_input_tokens", "cache_read_input_tokens"):
            if isinstance(usage.get(k), (int, float)):
                out[k] = usage[k]
    return out or None


def _forward_openai(base, key, body):
    url = base + "/chat/completions"
    headers = {"Authorization": "Bearer " + key, "Content-Type": "application/json"}
    if "openrouter.ai" in base:
        headers["HTTP-Referer"] = "https://osf.io/vqx95"
        headers["X-Title"] = "HCMA gateway"
    # llama-server (llama.cpp): habilitá el reuso del prefijo de KV-cache (STABLE_HEAD + sort_facts)
    # en el chat principal (no solo en _decompose_calculation). El backend reporta `timings.cache_n`,
    # que _cache_info() expone como `hcma_prompt_cache`. Inofensivo para backends no-locales
    # (solo se agrega cuando el base es loopback/.local/.internal).
    if _provider_is_local(base):
        body = dict(body)
        body.setdefault("cache_prompt", True)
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
    out = {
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
    cache = _cache_info(raw)
    if cache:
        out["hcma_prompt_cache"] = cache
    return out


def _from_anthropic(raw, model):
    text = "".join(b.get("text", "") for b in raw.get("content", [])
                   if isinstance(b, dict) and b.get("type") == "text")
    u = raw.get("usage") or {}
    it = u.get("input_tokens", 0)
    ot = u.get("output_tokens", 0)
    out = {
        "id": raw.get("id") or ("chatcmpl-" + uuid.uuid4().hex[:24]),
        "object": "chat.completion",
        "created": int(time.time()),
        "model": raw.get("model") or model,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": text},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": it, "completion_tokens": ot, "total_tokens": it + ot},
    }
    cache = _cache_info(raw)
    if cache:
        out["hcma_prompt_cache"] = cache
    return out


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
    out = {
        "id": "chatcmpl-hcma-" + uuid.uuid4().hex[:24],
        "object": "chat.completion",
        "created": int(time.time()),
        "model": raw.get("model") or model,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": text},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": it, "completion_tokens": ot, "total_tokens": it + ot},
    }
    cache = _cache_info(raw)
    if cache:
        out["hcma_prompt_cache"] = cache
    return out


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
    if not _gw()._ssrf_target_allowed(base, resolve=(egress_mode() == "direct" or _provider_is_local(base))):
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

