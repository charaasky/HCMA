#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""mcp_egress_daemon.py — hcma-mcp-egress: egreso MCP gobernado (tools/call), daemon aparte.

POR QUÉ UN DAEMON APARTE (dictamen Fable 5.2, opción A): hcma-proxy solo admite GET/HEAD sin body y
devuelve un hash; hcma-llm-egress es del gateway LLM. MCP necesita POST + body (JSON-RPC) y devolver
el contenido, con otro allowlist (herramientas PINEADAS por hash_schema, no paths de proveedores).
Extender el proxy endurecido rompería sus invariantes. Acá: otro UID, otro socket, otra regla nft,
otro archivo root-owned (/etc/hcma/mcp.json), y se COMPARTE solo la validación de IP pública
(hcma_proxy._validar_ip_no_bloqueada).

Qué garantiza:
  1. tools/call SOLO para un server_id/tool PINEADO cuyo hash_schema coincide EXACTAMENTE con el
     digest del contrato {name, description, inputSchema}. Cualquier deriva de la descripción/schema
     => BLOQUEADO (la descripción es el vector de inyección de prompt).
  2. El daemon ARMA el JSON-RPC y los headers; el cliente solo aporta el intent canónico (args
     completas, sin resúmenes). La credencial se coloca por estilo (bearer/x-api-key/none), nunca en
     la URL; si hay key_file root-owned, esa gana sobre lo que diga la red.
  3. DNS exacto + todas las IPs públicas + conexión pinned a la IP validada (anti rebinding), TLS
     con verificación de cert + hostname. Sin redirects. Topes: args 256 KiB, respuesta 2 MiB,
     deadline total. Sin streaming (SSE se parsea como JSON-RPC no-streaming).
  4. Auditoría propia (JSONL) + ledger de ejecución externo (hash-chained): se registra server_id,
     tool, hash_schema, CLAVES de args (nunca los valores), sha256 de args/respuesta, status y
     tiempos. El ledger (tool_id='mcp') usa el hash_accion/nonce/época que aporta el monitor.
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

import mcp_egress_proto as P  # noqa: E402
import hcma_proxy as PX       # noqa: E402  (solo _validar_ip_no_bloqueada / ProxyError)
import canonical_intent as IC  # noqa: E402

VERSION = "1.0"
SOCKET_PATH = os.environ.get("HCMA_MCP_EGRESS_SOCK", "/run/hcma-mcp-egress/mcp.sock")
CONFIG_PATH = os.environ.get("HCMA_MCP_EGRESS_CONFIG", "/etc/hcma/mcp.json")
KEYS_DIR = os.environ.get("HCMA_MCP_KEYS_DIR", "/etc/hcma/mcp-keys")
AUDIT_PATH = os.environ.get("HCMA_MCP_EGRESS_AUDIT", "/var/lib/hcma-mcp-egress/audit.jsonl")
AUDIT_MAX_BYTES = 10 << 20
MAX_CONCURRENT = int(os.environ.get("HCMA_MCP_EGRESS_MAX_CONC", "8"))
TIMEOUT_S = float(os.environ.get("HCMA_MCP_EGRESS_TIMEOUT", "60"))

_RE_SERVER = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")      # = _MCP_ID_RE
_RE_TOOL = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")      # = _MCP_TOOL_RE
_RE_HASH = re.compile(r"^sha256:[0-9a-f]{64}$")             # = _MCP_HASH_RE
_RE_HOST = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")
_RE_PATH = re.compile(r"^/[A-Za-z0-9._~/:-]{0,200}$")
_AUTH_STYLES = ("none", "bearer", "x-api-key")


class Bloqueado(Exception):
    """Request rechazado por política (nunca llega a la red)."""


class Upstream(Exception):
    def __init__(self, stage, msg):
        super().__init__(msg)
        self.stage = stage


# ── config (root-owned) ──────────────────────────────────────────────────────
def _compilar_config(raw):
    """Valida /etc/hcma/mcp.json. Lanza ValueError si es inválida (fail-closed)."""
    if not isinstance(raw, dict):
        raise ValueError("config: debe ser objeto")
    servers, tools = raw.get("servers"), raw.get("tools")
    recetas = raw.get("recetas", {})
    if not isinstance(servers, dict):
        raise ValueError("config: 'servers' requerido (mapa server_id -> red; puede ser {} = sin servers aún)")
    if not isinstance(tools, dict):
        raise ValueError("config: 'tools' requerido (mapa server_id -> tool pineada)")
    if not isinstance(recetas, dict):
        raise ValueError("config: 'recetas' debe ser objeto (mapa server_id -> receta pineada)")

    out_servers = {}
    for sid, cfg in servers.items():
        if not isinstance(sid, str) or not _RE_SERVER.match(sid):
            raise ValueError("config: server_id inválido %r" % sid)
        if not isinstance(cfg, dict):
            raise ValueError("config[%s]: debe ser objeto" % sid)
        extra = set(cfg) - {"host", "port", "path", "auth", "key_file"}
        if extra:
            raise ValueError("config[%s]: campos desconocidos %s" % (sid, sorted(extra)))
        host = cfg.get("host")
        if not isinstance(host, str) or not _RE_HOST.match(host):
            raise ValueError("config[%s]: host inválido" % sid)
        port = cfg.get("port", 443)
        if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
            raise ValueError("config[%s]: port inválido" % sid)
        path = cfg.get("path", "/")
        if not isinstance(path, str) or not _RE_PATH.match(path):
            raise ValueError("config[%s]: path inválido" % sid)
        auth = cfg.get("auth", "none")
        if auth not in _AUTH_STYLES:
            raise ValueError("config[%s]: auth debe ser %s" % (sid, _AUTH_STYLES))
        key_file = cfg.get("key_file")
        if key_file is not None and (not isinstance(key_file, str) or not key_file):
            raise ValueError("config[%s]: key_file inválido" % sid)
        out_servers[sid] = {"host": host.lower(), "port": port, "path": path,
                            "auth": auth, "key_file": key_file}

    out_tools = {}
    for sid, tmap in tools.items():
        if sid not in out_servers:
            raise ValueError("config: tools[%s] sin server correspondiente" % sid)
        if not isinstance(tmap, dict):
            raise ValueError("tools[%s]: debe ser objeto" % sid)
        out_tools[sid] = {}
        for tool, ts in tmap.items():
            if not isinstance(tool, str) or not _RE_TOOL.match(tool):
                raise ValueError("tools[%s]: tool inválida %r" % (sid, tool))
            if not isinstance(ts, dict):
                raise ValueError("tools[%s][%s]: debe ser objeto" % (sid, tool))
            hs = ts.get("hash_schema")
            if not isinstance(hs, str) or not _RE_HASH.match(hs):
                raise ValueError("tools[%s][%s]: hash_schema inválido" % (sid, tool))
            input_schema = ts.get("input_schema")
            if not isinstance(input_schema, dict):
                raise ValueError("tools[%s][%s]: input_schema debe ser dict" % (sid, tool))
            out_tools[sid][tool] = {
                "hash_schema": hs,
                "input_schema": input_schema,
                "descripcion": ts.get("descripcion", "") or "",
                "riesgo": ts.get("riesgo", 1),
            }
    out_recetas = {}
    for sid, rmap in recetas.items():
        if sid not in out_servers:
            raise ValueError("config: recetas[%s] sin server correspondiente" % sid)
        if not isinstance(rmap, dict):
            raise ValueError("recetas[%s]: debe ser objeto" % sid)
        out_recetas[sid] = {}
        for tool, rs in rmap.items():
            if not isinstance(tool, str) or not _RE_TOOL.match(tool):
                raise ValueError("recetas[%s]: tool inválida %r" % (sid, tool))
            if not isinstance(rs, dict):
                raise ValueError("recetas[%s][%s]: debe ser objeto" % (sid, tool))
            hs = rs.get("hash_schema")
            if not isinstance(hs, str) or not _RE_HASH.match(hs):
                raise ValueError("recetas[%s][%s]: hash_schema inválido" % (sid, tool))
            args = rs.get("args")
            if not isinstance(args, dict):
                raise ValueError("recetas[%s][%s]: args debe ser dict" % (sid, tool))
            out_recetas[sid][tool] = {
                "hash_schema": hs,
                "args": args,
                "input_schema": rs.get("input_schema") if isinstance(rs.get("input_schema"), dict) else {},
                "output_schema": rs.get("output_schema") if isinstance(rs.get("output_schema"), dict) else {},
            }
    return {"servers": out_servers, "tools": out_tools, "recetas": out_recetas}


_CFG_CACHE = {"mtime": None, "cfg": None}
_CFG_LOCK = threading.Lock()


def cargar_config(path=None):
    path = path or CONFIG_PATH
    with _CFG_LOCK:
        try:
            mt = os.stat(path).st_mtime
        except OSError:
            raise ValueError("config MCP ausente: %s" % path)
        if _CFG_CACHE["cfg"] is not None and _CFG_CACHE["mtime"] == mt:
            return _CFG_CACHE["cfg"]
        try:
            with open(path, encoding="utf-8") as f:
                cfg = _compilar_config(json.load(f))
        except (ValueError, OSError) as e:
            raise ValueError("config MCP inválida (%s): %s" % (path, e))
        _CFG_CACHE.update(mtime=mt, cfg=cfg)
        return cfg


# ── red: DNS validado + IP pública + TLS ─────────────────────────────────────
def resolver_publico(host, port):
    try:
        infos = socket.getaddrinfo(host, port, family=socket.AF_INET, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise Upstream("dns", "DNS no resolvió %s: %s" % (host, e))
    ips = []
    for info in infos:
        ip = info[4][0]
        if ip not in ips:
            try:
                PX._validar_ip_no_bloqueada(ip)
            except PX.ProxyError as e:
                raise Bloqueado("destino no público: %s" % e)
            ips.append(ip)
    if not ips:
        raise Upstream("dns", "sin IPs para %s" % host)
    return ips


class _ConnPinned(http.client.HTTPSConnection):
    def __init__(self, host, port, ip, ctx, timeout):
        super().__init__(host, port, timeout=timeout, context=ctx)
        self._ip = ip

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def _credencial(server, keys_dir=None):
    keys_dir = keys_dir or KEYS_DIR
    kf = server.get("key_file")
    if kf:
        try:
            with open(kf, encoding="utf-8") as f:
                k = f.read().strip()
            if k:
                return k, "custodia"
        except OSError:
            raise Bloqueado("key_file de %s no legible" % server.get("host"))
    return None, None


def _post_jsonrpc(server, payload, session_id=None, resolver=None, ssl_context=None):
    """Un POST JSON-RPC. Devuelve (status, headers, body_bytes). Nunca sigue redirects."""
    resolver = resolver or resolver_publico
    ctx = ssl_context or ssl.create_default_context()
    host, port, path = server["host"], server["port"], server["path"]
    ips = resolver(host, port)
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"content-type": "application/json", "accept": "application/json, text/event-stream",
               "user-agent": "hcma-mcp-egress/" + VERSION, "connection": "close"}
    key, fuente = _credencial(server)
    if fuente == "custodia":
        if server["auth"] == "bearer":
            headers["authorization"] = "Bearer " + key
        elif server["auth"] == "x-api-key":
            headers["x-api-key"] = key
    if session_id:
        headers["mcp-session-id"] = session_id

    deadline = time.monotonic() + TIMEOUT_S
    conn = _ConnPinned(host, port, ips[0], ctx, TIMEOUT_S)
    try:
        conn.request("POST", path, body=body, headers=headers)
        resp = conn.getresponse()
        if 300 <= resp.status < 400:
            raise Upstream("redirect", "redirect no seguido (status %d)" % resp.status)
        chunks, total = [], 0
        while True:
            if time.monotonic() > deadline:
                raise Upstream("timeout", "deadline total excedido")
            dato = resp.read(65536)
            if not dato:
                break
            chunks.append(dato)
            total += len(dato)
            if total > P.MAX_RESP_BODY:
                raise Upstream("excede_tope", "respuesta excede %d bytes" % P.MAX_RESP_BODY)
        return resp.status, dict(resp.getheaders()), b"".join(chunks)
    except (Bloqueado, Upstream):
        raise
    except socket.timeout as e:
        raise Upstream("timeout", "timeout: %s" % e)
    except ssl.SSLError as e:
        raise Upstream("tls", "TLS: %s" % e)
    except socket.gaierror as e:
        raise Upstream("dns", "DNS: %s" % e)
    except (http.client.HTTPException, ValueError) as e:
        raise Upstream("protocolo", "%s: %s" % (type(e).__name__, e))
    except OSError as e:
        raise Upstream("io", "%s: %s" % (type(e).__name__, e))
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _parse_jsonrpc(body):
    """Extrae el primer mensaje JSON-RPC de un body (JSON o SSE). Devuelve dict o lanza Bloqueado."""
    text = body.decode("utf-8", "replace").strip()
    if not text:
        raise Bloqueado("respuesta vacía")
    # SSE (streamable HTTP): puede arrancar con 'event:' o 'data:'. Extraemos TODOS los 'data: {...}'
    # y nos quedamos con el primer mensaje JSON-RPC parseable (no-streaming: un solo evento).
    if "data:" in text.splitlines()[0] or any(l.strip().startswith("data:") for l in text.splitlines()):
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("data:"):
                data = line[5:].strip()
                if data and data != "[DONE]":
                    try:
                        return json.loads(data)
                    except ValueError:
                        continue
        raise Bloqueado("SSE sin mensaje JSON-RPC parseable")
    try:
        return json.loads(text)
    except ValueError as e:
        raise Bloqueado("respuesta no es JSON: %s" % e)


def _session_id(headers):
    for k, v in headers.items():
        if k.lower() == "mcp-session-id":
            return v
    return None


def _jsonrpc_result(msg):
    if isinstance(msg, dict) and msg.get("error"):
        return None, msg["error"]
    if isinstance(msg, dict) and "result" in msg:
        return msg["result"], None
    return None, "respuesta JSON-RPC sin result/error"


# ── auditoría + ledger ───────────────────────────────────────────────────────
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
    except Exception as e:
        print("[mcp-egress] AVISO: auditoría no escribible: %s" % e, file=sys.stderr, flush=True)


def _registrar_ledger(intent, nonce, epoca, hash_accion, tool_id="mcp"):
    import execution_ledger as LE
    if hash_accion is None:
        hash_accion = hashlib.sha256(IC.canon_intent(intent).encode("utf-8")).hexdigest()
    try:
        LE.registrar_si_configurado(tool_id, hash_accion, nonce, epoca)
    except OSError as e:
        print("[mcp-egress] AVISO: ledger de ejecución no escribible: %s" % e, file=sys.stderr, flush=True)


def _registrar_ledger_ingesta(nonce, epoca, hash_accion):
    """Ledger de una INGESTA (manifiesto): tool_id='mcp_ingesta', hash del manifiesto."""
    import execution_ledger as LE
    try:
        LE.registrar_si_configurado("mcp_ingesta", hash_accion or "", nonce, epoca)
    except OSError as e:
        print("[mcp-egress] AVISO: ledger de ingesta no escribible: %s" % e, file=sys.stderr, flush=True)


def _arg_keys(args):
    if not isinstance(args, dict):
        return []
    return sorted(str(k) for k in args.keys())


def _tools_call_once(server, tool, args, resolver=None, ssl_context=None):
    """initialize (capturar session) -> tools/call. Devuelve (status, body, result, err)."""
    st_i, hd_i, _b = _post_jsonrpc(server, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                            "params": {"protocolVersion": "2025-03-26",
                                                       "capabilities": {},
                                                       "clientInfo": {"name": "hcma-mcp", "version": VERSION}}},
                                   resolver=resolver, ssl_context=ssl_context)
    sess = _session_id(hd_i)
    st, hd, body = _post_jsonrpc(server, {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                          "params": {"name": tool, "arguments": args}},
                                 session_id=sess, resolver=resolver, ssl_context=ssl_context)
    msg = _parse_jsonrpc(body)
    result, err = _jsonrpc_result(msg)
    return st, body, result, err


# ── atender (nunca lanza) ────────────────────────────────────────────────────
def atender(meta, peer_uid=None, cfg=None, resolver=None, ssl_context=None,
            keys_dir=None, audit_path=None):
    t0 = time.monotonic()
    op = meta.get("op")
    rec = {"ts": round(time.time(), 3), "peer_uid": peer_uid, "op": op}
    try:
        if op == "ping":
            return ({"ok": True, "version": VERSION,
                     "servers": sorted(cfg["servers"]),
                     "tools": sum(len(t) for t in cfg["tools"].values()),
                     "recetas": sum(len(r) for r in cfg.get("recetas", {}).values())}, b"")

        if op == "tools/list":
            out = []
            for sid, tmap in cfg["tools"].items():
                for tool, ts in tmap.items():
                    out.append({"server_id": sid, "tool": tool,
                                "descripcion": ts["descripcion"],
                                "input_schema": ts["input_schema"],
                                "riesgo": ts["riesgo"]})
            return ({"ok": True, "tools": out}, b"")

        if op == "initialize":
            sid = meta.get("server_id")
            if not isinstance(sid, str) or sid not in cfg["servers"]:
                raise Bloqueado("server_id no pineado")
            server = cfg["servers"][sid]
            st, hd, body = _post_jsonrpc(server, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                                  "params": {"protocolVersion": "2025-03-26",
                                                             "capabilities": {},
                                                             "clientInfo": {"name": "hcma-mcp", "version": VERSION}}},
                                         resolver=resolver, ssl_context=ssl_context)
            msg = _parse_jsonrpc(body)
            result, err = _jsonrpc_result(msg)
            rec.update(status=st, ok=err is None, server_id=sid, n_in=len(body),
                       sha256_in=hashlib.sha256(body).hexdigest(), error=str(err)[:300] if err else None)
            _audit(rec, audit_path)
            return ({"ok": err is None, "status": st, "server_id": sid,
                     "result": result, "error": str(err)[:300] if err else None}, b"")

        if op == "tools/call":
            intent = meta.get("intent")
            if not isinstance(intent, dict):
                raise Bloqueado("tools/call requiere intent dict")
            intent = IC.validar_mcp(intent)
            sid, tool, hs, args = intent["server_id"], intent["tool"], intent["hash_schema"], intent["args"]
            rec.update(server_id=sid, tool=tool, hash_schema=hs,
                       arg_keys=_arg_keys(args), n_args=len(_arg_keys(args)))
            server = cfg["servers"].get(sid)
            if server is None:
                raise Bloqueado("server_id no pineado")
            pinned = cfg["tools"].get(sid, {}).get(tool)
            if pinned is None:
                raise Bloqueado("tool no pineada")
            # guard principal: deriva de la descripción/schema => hash distinto => bloqueado
            if hs != pinned["hash_schema"]:
                raise Bloqueado("deriva: hash_schema del intent difiere del pineado")
            # light input check (los 'required' del schema pineado deben estar presentes)
            req = (pinned["input_schema"] or {}).get("required")
            if isinstance(req, list):
                faltan = [r for r in req if r not in args]
                if faltan:
                    raise Bloqueado("faltan argumentos requeridos: %s" % sorted(faltan))

            # flujo: initialize (capturar session) -> tools/call
            st, body, result, err = _tools_call_once(server, tool, args, resolver=resolver, ssl_context=ssl_context)
            content = json.dumps(result, ensure_ascii=False).encode("utf-8") if result is not None else b""
            rec.update(status=st, ok=err is None, n_out=len(json.dumps(args).encode()),
                       sha256_args=hashlib.sha256(json.dumps(args, ensure_ascii=False, sort_keys=True).encode()).hexdigest(),
                       n_in=len(body), sha256_in=hashlib.sha256(body).hexdigest(),
                       error=str(err)[:300] if err else None,
                       total_ms=round((time.monotonic() - t0) * 1000, 1))
            _audit(rec, audit_path)
            if err is not None:
                return ({"ok": False, "stage": "upstream", "error": str(err)[:300]}, b"")
            # efecto REAL ejecutado => ledger externo (tool_id='mcp')
            _registrar_ledger(intent, meta.get("nonce"), meta.get("epoca"), meta.get("hash_accion"))
            return ({"ok": True, "status": st, "server_id": sid, "tool": tool,
                     "content_type": "application/json", "bytes_in": len(content),
                     "sha256_in": hashlib.sha256(content).hexdigest()}, content)

        if op == "ingest":
            recetas = meta.get("recetas")
            if not isinstance(recetas, list) or not recetas:
                raise Bloqueado("ingest requiere 'recetas' (lista no vacía)")
            resultados = []
            contenido = []
            for r in recetas:
                if not isinstance(r, dict):
                    raise Bloqueado("cada receta del manifiesto debe ser dict")
                sid, tool, hs, args = r.get("server_id"), r.get("tool"), r.get("hash_schema"), r.get("args")
                if not isinstance(sid, str) or not isinstance(tool, str) or not isinstance(hs, str) or not isinstance(args, dict):
                    raise Bloqueado("receta incompleta (server_id/tool/hash_schema/args)")
                server = cfg["servers"].get(sid)
                if server is None:
                    raise Bloqueado("server_id no pineado: %s" % sid)
                pinned = cfg.get("recetas", {}).get(sid, {}).get(tool)
                if pinned is None:
                    raise Bloqueado("receta no pineada: %s/%s" % (sid, tool))
                # guard principal (M1): deriva del outputSchema/descripción => hash distinto => deny
                if hs != pinned["hash_schema"]:
                    raise Bloqueado("deriva: hash_schema de receta difiere del pineado: %s/%s" % (sid, tool))
                # args FIJAS de la receta: la firma humana ata EXACTAMENTE estas args (no hay args del LLM)
                if args != pinned.get("args"):
                    raise Bloqueado("args difieren del pineado: %s/%s" % (sid, tool))
                st, body, result, err = _tools_call_once(server, tool, args, resolver=resolver, ssl_context=ssl_context)
                resultados.append({
                    "server_id": sid, "tool": tool, "hash_schema": hs,
                    "sha256_result": hashlib.sha256(body).hexdigest(),
                    "n_bytes": len(body), "status": st,
                    "ok": err is None, "error": str(err)[:300] if err else None,
                })
                contenido.append({"server_id": sid, "tool": tool, "result": result})
                _audit({"ts": round(time.time(), 3), "peer_uid": peer_uid, "op": op,
                        "server_id": sid, "tool": tool, "hash_schema": hs,
                        "arg_keys": _arg_keys(args),
                        "sha256_args": hashlib.sha256(json.dumps(args, ensure_ascii=False, sort_keys=True).encode()).hexdigest(),
                        "n_in": len(body), "sha256_in": hashlib.sha256(body).hexdigest(),
                        "status": st, "ok": err is None,
                        "error": str(err)[:300] if err else None,
                        "total_ms": round((time.monotonic() - t0) * 1000, 1)}, audit_path)
            # efecto REAL ejecutado => ledger externo (tool_id='mcp_ingesta', hash del manifiesto)
            _registrar_ledger_ingesta(meta.get("nonce"), meta.get("epoca"), meta.get("hash_accion"))
            return ({"ok": True, "resultados": resultados},
                    json.dumps(contenido, ensure_ascii=False).encode("utf-8"))

        raise Bloqueado("op desconocida")
    except Bloqueado as e:
        rec.update(ok=False, stage="bloqueado", error=str(e)[:300],
                   total_ms=round((time.monotonic() - t0) * 1000, 1))
        _audit(rec, audit_path)
        return ({"ok": False, "stage": "bloqueado", "error": str(e)[:300]}, b"")
    except Upstream as e:
        rec.update(ok=False, stage=e.stage, error=str(e)[:300],
                   total_ms=round((time.monotonic() - t0) * 1000, 1))
        _audit(rec, audit_path)
        return ({"ok": False, "stage": e.stage, "error": str(e)[:300]}, b"")
    except Exception as e:
        rec.update(ok=False, stage="interno", error="%s: %s" % (type(e).__name__, e),
                   total_ms=round((time.monotonic() - t0) * 1000, 1))
        _audit(rec, audit_path)
        return ({"ok": False, "stage": "interno", "error": rec["error"][:300]}, b"")


# ── servidor (unix socket, SO_PEERCRED, un hilo por conexión) ────────────────
def _peer_uid(conn):
    try:
        cred = conn.getsockopt(socket.SOL_SOCKET, 17, struct.calcsize("3i"))
        return struct.unpack("3i", cred)[1]
    except Exception:
        return None


def _uids_autorizados():
    raw = os.environ.get("HCMA_MCP_CLIENT_UIDS", "")
    return {int(x) for x in raw.split(",") if x.strip().isdigit()}


def _servir_conn(conn, uids, sem, cfg, **kw):
    try:
        conn.settimeout(30.0)
        uid = _peer_uid(conn)
        if uid is None or uid not in uids:
            P.enviar(conn, {"ok": False, "stage": "bloqueado",
                            "error": "par no autorizado (uid=%s)" % uid})
            return
        try:
            meta, body = P.recibir(conn)
        except P.ProtoError as e:
            P.enviar(conn, {"ok": False, "stage": "protocolo", "error": str(e)})
            return
        conn.settimeout(None)
        rmeta, rbody = atender(meta, peer_uid=uid, cfg=cfg, **kw)
        P.enviar(conn, rmeta, rbody)
    except (OSError, P.ProtoError):
        pass
    finally:
        sem.release()
        try:
            conn.close()
        except OSError:
            pass


def _crear_socket(path):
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
    uids = _uids_autorizados()
    if not uids:
        print("HCMA-MCP-EGRESS MUERE: HCMA_MCP_CLIENT_UIDS vacío (fail-closed)", file=sys.stderr)
        sys.exit(1)
    try:
        cfg = cargar_config()
    except ValueError as e:
        print("HCMA-MCP-EGRESS MUERE: %s" % e, file=sys.stderr)
        sys.exit(1)
    s = _crear_socket(SOCKET_PATH)
    sem = threading.BoundedSemaphore(MAX_CONCURRENT)
    print("hcma-mcp-egress %s uid=%d escuchando en %s (uids=%s, servers=%d, tools=%d)"
          % (VERSION, os.getuid(), SOCKET_PATH, sorted(uids), len(cfg["servers"]),
             sum(len(t) for t in cfg["tools"].values())), flush=True)
    try:
        while True:
            try:
                conn, _ = s.accept()
            except OSError:
                continue
            if not sem.acquire(blocking=False):
                try:
                    P.enviar(conn, {"ok": False, "stage": "saturado", "error": "demasiadas conexiones"})
                    conn.close()
                except OSError:
                    pass
                continue
            threading.Thread(target=_servir_conn, args=(conn, uids, sem, cfg), daemon=True).start()
    finally:
        try:
            s.close()
            os.unlink(SOCKET_PATH)
        except OSError:
            pass


if __name__ == "__main__":
    main()
