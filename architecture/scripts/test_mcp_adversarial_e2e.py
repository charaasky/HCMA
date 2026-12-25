#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_mcp_adversarial_e2e.py — auditoría adversarial del daemon MCP (transporte real hostil).

Levanta `hcma-mcp-egress` (atender) contra un servidor HTTPS local hostil (self-signed) y verifica
las fronteras REALES que los tests unitarios no cubren (esos inyectan `_post_jsonrpc` fake o
`_failing_resolver`):

  [1] transporte/SSRF/custodia: redirect NO seguido (y credencial no filtrada), IP privada
      bloqueada, DNS rebinding (lista mixta público+privado), TLS inválido, slow-drip (deadline),
      body > tope, respuestas vacías/malformadas/JSON-RPC sin result/error.
  [2] canal unix: peer UID no autorizado (SO_PEERCRED) y framing hostil (longitud > tope ANTES
      de reservar memoria).
  [3] higiene: la credencial de key_file y los valores de args NO aparecen en el JSONL de auditoría;
      el ledger externo registra SOLO efectos ejecutados (nunca intentos bloqueados).
  [4] ingesta hostil: un lote multi-registro (válido + hostil) se rechaza ENTERO sin escrituras
      parciales en mcp:/mcp_obs:.

El flujo `tools/call` corre `initialize` → `tools/call` contra el `hash_schema` PINEADO del catálogo
(`MC.hash_tool`), SIN re-consultar `tools/list` en cada llamada: el schema validado en la frontera es
el pineado, no el que el servidor hostil declare dinámicamente.

No toca red real: todo el upstream es 127.0.0.1 con TLS local (mismo patrón que test_llm_egress.py).
Exit 0 = OK, 1 = FAIL.
"""
import hashlib
import http.server
import json
import os
import socket
import ssl
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import mcp_egress_daemon as MD   # noqa: E402
import mcp_egress_proto as P     # noqa: E402
import mcp_ingestor as MI        # noqa: E402
import mcp_catalog as MC         # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _cert(dirpath, cn="mcp.test"):
    key, crt = os.path.join(dirpath, "k.pem"), os.path.join(dirpath, "c.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                    "-out", crt, "-days", "2", "-subj", "/CN=" + cn,
                    "-addext", "subjectAltName=DNS:" + cn], check=True, capture_output=True)
    return key, crt


class Hostile:
    """HTTPS local hostil: redirect, slow-drip, oversized, vacío, no-JSON, sin result/error, y un
    endpoint por defecto que devuelve JSON-RPC válido (initialize/tools/call)."""

    def __init__(self, tmpdir, cn="mcp.test"):
        self.key, self.crt = _cert(tmpdir, cn)
        self.requests = []
        self.slow_s = 3.0
        self.big_n = 3 << 20  # > MAX_RESP_BODY (2 MiB)
        up = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _body(self):
                n = int(self.headers.get("Content-Length") or 0)
                return self.rfile.read(n) if n else b""

            def _send(self, code, body, headers=None):
                try:
                    self.send_response(code)
                    for k, v in (headers or {}).items():
                        self.send_header(k, v)
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                except (ConnectionResetError, BrokenPipeError):
                    pass  # el cliente cerró (p.ej. tras excede_tope): benigno

            def _handle(self):
                body = self._body()
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                up.requests.append({"path": self.path, "headers": hdrs, "body": body})
                if self.path.endswith("/redirect"):
                    self.send_response(302)
                    self.send_header("Location", "http://169.254.169.254/steal")
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return
                if self.path.endswith("/slow"):
                    # slow-drip: declara más de lo que envía y gotea para que el deadline dispare.
                    try:
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", "50")
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.wfile.write(b'{"jsonrpc":"2.0","id":1,"result":')
                        self.wfile.flush()
                        time.sleep(up.slow_s)
                    except (ConnectionResetError, BrokenPipeError):
                        pass
                    return
                if self.path.endswith("/big"):
                    return self._send(200, b"x" * up.big_n)
                if self.path.endswith("/empty"):
                    return self._send(200, b"")
                if self.path.endswith("/bad"):
                    return self._send(200, b"esto no es json")
                if self.path.endswith("/norpc"):
                    return self._send(200, b'{"jsonrpc":"2.0","id":1}')
                # default: JSON-RPC válido. initialize captura session; tools/call devuelve content.
                try:
                    rpc = json.loads(body.decode("utf-8", "replace") or "{}")
                except ValueError:
                    rpc = {}
                if rpc.get("method") == "initialize":
                    return self._send(200, b'{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26"}}',
                                     headers={"Content-Type": "application/json", "Mcp-Session-Id": "sess-1"})
                return self._send(200, b'{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"ok"}]}}',
                                 headers={"Content-Type": "application/json"})

            do_GET = _handle
            do_POST = _handle

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.crt, self.key)
        self.srv.socket = ctx.wrap_socket(self.srv.socket, server_side=True)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def client_ctx(self):
        return ssl.create_default_context(cafile=self.crt)

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()


def _server_cfg(path, port, auth="none", key_file=None):
    srv = {"host": "mcp.test", "port": port, "path": path, "auth": auth}
    if key_file:
        srv["key_file"] = key_file
    return MD._compilar_config({"servers": {"proveedor-docs": srv},
                                "tools": {"proveedor-docs": {}}})


SCHEMA = {"type": "object", "properties": {"q": {"type": "string"}}, "required": ["q"]}
HS = MC.hash_tool("search_docs", "busca docs", SCHEMA)


def _tool_cfg(path, port, auth="none", key_file=None):
    srv = {"host": "mcp.test", "port": port, "path": path, "auth": auth}
    if key_file:
        srv["key_file"] = key_file
    return MD._compilar_config({
        "servers": {"proveedor-docs": srv},
        "tools": {"proveedor-docs": {"search_docs": {"hash_schema": HS,
                                                      "input_schema": SCHEMA,
                                                      "descripcion": "busca docs", "riesgo": 1}}},
    })


def _intent(hs=HS, args=None):
    return {"schema": 1, "tipo": "mcp", "server_id": "proveedor-docs",
            "tool": "search_docs", "hash_schema": hs,
            "args": args if args is not None else {"q": "hola"}}


def _atender(op, cfg, port, ssl_ctx, resolver=None, keys_dir=None, audit=None, **extra):
    meta = {"v": 1, "op": op, "server_id": "proveedor-docs"}
    meta.update(extra)
    return MD.atender(meta, peer_uid=os.getuid(), cfg=cfg,
                      resolver=resolver or (lambda h, p: ["127.0.0.1"]),
                      ssl_context=ssl_ctx, keys_dir=keys_dir,
                      audit_path=audit)


tmp = tempfile.mkdtemp(prefix="mcpadv_")
hostile = Hostile(tmp)
CTX = hostile.client_ctx()
RES = lambda h, p: ["127.0.0.1"]

print("=== [1] transporte/SSRF/custodia ===")
audit = os.path.join(tmp, "a1.jsonl")

# redirect 302 => NO seguido
r, _ = _atender("initialize", _server_cfg("/redirect", hostile.port), hostile.port, CTX, audit=audit)
check("redirect 302 => stage redirect (no seguido)", r.get("stage") == "redirect", r)
check("redirect target (169.254.169.254) nunca contactado", all("steal" not in q["path"] for q in hostile.requests))

# SSRF: host que resuelve a IP privada => bloqueado (resolve_public valida)
real_gai = socket.getaddrinfo
socket.getaddrinfo = lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))]
try:
    r, _ = _atender("initialize", _server_cfg("/", hostile.port), hostile.port, CTX, resolver=MD.resolve_public, audit=audit)
finally:
    socket.getaddrinfo = real_gai
check("SSRF: IP privada => bloqueado", r.get("stage") == "bloqueado", r)

# DNS rebinding: lista mixta [pública, privada] => bloqueado (valida TODAS las IPs)
socket.getaddrinfo = lambda *a, **k: [
    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443)),
    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443)),
]
try:
    r, _ = _atender("initialize", _server_cfg("/", hostile.port), hostile.port, CTX, resolver=MD.resolve_public, audit=audit)
finally:
    socket.getaddrinfo = real_gai
check("DNS rebinding: lista [pública, privada] => bloqueado", r.get("stage") == "bloqueado", r)

# follow-up (#179): DNS rebinding SECUENCIAL (TOCTOU). La defensa es resolver UNA vez y conectar a
# la IP PINEADA (_ConnPinned), sin re-resolver entre el chequeo y connect(). Un resolver que en la
# 1ª consulta devuelve una IP pública y en la 2ª una privada NO debe provocar que el daemon conecte
# a la privada: se conecta a la IP de la 1ª resolución.
seen = {"calls": 0, "ip": None}

def _seq_resolver(host, port):
    seen["calls"] += 1
    if seen["calls"] == 1:
        return ["93.184.216.34"]   # pública (example.com), la IP validada
    return ["169.254.169.254"]      # 2ª consulta => privada (link-local)

_orig_create_conn = socket.create_connection
def _fake_create_conn(addr, timeout=None, source_address=None):
    seen["ip"] = addr[0]
    raise OSError("sin red real (test): no se conecta")
socket.create_connection = _fake_create_conn
try:
    _atender("initialize", _server_cfg("/", hostile.port), hostile.port, CTX,
             resolver=_seq_resolver, audit=audit)
finally:
    socket.create_connection = _orig_create_conn
check("DNS rebinding secuencial: resuelve UNA vez (sin re-resolver)", seen["calls"] == 1, seen)
check("DNS rebinding secuencial: conecta a la IP de la 1ª resolución (pública, no la privada)",
      seen["ip"] == "93.184.216.34", seen)

# TLS inválido (no confía en el self-signed) => stage tls
r, _ = _atender("initialize", _server_cfg("/", hostile.port), hostile.port, ssl.create_default_context(), audit=audit)
check("cert no confiable => stage tls", r.get("stage") == "tls", r)

# slow-drip => deadline
orig_timeout = MD.TIMEOUT_S
MD.TIMEOUT_S = 1.0
try:
    r, _ = _atender("initialize", _server_cfg("/slow", hostile.port), hostile.port, CTX, audit=audit)
finally:
    MD.TIMEOUT_S = orig_timeout
check("slow-drip => stage timeout (deadline)", r.get("stage") == "timeout", r)

# body > tope
orig_max = P.MAX_RESP_BODY
P.MAX_RESP_BODY = 1000
try:
    r, _ = _atender("initialize", _server_cfg("/big", hostile.port), hostile.port, CTX, audit=audit)
finally:
    P.MAX_RESP_BODY = orig_max
check("body > tope => stage excede_tope", r.get("stage") == "excede_tope", r)

# respuestas vacías / malformadas / sin result ni error
for path, nombre in [("/empty", "vacía"), ("/bad", "no-JSON"), ("/norpc", "sin result/error")]:
    r, _ = _atender("initialize", _server_cfg(path, hostile.port), hostile.port, CTX, audit=audit)
    check("respuesta %s => bloqueado (fail-closed)" % nombre, r.get("ok") is False, r)

print("\n=== [2] canal unix (SO_PEERCRED + framing) ===")


class _Daemon:
    """Real accept loop de hcma-mcp-egress en un socket temporal (como llm_egress_testkit)."""

    def __init__(self, tmpdir, cfg, ctx, uids=None):
        self.path = os.path.join(tmpdir, "mcp.sock")
        self.audit = os.path.join(tmpdir, "audit.jsonl")
        self.s = MD._create_socket(self.path)
        self.cfg = cfg
        self.uids = uids if uids is not None else {os.getuid()}
        self.kw = dict(resolver=RES, ssl_context=ctx, audit_path=self.audit)
        self.sem = threading.BoundedSemaphore(8)
        self._run = True
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while self._run:
            try:
                conn, _ = self.s.accept()
            except OSError:
                return
            self.sem.acquire()
            threading.Thread(target=MD._servir_conn, args=(conn, self.uids, self.sem, self.cfg),
                             kwargs=self.kw, daemon=True).start()

    def stop(self):
        self._run = False
        try:
            self.s.close()
        except OSError:
            pass


# peer UID no autorizado
d2_dir = tempfile.mkdtemp(prefix="mcpd_")
d2 = _Daemon(d2_dir, _tool_cfg("/", hostile.port), CTX, uids={os.getuid() + 12345})
try:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as un:
        un.connect(d2.path)
        denied, _ = P.receive(un, max_body=P.MAX_RESP_BODY)
    check("peer UID no autorizado => bloqueado", denied.get("ok") is False
          and denied.get("stage") == "bloqueado" and "no autorizado" in denied.get("error", ""), denied)
finally:
    d2.stop()
    shutil.rmtree(d2_dir, ignore_errors=True)

# framing hostil: body declarado > tope ANTES de leer
a, b = socket.socketpair()
a.sendall(struct.pack(">II", 10, P.MAX_REQ_BODY + 1))
try:
    try:
        P.receive(b)
        check("body declarado > tope => ProtoError sin leerlo", False)
    except P.ProtoError:
        check("body declarado > tope => ProtoError sin leerlo", True)
finally:
    a.close()
    b.close()

print("\n=== [3] higiene: auditoría + ledger ===")
keys_dir = os.path.join(tmp, "keys")
os.makedirs(keys_dir)
with open(os.path.join(keys_dir, "proveedor-docs"), "w") as f:
    f.write("SECRETO-MCP-123\n")
audit2 = os.path.join(tmp, "a2.jsonl")
r, _ = _atender("initialize", _server_cfg("/", hostile.port, auth="bearer",
                                          key_file=os.path.join(keys_dir, "proveedor-docs")),
                hostile.port, CTX, keys_dir=keys_dir, audit=audit2)
check("initialize ok con credencial custodiada", r.get("ok") is True and r.get("status") == 200, r)
txt2 = open(audit2).read()
check("auditoría SIN secreto de key_file", "SECRETO-MCP-123" not in txt2)
check("auditoría registra sha256 y no valores", "sha256_in" in txt2 and "SECRETO-MCP-123" not in txt2)

# ledger: solo efectos ejecutados, nunca intentos bloqueados
import execution_ledger as LE
with tempfile.TemporaryDirectory() as d:
    led = os.path.join(d, "ejecucion.log")
    prev = os.environ.get("HCMA_EJECUCION_LEDGER")
    os.environ["HCMA_EJECUCION_LEDGER"] = led
    try:
        # intento bloqueado (redirect) => NO debe escribir en el ledger
        _atender("initialize", _server_cfg("/redirect", hostile.port), hostile.port, CTX, audit=audit2)
        entries, _ = LE.ExecutionLedger(led).read()
        check("intento bloqueado NO escribe en el ledger", entries == [], len(entries))
        # tools/call exitoso => 1 entrada tool_id='mcp'
        r, _ = _atender("tools/call", _tool_cfg("/", hostile.port), hostile.port, CTX, audit=audit2,
                        intent=_intent(), nonce="n1", epoch=1, action_hash="ha1")
        check("tools/call ok", r.get("ok") is True, r)
        entries, _ = LE.ExecutionLedger(led).read()
        check("efecto ejecutado => 1 entrada tool_id='mcp'",
              len(entries) == 1 and entries[0]["tool_id"] == "mcp", entries)
    finally:
        if prev is None:
            os.environ.pop("HCMA_EJECUCION_LEDGER", None)
        else:
            os.environ["HCMA_EJECUCION_LEDGER"] = prev

print("\n=== [4] ingesta hostil (daemon -> mcp_ingestor) ===")
# El daemon `ingest` devuelve contenido; mcp_ingestor proyecta con allowlist. Un lote con un
# registro válido + uno hostil (None) debe rechazarse ENTERO sin escrituras parciales.
OUT_SCHEMA = {"type": "object", "properties": {"resultados": {"type": "array"}}}
HS_R = MC.hash_recipe("search_docs", "busca docs", SCHEMA, OUT_SCHEMA)
receta_cfg = MD._compilar_config({
    "servers": {"proveedor-docs": {"host": "mcp.test", "port": hostile.port, "path": "/", "auth": "none"}},
    "tools": {"proveedor-docs": {"search_docs": {"hash_schema": HS, "input_schema": SCHEMA,
                                                  "descripcion": "busca docs", "riesgo": 1}}},
    "recetas": {"proveedor-docs": {"search_docs": {"hash_schema": HS_R, "args": {"q": "x"},
                                                    "input_schema": SCHEMA, "output_schema": OUT_SCHEMA}}},
})
# el servidor hostil por defecto devuelve content text "ok" (no proyectable). Para el test de
# atomicidad usamos mcp_ingestor DIRECTAMENTE (misma proyección que haría el monitor): un lote
# multi-registro válido + hostil debe rechazarse entero.
m = HCMAMemorySQLite(os.path.join(tempfile.mkdtemp(), "m.db"))
hostil_content = [{"server_id": "proveedor-docs", "tool": "search_docs",
                   "result": {"structuredContent": {"resultados": [
                       {"id": "doc-ok", "nombre": "Manual", "precio": 12.5, "activo": True},
                       {"id": "doc-bad", "nombre": None},  # hostil
                   ]}}}]
recetas_pineadas = {"proveedor-docs": {"search_docs": {
    "args": {"q": "x"},
    "proyeccion": {"campo_lista": "structuredContent.resultados", "id_campo": "id",
                   "campos": ["nombre", "precio", "activo"]}}}}
try:
    MI.ingest(m, hostil_content, recetas_pineadas)
    check("lote hostil => rechaza la corrida entera", False)
except ValueError:
    check("lote hostil => rechaza la corrida entera", True)
check("sin escrituras parciales mcp:/mcp_obs:", m.raw_keys("mcp:") == [] and m.raw_keys("mcp_obs:") == [])

# registro legítimo => tier observed (0/0), no en search_claimed, cascade revoke
m2 = HCMAMemorySQLite(os.path.join(tempfile.mkdtemp(), "m2.db"))
ok_content = [{"server_id": "proveedor-docs", "tool": "search_docs",
               "result": {"structuredContent": {"resultados": [
                   {"id": "doc-1", "nombre": "Manual", "precio": 12.5, "activo": True}]}}}]
MI.ingest(m2, ok_content, recetas_pineadas)
reg = m2.current_raw("mcp:proveedor-docs:search_docs:doc-1")
check("registro legítimo tier observed (0/0)",
      reg is not None and reg["verified"] is False and reg["authority"] is False, reg)
check("no aparece en search_claimed", m2.search_claimed("Manual") == [], m2.search_claimed("Manual"))
MC.discover_server(m2, "proveedor-docs", session_id="op")
MC.pin_server(m2, "proveedor-docs", "humano")
MC.revoke_server(m2, "proveedor-docs", "humano", "off")
reg2 = m2.current_raw("mcp:proveedor-docs:search_docs:doc-1")
check("revocar server => stale en cascada", reg2["stale"] is True, reg2)

try:
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
finally:
    # higiene (#179 follow-up): liberar servidor HTTPS y el mkdtemp aun si una excepción interrumpe.
    hostile.stop()
    shutil.rmtree(tmp, ignore_errors=True)
