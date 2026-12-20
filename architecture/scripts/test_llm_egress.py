#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_llm_egress.py — daemon hcma-llm-egress + cliente + métricas. Sin red real (upstream TLS local)."""
import json
import os
import socket
import sys
import tempfile
import time

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)
DEP = os.path.join(SCRIPTS, "..", "..", ".deps")
if os.path.isdir(DEP) and DEP not in sys.path:
    sys.path.insert(0, DEP)

import llm_egress_daemon as D        # noqa: E402
import llm_egress_proto as P         # noqa: E402
import llm_egress_client as EC       # noqa: E402
import egress_metrics as EM          # noqa: E402
import llm_egress_testkit as K       # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    if cond:
        print(f"  ✅ {name}")
    else:
        print(f"  ❌ {name}  {detail}")
        FAIL.append(name)


def lanza(fn, *exc):
    try:
        fn()
    except exc as e:
        return e
    except Exception as e:
        return e
    return None


tmp = tempfile.mkdtemp(prefix="llmeg_")
H = D._compile_hosts(D.DEFAULT_HOSTS)
T = "0123456789abcdef"

print("=== [1] validate_request: allowlist, método, path, headers, body ===")
base = {"v": 1, "op": "request", "trace_id": T, "method": "POST", "host": "openrouter.ai",
        "path": "/api/v1/chat/completions", "headers": {"content-type": "application/json"}}
body_value = b'{"model":"m","messages":[]}'
ok = D.validate_request(dict(base), body_value, H)
check("request válido pasa y normaliza", ok["host"] == "openrouter.ai" and ok["port"] == 443, ok)
for name_value, mod, body in [
    ("host fuera de la allowlist (público pero no listado)", {"host": "evil.example"}, body_value),
    ("host con mayúsculas se normaliza (no bypass)", {"host": "OPENROUTER.AI"}, body_value),  # debe PASAR
    ("path fuera de la allowlist", {"path": "/api/v1/admin"}, body_value),
    ("path traversal", {"path": "/api/v1/../../etc/passwd"}, body_value),
    ("query en path (?key=)", {"path": "/api/v1/models?key=x", "method": "GET"}, b""),
    ("método DELETE", {"method": "DELETE"}, b""),
    ("header no permitido (cookie)", {"headers": {"cookie": "a=b"}}, body_value),
    ("header con CRLF (inyección)", {"headers": {"x-title": "a\r\nX-Evil: 1"}}, body_value),
    ("campo desconocido", {"url": "http://169.254.169.254/"}, body_value),
    ("stream:true", {}, b'{"model":"m","stream":true}'),
    ("body no JSON", {}, b"no-json"),
    ("body JSON no objeto", {}, b"[1,2]"),
    ("POST sin body", {}, b""),
    ("GET con body", {"method": "GET", "path": "/api/v1/models"}, body_value),
    ("body > tope", {}, b'{"a":"' + b"x" * (P.MAX_REQ_BODY + 1) + b'"}'),
    ("trace_id inválido", {"trace_id": "../../x"}, body_value),
    ("timeout_s fuera de rango", {"timeout_s": 99999}, body_value),
    ("key con CRLF", {"key": "abc\r\nX: 1"}, body_value),
    ("versión desconocida", {"v": 2}, body_value),
]:
    m = dict(base); m.update(mod)
    e = lanza(lambda: D.validate_request(m, body, H), D.BlockedRequest)
    if name_value.startswith("host con mayúsculas"):
        check(name_value, e is None, e)
    else:
        check("bloquea: " + name_value, isinstance(e, D.BlockedRequest), repr(e))

# (#229) JSON profundamente anidado => json.loads lanza RecursionError; debe mapear a BlockedRequest
# (no un crash del hilo del daemon ni stage='interno'). Profundidad 100k ~600KB (< 2MiB de body).
nested = (b'{"a":' * 100000) + b'1' + (b'}' * 100000)
e = lanza(lambda: D.validate_request(dict(base), nested, H), D.BlockedRequest)
check("JSON profundamente anidado => BlockedRequest (RecursionError)", isinstance(e, D.BlockedRequest), repr(e))

print("\n=== [2] config: carga, inválida y recarga ===")
cfg = os.path.join(tmp, "llm-egress.json")
json.dump({"hosts": {"mi.proveedor.com": {"auth": "bearer", "paths": ["/v1/chat/completions"]}}}, open(cfg, "w"))
D._CFG_CACHE.update(mtime=None, hosts=None)
h1 = D.load_hosts(cfg)
check("el archivo REEMPLAZA los defaults", list(h1) == ["mi.proveedor.com"], list(h1))
time.sleep(0.02)
open(cfg, "w").write("{ esto no es json")
os.utime(cfg, (time.time() + 5, time.time() + 5))
h2 = D.load_hosts(cfg)
check("recarga inválida conserva la tabla anterior", h2 is h1)
for malo in ({"hosts": {"a.com": {"auth": "basic", "paths": ["/x"]}}},
             {"hosts": {"a.com": {"auth": "bearer"}}},
             {"hosts": {"a.com": {"auth": "bearer", "paths": ["/x"], "extra": 1}}},
             {"hosts": {"bad host!": {"auth": "bearer", "paths": ["/x"]}}},
             {"hosts": {}}):
    check("rechaza config %s" % list(malo["hosts"].values())[:1], isinstance(lanza(lambda: D._compile_hosts(malo["hosts"]), ValueError), ValueError))
D._CFG_CACHE.update(mtime=None, hosts=None)
check("sin archivo => defaults", "openrouter.ai" in D.load_hosts(os.path.join(tmp, "no-existe.json")))

print("\n=== [3] egresar contra un upstream TLS local ===")
up = K.Upstream(tmp)
ctx = up.client_ctx()
hosts = K.hosts_de_test(up.port)
audit = os.path.join(tmp, "a.jsonl")
keys_dir = os.path.join(tmp, "keys"); os.makedirs(keys_dir)
RES = lambda h, p: ["127.0.0.1"]


def call_request(meta_extra=None, body=body_value, method="POST", path="/v1/chat/completions", **kw):
    meta = {"v": 1, "op": "request", "trace_id": T, "method": method, "host": "llm.test", "path": path,
            "headers": {"content-type": "application/json"} if method == "POST" else {}}
    meta.update(meta_extra or {})
    return D.handle_request(meta, body if method == "POST" else b"", peer_uid=1000, hosts=kw.pop("hosts", hosts),
                     resolver=kw.pop("resolver", RES), ssl_context=kw.pop("ssl_context", ctx),
                     keys_dir=keys_dir, audit_path=audit)


m, b = call_request({"key": "SECRETO-REQ-123"})
eco = json.loads(b) if b else {}
check("POST 200 con eco", m.get("ok") and m["status"] == 200 and eco.get("method") == "POST", m)
check("el daemon puso Authorization: Bearer (estilo bearer)", eco.get("headers", {}).get("authorization") == "Bearer SECRETO-REQ-123", eco.get("headers"))
check("body llegó íntegro", eco.get("body") == body_value.decode())
tm = m.get("timings", {})
check("tiempos por etapa presentes (dns/connect/tls/ttfb/total)", all(isinstance(tm.get(k), (int, float)) for k in ("dns_ms", "connect_ms", "tls_ms", "ttfb_ms", "total_ms")), tm)
check("User-Agent propio, no el del cliente", eco["headers"].get("user-agent", "").startswith("hcma-llm-egress/"))

h_ak = K.hosts_de_test(up.port, auth="x-api-key")
m, b = call_request({"key": "K-AK"}, hosts=h_ak)
check("estilo x-api-key", json.loads(b)["headers"].get("x-api-key") == "K-AK")
h_g = K.hosts_de_test(up.port, auth="x-goog-api-key")
m, b = call_request({"key": "K-G"}, hosts=h_g)
v = json.loads(b)
check("estilo x-goog-api-key y SIN key en la URL", v["headers"].get("x-goog-api-key") == "K-G" and "key=" not in v["path"], v["path"])

open(os.path.join(keys_dir, "llm.test"), "w").write("CUSTODIADA-999\n")
m, b = call_request({"key": "LA-DEL-CLIENTE"})
check("custodia: gana la key del archivo, se ignora la del request", json.loads(b)["headers"]["authorization"] == "Bearer CUSTODIADA-999" and m["key_source"] == "custodia", m)
os.remove(os.path.join(keys_dir, "llm.test"))

m, b = call_request(method="GET", path="/v1/models")
check("GET models 200", m.get("ok") and m["status"] == 200 and json.loads(b)["method"] == "GET", m)
m, b = call_request(path="/v1/chunked")
check("respuesta chunked decodificada", b == b'{"a":"chunked"}', b)
m, b = call_request(path="/v1/429")
check("HTTP 429 del proveedor se DEVUELVE (ok:true, status 429)", m.get("ok") and m["status"] == 429 and b"rate limited" in b, m)

aud = [json.loads(l) for l in open(audit)]
txt = open(audit).read()
check("auditoría: una línea por request con tiempos", len(aud) >= 5 and aud[0]["status"] == 200 and aud[0]["total_ms"] is not None)
check("auditoría SIN key ni body", "SECRETO-REQ-123" not in txt and "CUSTODIADA-999" not in txt and "messages" not in txt)
check("auditoría con sha256 de salida y trace_id", aud[0]["sha256_out"] and aud[0]["trace_id"] == T)

print("\n=== [4] fallos de red clasificados por etapa ===")
m, _ = call_request(ssl_context=__import__("ssl").create_default_context())
check("cert no confiable => stage tls", m.get("stage") == "tls", m)
port_closed = socket.socket(); port_closed.bind(("127.0.0.1", 0)); pc = port_closed.getsockname()[1]; port_closed.close()
m, _ = call_request(hosts=K.hosts_de_test(pc))
check("puerto cerrado => stage connect", m.get("stage") == "connect", m)
def dns_fails(h, p):
    raise D.Upstream("dns", "no resolvió")
m, _ = call_request(resolver=dns_fails)
check("DNS falla => stage dns", m.get("stage") == "dns", m)
real_gai = socket.getaddrinfo
socket.getaddrinfo = lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))]
try:
    m, _ = call_request(resolver=D.resolve_public)
finally:
    socket.getaddrinfo = real_gai
check("hostname que resuelve a 169.254.169.254 => bloqueado", m.get("stage") == "bloqueado", m)
up.slow_s = 3
m, _ = call_request({"timeout_s": 1}, path="/v1/slow")
check("timeout (deadline) => stage timeout", m.get("stage") == "timeout", m)
orig = P.MAX_RESP_BODY
P.MAX_RESP_BODY = 1000
try:
    m, _ = call_request(path="/v1/big")
finally:
    P.MAX_RESP_BODY = orig
check("respuesta > tope => stage excede_tope", m.get("stage") == "excede_tope", m)
m, _ = call_request({"host": "otro.com"})
check("host no listado => stage bloqueado (nunca toca la red)", m.get("stage") == "bloqueado", m)

print("\n=== [5] canal unix: ping, request, peer no autorizado, daemon caído ===")
dm = K.ThreadedDaemon(tmp, hosts, ctx)
EC.SOCK = dm.path
pg = EC.ping(dm.path)
check("ping ok", pg.get("ok") and "llm.test" in pg.get("hosts", []), pg)
st, rb, meta = EC.request_egress("POST", "llm.test", "/v1/chat/completions", {"content-type": "application/json"}, body_value, key="KK", trace_id=T)
check("request_egress() returns status/body/meta", st == 200 and json.loads(rb)["headers"]["authorization"] == "Bearer KK" and meta["timings"]["total_ms"] is not None, (st, meta))
e = lanza(lambda: EC.request_egress("POST", "evil.example", "/v1/chat/completions", {"content-type": "application/json"}, body_value), EC.EgressError)
check("host no listado => EgressError(bloqueado)", isinstance(e, EC.EgressError) and e.stage == "bloqueado", repr(e))
dm.stop()
dm2 = K.ThreadedDaemon(tempfile.mkdtemp(prefix="llmeg2_"), hosts, ctx, uids={os.getuid() + 12345})
# The daemon rejects an unauthorized UID before reading the request. Read its denial
# directly: a concurrent client write may legitimately hit a broken pipe after close.
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as unauthorized:
    unauthorized.connect(dm2.path)
    denied, _ = P.receive_frame(unauthorized, max_body=P.MAX_RESP_BODY)
check("daemon rechaza peer UID no autorizado", denied.get("ok") is False and denied.get("stage") == "bloqueado" and "not authorized" in denied.get("error", ""), denied)
e = lanza(lambda: EC.request_egress("GET", "llm.test", "/v1/models", sock_path=dm2.path), EC.EgressError)
check("cliente no autorizado falla cerrado", isinstance(e, EC.EgressError) and e.stage in ("bloqueado", "proxy_down"), repr(e))
dm2.stop()
e = lanza(lambda: EC.request_egress("GET", "llm.test", "/v1/models", sock_path=os.path.join(tmp, "nada.sock")), EC.EgressError)
check("daemon caído => EgressError(proxy_down) (fail-closed)", isinstance(e, EC.EgressError) and e.stage == "proxy_down", repr(e))
check("ping con daemon caído no lanza", EC.ping(os.path.join(tmp, "nada.sock")).get("ok") is False)

print("\n=== [6] framing: topes antes de leer ===")
a, b_ = socket.socketpair()
import struct
a.sendall(struct.pack(">II", 10, P.MAX_REQ_BODY + 1))
e = lanza(lambda: P.receive_frame(b_), P.ProtoError)
check("body declarado > tope => ProtoError sin leerlo", isinstance(e, P.ProtoError), repr(e))
a.close(); b_.close()

print("\n=== [7] métricas ===")
EM._EVENTS.clear()
EM.configure(log=os.path.join(tmp, "eg.log"), error_ledger=os.path.join(tmp, "err.log"))
now = time.time()
for i, ms in enumerate([100, 200, 300, 400, 5000]):
    EM.register({"ts": now - 10, "trace_id": "t%d" % i, "via": "proxy", "method": "POST", "kind": "chat", "host": "openrouter.ai", "path": "/api/v1/chat/completions", "model": "m1", "status": 200, "ok": True, "ms_total": ms, "bytes_out": 10, "bytes_in": 20})
EM.register({"ts": now - 5, "trace_id": "te", "via": "proxy", "method": "POST", "kind": "chat", "host": "openrouter.ai", "path": "/api/v1/chat/completions", "model": "m1", "status": 429, "ok": False, "error_stage": "http_4xx", "error": "HTTP 429 Bearer sk-abcdefghijklmnop12345 key=AIzaSyABCDEFGHIJKLMNOP", "ms_total": 50, "bytes_out": 10, "bytes_in": 5})
EM.register({"ts": now - 4, "trace_id": "tg", "via": "direct", "method": "GET", "kind": "models", "host": "openrouter.ai", "path": "/api/v1/models", "status": None, "ok": False, "error_stage": "dns", "error": "DNS", "ms_total": 20})
sn = EM.snapshot(now=now)
check("totales y tasa de error", sn["total"] == 7 and sn["errors"] == 2 and sn["error_rate_pct"] == 28.6, (sn["total"], sn["errors"], sn["error_rate_pct"]))
check("GET/POST contados", sn["by_method"] == {"POST": 6, "GET": 1}, sn["by_method"])
check("errores por etapa", sn["errors_by_stage"] == {"http_4xx": 1, "dns": 1}, sn["errors_by_stage"])
check("p50/p95/max", sn["latency_ms"]["p50"] == 200 and sn["latency_ms"]["p95"] == 5000 and sn["latency_ms"]["max"] == 5000, sn["latency_ms"])
check("por vía y por status", sn["by_route"] == {"proxy": 6, "direct": 1} and sn["by_status"].get("2xx") == 5 and sn["by_status"].get("4xx") == 1 and sn["by_status"].get("no response") == 1, (sn["by_route"], sn["by_status"]))
check("serie por minuto: 60 buckets y suma = total", len(sn["series_1m"]) == 60 and sum(x["n"] for x in sn["series_1m"]) == 7)
check("ultimas: más reciente primero", sn["recent"][0]["trace_id"] == "tg")
check("por_destino ordena por errores", sn["by_destination"][0]["err"] >= sn["by_destination"][-1]["err"])
led = open(os.path.join(tmp, "err.log")).read()
check("errores van al ledger común con trace_id", "trace=te" in led and "trace=tg" in led and led.count("\n") == 2, led)
check("redacción de secretos en el ledger y en el evento", "sk-abcdefghijklmnop12345" not in led and "AIzaSyABCDEFGHIJKLMNOP" not in led and "***" in led, led)
check("el JSONL persistido tampoco tiene secretos", "sk-abcdefghijklmnop12345" not in open(os.path.join(tmp, "eg.log")).read())
EM.configure(log=os.path.join(tmp, "eg.log"), error_ledger="")
check("persistencia: el ring se reconstruye tras reinicio", EM.snapshot(now=now)["total"] == 7)
EM._EVENTS.clear()
check("snapshot vacío no rompe", EM.snapshot()["total"] == 0 and EM.snapshot()["latency_ms"]["p95"] is None)
check("ventana excluye eventos viejos", (lambda: (EM.register({"ts": now - 7200, "ok": True, "ms_total": 1}), EM.snapshot(window_s=3600, now=now)["total"])[1])() == 0)

up.stop()
print(f"\nRESULT: {len(FAIL)} FAIL" if FAIL else "\nRESULT: ✔ llm-egress OK")
sys.exit(1 if FAIL else 0)
