#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_gateway_egreso.py — el gateway LLM sale por hcma-llm-egress (fail-closed), sin fallback
silencioso, y cada llamada deja métricas con trace_id. Upstream TLS local, sin red real."""
import json
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
for p in (HERE, SCRIPTS, os.path.join(HERE, "..", "..", ".deps")):
    if os.path.isdir(p) and p not in sys.path:
        sys.path.insert(0, p)

import llm_gateway as G              # noqa: E402
import llm_egress_client as EC       # noqa: E402
import egress_metrics as EM          # noqa: E402
import llm_egress_testkit as K       # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    def _safe(v):
        s = str(v)
        for marker in ("SECRETO", "Bearer ", "Authorization", "token", "secret", "password"):
            if marker in s:
                return "[REDACTED]"
        return s

    safe_name = _safe(name)
    safe_detail = _safe(detail)
    if cond:
        print(f"  ✅ {safe_name}")
    else:
        print(f"  ❌ {safe_name}  {safe_detail}")
        FAIL.append(name)


def lanza(fn):
    try:
        fn()
    except Exception as e:
        return e
    return None


tmp = tempfile.mkdtemp(prefix="gweg_")
up = K.Upstream(tmp)
hosts = K.hosts_de_test(up.port, auth="x-api-key")
dm = K.DaemonHilo(tmp, hosts, up.cliente_ctx())
EC.SOCK = dm.path
elog, errled = os.path.join(tmp, "eg.log"), os.path.join(tmp, "err.log")
EM.configure(log=elog, error_ledger=errled)
os.environ.pop("HCMA_LLM_EGRESS_MODE", None)
HDR = {"Authorization": "Bearer SECRETO-GW-777", "Content-Type": "application/json"}
URL = "https://llm.test/v1/chat/completions"


def ultimo():
    return EM.snapshot()["ultimas"][0]


print("=== [1] modo por defecto = proxy (fail-closed) y valores raros no abren nada ===")
check("sin variable => proxy", G.egress_mode() == "proxy")
for raro in ("", "off", "DIRECT ", "direct;"):
    os.environ["HCMA_LLM_EGRESS_MODE"] = raro
    check("HCMA_LLM_EGRESS_MODE=%r => %s" % (raro, G.egress_mode()), G.egress_mode() == ("direct" if raro.strip().lower() == "direct" else "proxy"))
os.environ.pop("HCMA_LLM_EGRESS_MODE", None)

print("\n=== [2] POST (chat) sale por el daemon ===")
real_opener = G._opener
G._opener = lambda: (_ for _ in ()).throw(AssertionError("¡salió DIRECTO con el modo proxy!"))
try:
    r = G._post(URL, HDR, {"model": "m1", "messages": [{"role": "user", "content": "hola"}]})
    check("respuesta JSON del upstream", r["method"] == "POST" and r["body_len"] > 0, r)
    check("el proxy colocó la credencial (x-api-key) y se fue SIN Authorization del cliente", r["headers"].get("x-api-key") == "SECRETO-GW-777" and "authorization" not in r["headers"], r["headers"])
    ev = ultimo()
    check("evento: via=proxy, POST, chat, model, status 200, ok", (ev["via"], ev["method"], ev["kind"], ev["model"], ev["status"], ev["ok"]) == ("proxy", "POST", "chat", "m1", 200, True), ev)
    check("evento: tiempos por etapa y bytes", all(isinstance(ev[k], (int, float)) for k in ("ms_total", "ms_dns", "ms_connect", "ms_tls", "ms_ttfb")) and ev["bytes_out"] > 0 and ev["bytes_in"] > 0, ev)

    print("\n=== [3] GET /models, y la key de ?key= viaja aparte (nunca en la URL) ===")
    d = G._get_json("https://llm.test/v1/models?key=SECRETO-QS-555", {}, "https://llm.test/v1")
    check("GET ok", d["method"] == "GET")
    check("el upstream vio la key en header y SIN query", d["headers"].get("x-api-key") == "SECRETO-QS-555" and "?" not in d["path"], (d["path"], d["headers"]))
    ev = ultimo()
    check("evento GET kind=models, path sin query", (ev["method"], ev["kind"], ev["path"]) == ("GET", "models", "/v1/models"), ev)

    print("\n=== [4] HTTP 429 del proveedor: error con trace_id y evento http_4xx ===")
    e = lanza(lambda: G._post("https://llm.test/v1/429", HDR, {"model": "m1"}))
    ev = ultimo()
    check("GatewayError 502 con '[trace ...]'", isinstance(e, G.GatewayError) and e.status == 502 and "[trace %s]" % ev["trace_id"] in e.message, repr(e))
    check("evento error_stage=http_4xx, status 429, ok=False", (ev["error_stage"], ev["status"], ev["ok"]) == ("http_4xx", 429, False), ev)

    print("\n=== [5] destino fuera de la allowlist del daemon ===")
    e = lanza(lambda: G._post("https://otro.example/v1/chat/completions", HDR, {"model": "m"}))
    ev = ultimo()
    check("400 bloqueado, sin tocar la red", isinstance(e, G.GatewayError) and e.status == 400 and ev["error_stage"] == "bloqueado", (repr(e), ev))

    print("\n=== [6] destinos que el dashboard rechaza antes de molestar al daemon ===")
    for u in ("https://127.0.0.1/v1/x", "https://metadata.internal/x", "https://169.254.169.254/x"):
        e = lanza(lambda: G._post(u, HDR, {"model": "m"}))
        check("bloquea " + u, isinstance(e, G.GatewayError) and e.status == 400, repr(e))
    e = lanza(lambda: G._post("https://llm.test:8443/v1/chat/completions", HDR, {"model": "m"}))
    check("puerto distinto de 443 => bloqueado", isinstance(e, G.GatewayError) and e.status == 400, repr(e))
    e = lanza(lambda: G._get_json("https://llm.test/v1/models?foo=bar", {}, "b"))
    check("query residual => bloqueado (no se descarta en silencio)", isinstance(e, G.GatewayError) and e.status == 400, repr(e))

    print("\n=== [7] daemon caído => fail-closed, sin fallback directo ===")
    EC.SOCK = os.path.join(tmp, "no-existe.sock")
    e = lanza(lambda: G._post(URL, HDR, {"model": "m1"}))
    ev = ultimo()
    check("503 'proxy_down' con trace_id", isinstance(e, G.GatewayError) and e.status == 503 and "[trace %s]" % ev["trace_id"] in e.message, repr(e))
    check("evento proxy_down, via=proxy (el AssertionError de _opener nunca saltó)", ev["error_stage"] == "proxy_down" and ev["via"] == "proxy", ev)
    e = lanza(lambda: G._get_json("https://llm.test/v1/models", HDR, "b"))
    check("GET también fail-closed (503)", isinstance(e, G.GatewayError) and e.status == 503, repr(e))
    EC.SOCK = dm.path
finally:
    G._opener = real_opener


class _Resp:
    def __init__(self, status, body):
        self.status, self._b = status, body
    def read(self):
        return self._b
    def __enter__(self):
        return self
    def __exit__(self, *a):
        return False


class _FakeOpener:
    def __init__(self, status=200, body=b'{"ok":true}'):
        self.status, self.body, self.visto = status, body, []
    def open(self, req, timeout=None):
        self.visto.append(req.full_url)
        return _Resp(self.status, self.body)


print("\n=== [8] modo direct: explícito, marcado via=direct, sin usar el daemon ===")
os.environ["HCMA_LLM_EGRESS_MODE"] = "direct"
EC.SOCK = os.path.join(tmp, "no-existe.sock")      # si intentara el proxy, fallaría
fo = _FakeOpener()
G._opener = lambda: fo
real_ssrf = G._ssrf_target_allowed
G._ssrf_target_allowed = lambda url, resolve=True: True     # sin DNS real en el test
try:
    r = G._post(URL, HDR, {"model": "m2"})
    ev = ultimo()
    check("sale por urllib (no por el daemon) y devuelve JSON", r == {"ok": True} and fo.visto == [URL], (r, fo.visto))
    check("evento via=direct", ev["via"] == "direct" and ev["model"] == "m2" and ev["ok"], ev)
finally:
    G._ssrf_target_allowed = real_ssrf
    G._opener = real_opener
    os.environ.pop("HCMA_LLM_EGRESS_MODE", None)
    EC.SOCK = dm.path

print("\n=== [9] LLM local (loopback http): siempre directo, via=local ===")
fo = _FakeOpener(200, b'{"choices":[]}')
G._opener = lambda: fo
try:
    r = G._post("http://127.0.0.1:8080/v1/chat/completions", {"Authorization": "Bearer x"}, {"model": "loc"})
    ev = ultimo()
    check("via=local y NO pasó por el daemon", ev["via"] == "local" and fo.visto == ["http://127.0.0.1:8080/v1/chat/completions"], (ev, fo.visto))
finally:
    G._opener = real_opener

print("\n=== [10] higiene: ninguna credencial en métricas, JSONL ni ledger ===")
blob = open(elog).read() + open(errled).read() + json.dumps(EM.snapshot(last=200))
for secreto in ("SECRETO-GW-777", "SECRETO-QS-555"):
    check("secreto no aparece en ninguna salida", secreto not in blob)
led = open(errled).read()
check("errores en el ledger común con trace=", "trace=" in led and "llm-egress" in led, led[:200])
check("el prompt no se registra", "hola" not in blob)

dm.parar(); up.parar()
print(f"\nRESULTADO: {len(FAIL)} FAIL" if FAIL else "\nRESULTADO: ✔ gateway→egreso OK")
sys.exit(1 if FAIL else 0)
