#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_ssrf_gateway.py — el gateway no puede ser usado para llegar a destinos internos (SSRF).

Cubre los TRES caminos salientes: pre-chequeo de destino (`_ssrf_target_allowed`), `_post` (chat) y
`_list_models`, y la conexión HTTPS "pinned" (anti DNS rebinding: el chequeo y la conexión no pueden
ver IPs distintas). Sin red: todo se simula parchando `socket`.
"""
import os
import socket
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
HERE = os.path.dirname(os.path.abspath(__file__))
for p in (HERE, os.path.join(HERE, "..", "scripts")):
    if p not in sys.path:
        sys.path.insert(0, p)

import llm_gateway as G  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    if cond:
        print(f"  ✅ {name}")
    else:
        print(f"  ❌ {name}  {detail}")
        FAIL.append(name)


def _make_resolver(mapping):
    def fake(host, port, *a, **k):
        ips = mapping[host.lower()]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in ips]
    return fake


PRIVADOS = ["https://127.0.0.1/x", "https://localhost/x", "https://169.254.169.254/latest",
            "https://10.0.0.5/x", "https://192.168.1.1/x", "https://[::1]/x",
            "https://metadata.internal/x", "https://impresora.local/x"]

print("=== [1] _ssrf_target_allowed: destinos privados bloqueados, públicos permitidos ===")
real = socket.getaddrinfo
socket.getaddrinfo = _make_resolver({"openrouter.ai": ["104.18.2.115"], "api.openai.com": ["162.159.140.245"]})
try:
    for u in PRIVADOS:
        check("bloquea " + u, G._ssrf_target_allowed(u) is False)
    check("permite openrouter.ai", G._ssrf_target_allowed("https://openrouter.ai/api/v1") is True)
    check("permite api.openai.com", G._ssrf_target_allowed("https://api.openai.com/v1") is True)
    check("http local sigue permitido (LLM local)", G._ssrf_target_allowed("http://127.0.0.1:8080/v1") is True)
    check("http a host público sigue bloqueado", G._ssrf_target_allowed("http://openrouter.ai/x") is False)
finally:
    socket.getaddrinfo = real

print("\n=== [2] hostname público que RESUELVE a IP privada (DNS interno) ===")
socket.getaddrinfo = _make_resolver({"evil.example": ["10.0.0.9"], "mixto.example": ["93.184.216.34", "127.0.0.1"]})
try:
    check("evil.example -> 10.0.0.9 bloqueado", G._ssrf_target_allowed("https://evil.example/x") is False)
    check("mixto (pública + 127.0.0.1) bloqueado", G._ssrf_target_allowed("https://mixto.example/x") is False)
finally:
    socket.getaddrinfo = real

print("\n=== [3] _post (chat) aplica el mismo filtro que _list_models ===")
for u in PRIVADOS:
    if u.startswith("http://"):
        continue
    try:
        G._post(u, {}, {})
        check("_post bloquea " + u, False, "no lanzó")
    except G.GatewayError as e:
        check("_post bloquea " + u, e.status == 400, e.message)
    except Exception as e:  # si llegara a conectar sería un fallo de seguridad
        check("_post bloquea " + u, False, repr(e))

print("\n=== [4] DNS rebinding: chequeo ve IP pública, la conexión recibiría una privada ===")
n = []
def rebind(host, port, *a, **k):
    n.append(1)
    ip = "93.184.216.34" if len(n) == 1 else "127.0.0.1"
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]
socket.getaddrinfo = rebind
try:
    check("el pre-chequeo pasa (1ª resolución pública)", G._ssrf_target_allowed("https://rebind.example/v1") is True)
    try:
        G._PinnedHTTPSConnection("rebind.example", 443, timeout=3).connect()
        check("la conexión a la IP privada es rechazada", False, "conectó")
    except OSError as e:
        check("la conexión a la IP privada es rechazada", "not allowed" in str(e), e)
finally:
    socket.getaddrinfo = real

print("\n=== [5] la conexión usa la IP validada (no re-resuelve el hostname) ===")
visto = {}
orig_cc = socket.create_connection
def espia(addr, *a, **k):
    visto["addr"] = addr
    raise OSError("espía")
socket.create_connection = espia
socket.getaddrinfo = _make_resolver({"ok.example": ["93.184.216.34"]})
try:
    try:
        G._PinnedHTTPSConnection("ok.example", 443, timeout=3).connect()
    except OSError:
        pass
    check("conecta a 93.184.216.34:443", visto.get("addr") == ("93.184.216.34", 443), visto)
finally:
    socket.create_connection = orig_cc
    socket.getaddrinfo = real

print("\n=== [6] HTTP local (provider): DNS rebinding y pinning (issue #125) ===")
n2 = []
def rebind_http(host, port, *a, **k):
    n2.append(1)
    ip = "127.0.0.1" if len(n2) == 1 else "169.254.169.254"
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]
socket.getaddrinfo = rebind_http
try:
    check("http local: pre-chequeo pasa (127.0.0.1)",
          G._ssrf_target_allowed("http://llm.local:8080/v1") is True)
    try:
        G._PinnedHTTPConnection("llm.local", 8080, timeout=3).connect()
        check("http local: rebind a metadata es rechazado", False, "conectó")
    except OSError as e:
        check("http local: rebind a metadata es rechazado", "not allowed" in str(e), e)
finally:
    socket.getaddrinfo = real

visto2 = {}
orig_cc2 = socket.create_connection
def espia2(addr, *a, **k):
    visto2["addr"] = addr
    raise OSError("espía")
socket.create_connection = espia2
socket.getaddrinfo = _make_resolver({"llm.local": ["127.0.0.1"]})
try:
    try:
        G._PinnedHTTPConnection("llm.local", 8080, timeout=3).connect()
    except OSError:
        pass
    check("http local: conecta a la IP validada 127.0.0.1:8080",
          visto2.get("addr") == ("127.0.0.1", 8080), visto2)
finally:
    socket.create_connection = orig_cc2
    socket.getaddrinfo = real

print(f"\nRESULT: {len(FAIL)} FAIL" if FAIL else "\nRESULT: ✔ SSRF gateway OK")
if __name__ == "__main__":
    sys.exit(1 if FAIL else 0)
