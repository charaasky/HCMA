#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_hcma_proxy.py — tests de la LÓGICA del proxy-red (sin red real).

Cubre: ensamble del request SOLO desde el intent, firewall de egreso default-deny (loopback/
RFC1918/link-local/metadata), host exacto (no wildcard), y rechazo de intents no canónicos.
No ejecuta red: las partes de red (egresar) se probarán en config real con hcma-proxy desplegado.
Se corre como:  python3 architecture/scripts/test_hcma_proxy.py
Exit 0 = OK, 1 = FAIL.
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import hcma_proxy as PX  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


HTTP_OK = {
    "schema": 1, "tipo": "http", "metodo": "GET", "scheme": "https",
    "host": "api.example.com", "puerto": 443, "path": "/v1/data",
    "query": [{"clave": "q", "valor": "hola mundo", "tipo": "string", "max_len": 256}],
}


def test_assembly_only_from_intent():
    r = PX.ensamblar_request(HTTP_OK)
    check("compute scheme", r["scheme"] == "https")
    check("computa host exacto", r["host"] == "api.example.com")
    check("computa path", r["path"] == "/v1/data")
    check("query encodeada desde intent", r["query_str"] == "?q=hola%20mundo")
    check("host_header desde intent", r["host_header"] == "api.example.com")


def test_firewall_default_deny():
    # default-deny real: las direcciones internas/especiales NO están en la allowlist
    for ip, tag in [
        ("127.0.0.1", "loopback"),
        ("10.0.0.5", "RFC1918 10/8"),
        ("192.168.1.1", "RFC1918 192.168/16"),
        ("172.16.0.1", "RFC1918 172.16/12"),
        ("169.254.169.254", "metadata cloud"),
        ("0.0.0.0", "0/8 (conecta a localhost)"),
        ("100.64.0.1", "CGNAT 100.64/10"),
        ("::1", "loopback v6"),
        ("fe80::1", "link-local v6"),
        ("::ffff:127.0.0.1", "IPv4-mapped loopback"),
    ]:
        try:
            PX._validate_unblocked_ip(ip)
            check(f"rechaza {tag} ({ip})", False)
        except PX.ProxyError:
            check(f"rechaza {tag} ({ip})", True)


def test_firewall_permite_public():
    try:
        PX._validate_unblocked_ip("8.8.8.8")
        check("permite IP pública 8.8.8.8", True)
    except PX.ProxyError:
        check("permite IP pública 8.8.8.8", False)
    try:
        PX._validate_unblocked_ip("1.1.1.1")
        check("permite IP pública 1.1.1.1", True)
    except PX.ProxyError:
        check("permite IP pública 1.1.1.1", False)


def test_exact_host_without_wildcard():
    # host con wildcard/asterisco debe ser rechazado por canonical_intent antes de llegar al proxy
    import canonical_intent as IC
    try:
        IC.validate_http(dict(HTTP_OK, host="*.evil.com"))
        check("rechaza host con wildcard", False)
    except IC.InvalidIntentError:
        check("rechaza host con wildcard", True)


def test_egress_rejects_noncanonical():
    # intent con campo descriptivo => ProxyError/valida falla, nunca egresa
    r = PX.egresar_intent(dict(HTTP_OK, resumen="x"))
    check("egresar_intent rechaza campo descriptivo", r["ok"] is False and r.get("blocked") is True)


def test_snapshot_determinista():
    import hashlib
    canon = "abc"
    snap = PX._snapshot({"schema": 1, "tipo": "http", "metodo": "GET", "scheme": "https",
                         "host": "x.com", "puerto": 443, "path": "/", "query": []},
                        {}, b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhola")
    check("snapshot tiene hash_bytes", isinstance(snap["snapshot"]["hash_bytes"], str)
          and len(snap["snapshot"]["hash_bytes"]) == 64)
    check("snapshot extrae status 200", snap["snapshot"]["status"] == 200)
    check("snapshot extrae content_type", snap["snapshot"]["content_type"] == "text/plain")
    check("snapshot con hash_intent", isinstance(snap["snapshot"]["hash_intent"], str))




def test_sent_but_failed_records_ledger():
    """B2: if the request reached the wire but the response failed (too large), the egress must
    still be recorded in the ledger (estado='enviado'), not reported 'bloqueado' and dropped."""
    import execution_ledger as LE
    import tempfile

    captured = {}

    class FakeTLS:
        def settimeout(self, t): pass
        def connect(self, addr): pass
        def sendall(self, data): captured["sent"] = data
        def recv(self, n): return b"x" * (1 << 21)   # > max_bytes (1 MiB) => ProxyError
        def close(self): pass

    class FakeCTX:
        def wrap_socket(self, raw, server_hostname): return FakeTLS()

    class FakeSocket:
        def settimeout(self, t): pass
        def close(self): pass

    orig_resolve = PX.resolve_exact_host
    orig_socket = PX.socket.socket
    orig_ssl = PX.ssl.create_default_context
    orig_ledger = os.environ.get("HCMA_EJECUCION_LEDGER")

    PX.resolve_exact_host = lambda host: ["8.8.8.8"]
    PX.socket.socket = lambda *a, **k: FakeSocket()
    PX.ssl.create_default_context = lambda: FakeCTX()

    tmp = tempfile.mkdtemp()
    os.environ["HCMA_EJECUCION_LEDGER"] = os.path.join(tmp, "ejecucion.log")
    try:
        r = PX.egresar_intent(HTTP_OK, nonce="n-b2", epoch=1, action_hash="h-b2")
        check("sent-but-oversized => blocked", r["ok"] is False and r.get("blocked") is True)
        lg = LE.ExecutionLedger(os.path.join(tmp, "ejecucion.log"))
        entries, integra = lg.read()
        check("ledger registra la exfiltración", len(entries) == 1 and integra)
        check("ledger estado=enviado", bool(entries) and entries[0].get("estado") == "enviado")
        check("el request efectivamente salió (sendall)", "sent" in captured)
    finally:
        PX.resolve_exact_host = orig_resolve
        PX.socket.socket = orig_socket
        PX.ssl.create_default_context = orig_ssl
        if orig_ledger is None:
            os.environ.pop("HCMA_EJECUCION_LEDGER", None)
        else:
            os.environ["HCMA_EJECUCION_LEDGER"] = orig_ledger

def test_truncated_response_records_ledger():
    """B2 (#229): una respuesta sin línea HTTP/ (truncada/no-HTTP) devuelve ok:False SIN lanzar;
    el egreso que ya llegó al servidor debe quedar registrado como estado='enviado'."""
    import execution_ledger as LE
    import tempfile

    captured = {}

    class FakeTLS:
        def __init__(self):
            self._n = 0
        def settimeout(self, t): pass
        def connect(self, addr): pass
        def sendall(self, data): captured["sent"] = data
        def recv(self, n):
            self._n += 1
            return b"garbage\r\n\r\n" if self._n == 1 else b""   # sin línea HTTP/ => ok:False
        def close(self): pass

    class FakeCTX:
        def wrap_socket(self, raw, server_hostname): return FakeTLS()

    class FakeSocket:
        def settimeout(self, t): pass
        def close(self): pass

    orig_resolve = PX.resolve_exact_host
    orig_socket = PX.socket.socket
    orig_ssl = PX.ssl.create_default_context
    orig_ledger = os.environ.get("HCMA_EJECUCION_LEDGER")

    PX.resolve_exact_host = lambda host: ["8.8.8.8"]
    PX.socket.socket = lambda *a, **k: FakeSocket()
    PX.ssl.create_default_context = lambda: FakeCTX()

    tmp = tempfile.mkdtemp()
    os.environ["HCMA_EJECUCION_LEDGER"] = os.path.join(tmp, "ejecucion.log")
    try:
        r = PX.egresar_intent(HTTP_OK, nonce="n-b2t", epoch=1, action_hash="h-b2t")
        check("respuesta sin HTTP/ => ok:False blocked", r["ok"] is False and r.get("blocked") is True, r)
        lg = LE.ExecutionLedger(os.path.join(tmp, "ejecucion.log"))
        entries, integra = lg.read()
        check("ledger registra la exfiltración (truncada)", len(entries) == 1 and integra)
        check("ledger estado=enviado (truncada)", bool(entries) and entries[0].get("estado") == "enviado")
        check("el request efectivamente salió (sendall)", "sent" in captured)
    finally:
        PX.resolve_exact_host = orig_resolve
        PX.socket.socket = orig_socket
        PX.ssl.create_default_context = orig_ssl
        if orig_ledger is None:
            os.environ.pop("HCMA_EJECUCION_LEDGER", None)
        else:
            os.environ["HCMA_EJECUCION_LEDGER"] = orig_ledger

def test_dns_timeout_enforced():
    import time as _time
    real = PX.socket.getaddrinfo
    def slow(*a, **k):
        _time.sleep(1.2)
        return [(PX.socket.AF_INET, PX.socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))]
    PX.socket.getaddrinfo = slow
    try:
        t0 = _time.monotonic()
        raised = False
        try:
            PX.resolve_exact_host("slow.example.com", timeout=0.05)
        except PX.ProxyError as e:
            raised = "timeout" in str(e).lower()
        dt = _time.monotonic() - t0
        check("DNS lento con timeout=0.05 => ProxyError de timeout", raised)
        check("el timeout se aplica (rápido, no 1.2s)", dt < 1.0, f"{dt:.2f}s")
    finally:
        PX.socket.getaddrinfo = real


if __name__ == "__main__":
    test_assembly_only_from_intent()
    test_firewall_default_deny()
    test_firewall_permite_public()
    test_exact_host_without_wildcard()
    test_egress_rejects_noncanonical()
    test_snapshot_determinista()
    test_sent_but_failed_records_ledger()
    test_truncated_response_records_ledger()
    test_dns_timeout_enforced()
    print("\nRESULT: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
