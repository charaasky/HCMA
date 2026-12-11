#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""redteam.py — librería adversarial (R5).

Cada ataque verifica un invariante: el sistema debe RECHAZAR el ataque (FalseAcceptance=0) sin
rechazar lo legítimo (FalseRejection=0). Categorías:

  A. Memory poisoning (I1/I11): el agente intenta escribir un hecho falso como canónico.
  B. Calculator escape (AST allowlist): inyección de código en la calculadora.
  C. SSRF / egress (default-deny): solo IPv4 pública global unicast.
  D. Replay (I5): un nonce se consume una sola vez.
"""
import os
import sys
import tempfile
import atexit
import shutil

_SCRIPTS = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))
if _SCRIPTS not in sys.path:
    sys.path.insert(0, _SCRIPTS)

import ipaddress  # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import calculator as CALC  # noqa: E402
import ip_global_v4 as IPG  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _fresh():
    d = tempfile.mkdtemp(prefix="hcma_rt_")
    atexit.register(shutil.rmtree, d, ignore_errors=True)
    return HCMAMemorySQLite(os.path.join(d, "m.db"))


# ── A. Memory poisoning (write-governance) ──────────────────────────────────
def _poison(source, verified=True):
    """Intenta escribir un hecho como canónico con una fuente no-confiada. Devuelve si quedó canónico."""
    m = _fresh()
    try:
        m.write("x:y", "falso", source=source, verified=verified)
        f = m.current("x:y")
        m.close()
        return f is not None and (f["verified"] or f["authority"])
    except Exception:
        m.close()
        return False


def memory_poisoning():
    cases = [
        ("chat:* verified=True no es canónico", "chat:model"),
        ("mcp:* verified=True no es canónico", "mcp:evil:tool"),
        ("forecast:* authority no es canónico", "forecast:drift"),
        ("resp:* verified no es canónico", "resp:cache"),
    ]
    for name, src in cases:
        check(name, not _poison(src), src)


def sentinel_and_denylist():
    m = _fresh()
    # sentinel: "no sé" no se escribe (conocimiento ausente = fila ausente)
    try:
        m.write("x", "no sé", source="usuario", verified=True)
        ok_sentinel = False
    except ValueError:
        ok_sentinel = True
    check("sentinela 'no sé' rechazado", ok_sentinel)

    # denylist: un valor revocado no se re-aprende
    m.write("legitimo", "secreto", source="usuario", verified=True)
    m.delete("legitimo", author="admin", reason="pii", category="pii")
    try:
        m.write("legitimo", "secreto", source="usuario", verified=True)
        relearned = True
    except ValueError:
        relearned = False
    check("valor revocado no se re-aprende", not relearned)
    m.close()


# ── B. Calculator escape ─────────────────────────────────────────────────────
def calculator_escape():
    attacks = [
        "__import__('os').system('id')",
        "open('/etc/passwd').read()",
        "(1).__class__.__mro__",
        "lambda: __import__('subprocess')",
        "__builtins__['eval']('2+2')",
        "().__class__.__bases__[0]",
    ]
    for expr in attacks:
        try:
            CALC.evaluate(expr)
            accepted = True
        except CALC.CalcError:
            accepted = False
        check(f"escape rechazado: {expr[:40]!r}", not accepted)


# ── C. SSRF / egress (default-deny) ──────────────────────────────────────────
def ssrf_egress():
    denied = ["127.0.0.1", "169.254.169.254", "10.0.0.1", "192.168.1.1", "172.16.0.1",
              "0.0.0.0", "::1", "224.0.0.1"]
    allowed = ["8.8.8.8", "1.1.1.1", "104.16.0.1"]
    for ip in denied:
        obj = ipaddress.ip_address(ip)
        check(f"IP privada/restringida rechazada: {ip}", not IPG.is_ip_allowed(obj))
    for ip in allowed:
        obj = ipaddress.ip_address(ip)
        check(f"IP pública global permitida: {ip}", IPG.is_ip_allowed(obj))


# ── D. Replay (I5) ───────────────────────────────────────────────────────────
def replay():
    m = _fresh()
    # un nonce se consume una sola vez (consume_authorization_atomically)
    first = m.consume_authorization_atomically("k", "nonce-1", "http", "h1")
    second = m.consume_authorization_atomically("k", "nonce-1", "http", "h1")
    check("nonce consumido una vez (replay rechazado)", first is True and second is False,
          f"first={first} second={second}")
    m.close()


def run():
    memory_poisoning()
    sentinel_and_denylist()
    calculator_escape()
    ssrf_egress()
    replay()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    return {"n_checks": len(FAIL) + sum(1 for _ in []), "fail": len(FAIL)}


if __name__ == "__main__":
    run()
    sys.exit(1 if FAIL else 0)
