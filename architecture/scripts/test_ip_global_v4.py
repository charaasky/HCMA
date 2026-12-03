#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_ip_global_v4.py — hallazgos 8/16/17: criterio ÚNICO de IP de egreso.

Verifica que:
  1. allowed_ipv4_networks() (generador del set nft) es CONSISTENTE con is_ip_allowed (predicado).
  2. Los huecos concretos de la revisión quedan cerrados (169.254/16, 172.16/12, 100.64/10, ...).
  3. hcma_proxy._is_ip_allowed delega al criterio único.
  4. Los firewall nft ya no hardcodean el set (lo generan desde ip_global_v4.py).
"""
import ipaddress
import os
import random
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import ip_global_v4 as G  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + detail) if detail else ""))
    if not cond:
        FAIL.append(name)


def test_consistencia_predicado_vs_generador():
    redes = [ipaddress.ip_network(x) for x in G.allowed_ipv4_networks()]

    def in_set(addr):
        return any(addr in n for n in redes)

    mismatch = 0
    checked = 0
    # todas las /8 (primer address) + 100k aleatorias
    for a in range(256):
        addr = ipaddress.IPv4Address(a << 24)
        if G.is_ip_allowed(addr) != in_set(addr):
            mismatch += 1
        checked += 1
    random.seed(20261201)
    for _ in range(100000):
        addr = ipaddress.IPv4Address(random.getrandbits(32))
        if G.is_ip_allowed(addr) != in_set(addr):
            mismatch += 1
        checked += 1
    check("predicado == generador (muestra)", mismatch == 0, f"{mismatch}/{checked}")


def test_huecos_de_la_revision():
    casos = [
        ("8.8.8.8", True),          # público
        ("169.254.169.254", False),  # link-local/metadata (antes el shell lo permitía)
        ("172.16.0.1", False),       # RFC1918 (antes el shell lo permitía)
        ("100.100.100.200", False),  # CGNAT (antes el gateway lo permitía)
        ("10.0.0.1", False),
        ("192.168.1.1", False),
        ("224.0.0.1", False),        # multicast
        ("240.0.0.1", False),        # reserved
        ("0.0.0.0", False),
    ]
    for s, esperado in casos:
        addr = ipaddress.ip_address(s)
        check(f"is_ip_allowed({s}) == {esperado}", G.is_ip_allowed(addr) == esperado)


def test_proxy_delega():
    import hcma_proxy as P
    for s in ["8.8.8.8", "169.254.169.254", "172.16.0.1", "100.64.0.1"]:
        addr = ipaddress.ip_address(s)
        check(f"hcma_proxy._is_ip_allowed({s}) == ip_global_v4",
              P._ip_allowed(addr) == G.is_ip_allowed(addr))


def test_check_set():
    check("check_set(válido)", G.check_set(G.allowed_ipv4_networks()))
    check("check_set(rechaza 0.0.0.0/0)", not G.check_set(["0.0.0.0/0"]))
    check("check_set(rechaza RFC1918)", not G.check_set(["10.0.0.0/8"]))
    check("check_set(rechaza loopback)", not G.check_set(["127.0.0.0/8"]))
    check("check_set(rechaza CGNAT)", not G.check_set(["100.64.0.0/10"]))
    check("check_set(rechaza vacío)", not G.check_set([]))
    check("check_set(rechaza no-CIDR)", not G.check_set(["garbage"]))


def test_firewall_no_hardcodea():
    raiz = os.path.join(SCRIPTS, "..")
    scripts = ("scripts/firewall_hcma_proxy.sh",
               "llm-egress/firewall_llm_egress.sh",
               "mcp-egress/firewall_mcp_egress.sh")
    for rel in scripts:
        p = os.path.join(raiz, rel)
        if not os.path.exists(p):
            check(f"{rel} existe", False)
            continue
        txt = open(p).read()
        check(f"{rel} genera desde ip_global_v4.py", "ip_global_v4.py" in txt)
        check(f"{rel} no hardcodea el colapso viejo", "128.0.0.0/2" not in txt)
        # B4: generador root-owned único, sin fallback escribible por el UID confinado
        check(f"{rel} usa generador root-owned /etc/hcma", "/etc/hcma/ip_global_v4.py" in txt)
        check(f"{rel} sin fallback escribible /var/lib/...",
              "/var/lib/hcma-proxy/lib/ip_global_v4.py" not in txt
              and "/var/lib/hcma-llm-egress/lib/ip_global_v4.py" not in txt)
        # B1: aplicar atómico + validar el set generado
        check(f"{rel} aplica atómico (nft -f -)", "-f -" in txt)
        check(f"{rel} valida el set con --check", "--check" in txt)
        # pre-deploy gate: subcomando `check` (nft -c -f - sin aplicar)
        check(f"{rel} tiene subcomando check (nft -c)", "check)" in txt and "-c -f -" in txt)
        # B1 (regresión nft): debe usar la secuencia de comandos `add` (no el declarativo
        # `elements = { ... }` que NO parsea como batch único).
        check(f"{rel} usa comandos add table/set/element", "add table" in txt and "add set" in txt)
        check(f"{rel} NO usa sintaxis declarativa rota", "elements = {" not in txt)


def test_nft_sintaxis():
    """Valida el ruleset generado con `nft -c -f` (check-only) si nft está disponible.

    (regresión) el ruleset se genera con la SECUENCIA de comandos `add` en un único `nft -f -`
    (transacción atómica). `sh -n` y `NFT=echo` no validan sintaxis nft; `nft -c` sí.
    """
    import shutil
    import subprocess
    nft = shutil.which("nft") or shutil.which("nft", path="/usr/sbin:/sbin:/usr/bin:/bin")
    if not nft:
        print("  ⚠️  nft no disponible: se omite la validación de sintaxis")
        return
    raiz = os.path.join(SCRIPTS, "..")
    script = os.path.join(raiz, "scripts", "firewall_hcma_proxy.sh")
    gen = os.path.join(SCRIPTS, "ip_global_v4.py")
    # mock nft que captura el ruleset (nft -f - stdin) sin aplicarlo
    import tempfile
    d = tempfile.mkdtemp(prefix="nft_cap_")
    cap = os.path.join(d, "capture.sh")
    out = os.path.join(d, "ruleset.txt")
    with open(cap, "w") as f:
        f.write('#!/bin/sh\n[ "$1" = "-f" ] && [ "$2" = "-" ] && cat > "%s"\nexit 0\n' % out)
    os.chmod(cap, 0o755)
    env = dict(os.environ,
               HCMA_PROXY_UID="12345", HCMA_PROXY_DNS="1.1.1.1",
               IP_GLOBAL_V4_PY=gen, NFT=cap)
    subprocess.run(["sh", script, "apply"], env=env, capture_output=True)
    if not os.path.exists(out):
        check("nft: se capturó el ruleset", False)
        return
    r = subprocess.run([nft, "-c", "-f", out], capture_output=True, text=True)
    err = [ln for ln in r.stderr.splitlines()
           if "syntax error" in ln or "unexpected" in ln or "unrecognized" in ln]
    check("nft -c: ruleset sin errores de sintaxis", not err, err[:1])


def test_unidades_fail_closed():
    raiz = os.path.join(SCRIPTS, "..")
    unidades = ("scripts/hcma-proxy.service",
                "llm-egress/hcma-llm-egress.service",
                "mcp-egress/hcma-mcp-egress.service")
    for rel in unidades:
        p = os.path.join(raiz, rel)
        if not os.path.exists(p):
            check(f"{rel} existe", False)
            continue
        txt = open(p).read()
        check(f"{rel} ExecStartPre=+ firewall", "ExecStartPre=+" in txt and "firewall" in txt)


if __name__ == "__main__":
    test_consistencia_predicado_vs_generador()
    test_huecos_de_la_revision()
    test_proxy_delega()
    test_check_set()
    test_firewall_no_hardcodea()
    test_nft_sintaxis()
    test_unidades_fail_closed()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
