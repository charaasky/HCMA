#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_ip_global_v4.py — hallazgos 8/16/17: criterio ÚNICO de IP de egreso.

Verifica que:
  1. redes_permitidas_v4() (generador del set nft) es CONSISTENTE con ip_permitida (predicado).
  2. Los huecos concretos de la revisión quedan cerrados (169.254/16, 172.16/12, 100.64/10, ...).
  3. hcma_proxy._ip_permitida delega al criterio único.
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
    redes = [ipaddress.ip_network(x) for x in G.redes_permitidas_v4()]

    def in_set(addr):
        return any(addr in n for n in redes)

    mismatch = 0
    checked = 0
    # todas las /8 (primer address) + 100k aleatorias
    for a in range(256):
        addr = ipaddress.IPv4Address(a << 24)
        if G.ip_permitida(addr) != in_set(addr):
            mismatch += 1
        checked += 1
    random.seed(20261201)
    for _ in range(100000):
        addr = ipaddress.IPv4Address(random.getrandbits(32))
        if G.ip_permitida(addr) != in_set(addr):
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
        check(f"ip_permitida({s}) == {esperado}", G.ip_permitida(addr) == esperado)


def test_proxy_delega():
    import hcma_proxy as P
    for s in ["8.8.8.8", "169.254.169.254", "172.16.0.1", "100.64.0.1"]:
        addr = ipaddress.ip_address(s)
        check(f"hcma_proxy._ip_permitida({s}) == ip_global_v4",
              P._ip_permitida(addr) == G.ip_permitida(addr))


def test_firewall_no_hardcodea():
    raiz = os.path.join(SCRIPTS, "..")
    for rel in ("scripts/firewall_hcma_proxy.sh", "llm-egress/firewall_llm_egress.sh"):
        p = os.path.join(raiz, rel)
        if not os.path.exists(p):
            check(f"{rel} existe", False)
            continue
        txt = open(p).read()
        # ya no debe traer el set viejo hardcodeado; debe referenciar el generador
        check(f"{rel} genera desde ip_global_v4.py", "ip_global_v4.py" in txt)
        check(f"{rel} no hardcodea el colapso viejo", "128.0.0.0/2" not in txt)


if __name__ == "__main__":
    test_consistencia_predicado_vs_generador()
    test_huecos_de_la_revision()
    test_proxy_delega()
    test_firewall_no_hardcodea()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
