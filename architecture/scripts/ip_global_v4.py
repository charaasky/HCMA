#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""ip_global_v4.py — FUENTE ÚNICA del criterio "IPv4 unicast global público" para egreso.

Revisión de seguridad (hallazgos 8/16/17): había TRES criterios divergentes —
`hcma_proxy._ip_allowed` (is_global - exclusiones), el set GLOBAL_V4 hardcodeado de los
firewall nft (colapso de /8 con huecos: dejaba pasar 169.254/16 y 172.16/12, y bloqueaba de más
parte de 100.x/192.x/198.x) y `llm_gateway._is_public_ip` (is_private/loopback/... que dejaba
pasar 100.64/10 CGNAT). Acá queda UN solo predicado y UN solo generador del set.

Predicado: `ip.is_global` (registro IANA de ipaddress) MENOS las exclusiones de política
(EXCLUIDOS_V4). Todo lo demás cae por default. `redes_permitidas_v4()` genera el set colapsado a
partir de DENEGADAS_V4 (unión de rangos no-globales + exclusiones), que es la misma frontera.

`python3 ip_global_v4.py` imprime el set colapsado en una línea (para los firewall nft).
"""
import ipaddress

# Rangos que is_global marca True pero que por política NO son aptos para egreso público.
EXCLUIDOS_V4 = [
    ipaddress.ip_network("0.0.0.0/8"),        # 0.0.0.0 conecta a localhost en Linux
    ipaddress.ip_network("100.64.0.0/10"),    # CGNAT (RFC6598)
    ipaddress.ip_network("192.0.0.0/24"),     # IETF protocol assignments
    ipaddress.ip_network("198.18.0.0/15"),    # benchmark
    ipaddress.ip_network("224.0.0.0/4"),      # multicast
    ipaddress.ip_network("240.0.0.0/4"),      # reserved/broadcast
]

# Unión de rangos NO-globales (is_global=False: privados, loopback, link-local, TEST-NET, etc.)
# más EXCLUIDOS_V4. Es la frontera EXACTA del predicado: se generó barriendo is_global por /24 y
# colapsando. Se usa solo para GENERAR el set nft; el predicado sigue usando is_global.
DENEGADAS_V4 = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/3"),      # multicast (224/4) + reserved (240/4)
]


def ip_permitida(ip):
    """True SOLO si `ip` es IPv4 unicast global público permitido (default-deny)."""
    if ip.version != 4:
        return False
    if not ip.is_global:
        return False
    for r in EXCLUIDOS_V4:
        if ip in r:
            return False
    return True


def redes_permitidas_v4():
    """Devuelve la lista de CIDRs IPv4 permitidos, colapsada (0.0.0.0/0 - DENEGADAS_V4)."""
    permitidas = [ipaddress.ip_network("0.0.0.0/0")]
    for d in DENEGADAS_V4:
        siguientes = []
        for p in permitidas:
            if p.overlaps(d):
                siguientes.extend(p.address_exclude(d))
            else:
                siguientes.append(p)
        permitidas = siguientes
    return [str(n) for n in sorted(permitidas, key=lambda n: int(n.network_address))]


def check_set(tokens):
    """Validate a candidate egress set (space-separated IPv4 CIDRs).

    Returns True only if the set is non-empty and every element is a valid IPv4 network that is
    fully inside the permitted public-unicast space (no overlap with any denied/reserved range).
    Used by the firewall scripts as a second line of defense against a mis-generated set.
    """
    if not tokens:
        return False
    for tok in tokens:
        try:
            net = ipaddress.ip_network(tok, strict=False)
        except ValueError:
            return False
        if net.version != 4:
            return False
        if not ip_permitida(net.network_address):
            return False
        for denied in DENEGADAS_V4:
            if net.overlaps(denied):
                return False
    return True


if __name__ == "__main__":
    import sys
    args = sys.argv[1:]
    if args and args[0] == "--check":
        sys.exit(0 if check_set(args[1:]) else 1)
    print(" ".join(redes_permitidas_v4()))
