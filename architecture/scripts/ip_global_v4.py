#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Single source of truth for public global-unicast IPv4 egress.

The application predicate and nftables set share the same policy: ipaddress.is_global minus
EXCLUDED_IPV4. DENIED_IPV4 contains non-global ranges and policy exclusions; its complement is
emitted as collapsed CIDRs by allowed_ipv4_networks(). Everything else is denied by default.

Run this script to print the CIDRs on one line for the nftables firewall scripts.
"""
import ipaddress

# is_global ranges that policy excludes from public egress.
EXCLUDED_IPV4 = [
    ipaddress.ip_network("0.0.0.0/8"),        # 0.0.0.0 connects to localhost on Linux
    ipaddress.ip_network("100.64.0.0/10"),    # CGNAT (RFC6598)
    ipaddress.ip_network("192.0.0.0/24"),     # IETF protocol assignments
    ipaddress.ip_network("198.18.0.0/15"),    # benchmark
    ipaddress.ip_network("224.0.0.0/4"),      # multicast
    ipaddress.ip_network("240.0.0.0/4"),      # reserved/broadcast
]

# Union of non-global ranges and policy exclusions, used to generate the nftables set.
# The predicate itself uses is_global; the generated set follows the same boundary.
DENIED_IPV4 = [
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


def is_ip_allowed(ip):
    """Return True only for allowed public global-unicast IPv4 (default-deny)."""
    if ip.version != 4:
        return False
    if not ip.is_global:
        return False
    for r in EXCLUDED_IPV4:
        if ip in r:
            return False
    return True


def allowed_ipv4_networks():
    """Return the collapsed allowed IPv4 CIDRs (0.0.0.0/0 minus DENIED_IPV4)."""
    permitidas = [ipaddress.ip_network("0.0.0.0/0")]
    for d in DENIED_IPV4:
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
        if not is_ip_allowed(net.network_address):
            return False
        for denied in DENIED_IPV4:
            if net.overlaps(denied):
                return False
    return True


if __name__ == "__main__":
    import sys
    args = sys.argv[1:]
    if args and args[0] == "--check":
        sys.exit(0 if check_set(args[1:]) else 1)
    print(" ".join(allowed_ipv4_networks()))
