#!/bin/sh
# firewall_hcma_proxy.sh — nftables egress policy for the hcma-proxy UID (FAIL-CLOSED).
#
# This kernel layer is independent of the process-level check in hcma_proxy._ip_allowed.
# The output chain keeps `policy accept` so the HOST is never blocked; a final UID-specific rule
# drops all remaining traffic from the proxy UID only.
#
# FAIL-CLOSED guarantees:
#   - The proxy UID is resolved with `id -u`; if the user is missing the script ABORTS (never
#     guesses 997 nor another UID).
#   - The DNS resolver is read from /etc/resolv.conf (override HCMA_PROXY_DNS), never hardcoded.
#   - The public-unicast set comes from a SINGLE root-owned generator (/etc/hcma/ip_global_v4.py);
#     its output is validated with `--check` (non-empty, all permitted CIDRs, no reserved overlap).
#   - The whole ruleset is applied atomically with `nft -f -`; the final `drop` rule is always in
#     the same transaction as the table.
#
# Subcommands:
#   apply  : apply the table (atomic, nft -f -)
#   check  : validate the generated ruleset with `nft -c -f -` WITHOUT applying (pre-deploy gate)
#   show   : list the table
#   flush  : remove the table
#
# Usage: sudo sh firewall_hcma_proxy.sh apply|check|show|flush
# Test overrides: HCMA_PROXY_UID=<uid> HCMA_PROXY_DNS=<ip> IP_GLOBAL_V4_PY=<path> NFT=<path>
set -eu

NFT="${NFT:-/usr/sbin/nft}"
TABLE="hcma_egreso"
IP_GLOBAL_V4_PY="${IP_GLOBAL_V4_PY:-/etc/hcma/ip_global_v4.py}"

dns_resolver() {
  if [ -n "${HCMA_PROXY_DNS:-}" ]; then echo "$HCMA_PROXY_DNS"; return; fi
  awk '$1=="nameserver" && $2 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {print $2; exit}' /etc/resolv.conf
}

generate_global_v4() {
  if [ ! -f "$IP_GLOBAL_V4_PY" ]; then
    echo "ERROR: generator $IP_GLOBAL_V4_PY not found (deploy it root-owned first)" >&2
    exit 1
  fi
  python3 "$IP_GLOBAL_V4_PY"
}

resolve() {
  # Fail closed on missing UID: do NOT fall back to a guessed number.
  PROXY_UID="${HCMA_PROXY_UID:-$(id -u hcma-proxy 2>/dev/null || true)}"
  if [ -z "$PROXY_UID" ]; then
    echo "ERROR: user hcma-proxy does not exist; refusing to apply a firewall for an unknown UID" >&2
    exit 1
  fi

  DNS="$(dns_resolver)"
  if [ -z "$DNS" ]; then
    echo "ERROR: no IPv4 nameserver in /etc/resolv.conf (set HCMA_PROXY_DNS)" >&2
    exit 1
  fi

  GLOBAL_V4="$(generate_global_v4)"
  if [ -z "$GLOBAL_V4" ]; then
    echo "ERROR: empty global_v4 set generated" >&2
    exit 1
  fi
  # Second line of defense: validate the generated set (non-empty, permitted CIDRs only).
  if ! python3 "$IP_GLOBAL_V4_PY" --check $GLOBAL_V4; then
    echo "ERROR: generated global_v4 set failed validation (reserved/denied range present?)" >&2
    exit 1
  fi
}

emit_ruleset() {
  echo "add table inet ${TABLE}"
  echo "add set inet ${TABLE} global_v4 { type ipv4_addr; flags interval; }"
  for r in ${GLOBAL_V4}; do
    echo "add element inet ${TABLE} global_v4 { ${r} }"
  done
  echo "add chain inet ${TABLE} egreso_proxy { type filter hook output priority 0; policy accept; }"
  echo "add rule inet ${TABLE} egreso_proxy meta skuid ${PROXY_UID} udp dport 53 ip daddr ${DNS} accept"
  echo "add rule inet ${TABLE} egreso_proxy meta skuid ${PROXY_UID} tcp dport 53 ip daddr ${DNS} accept"
  echo "add rule inet ${TABLE} egreso_proxy meta skuid ${PROXY_UID} tcp dport 443 ip daddr @global_v4 accept"
  echo "add rule inet ${TABLE} egreso_proxy meta skuid ${PROXY_UID} drop"
}

apply() {
  resolve
  # Remove the previous table (best-effort), then apply the new one ATOMICALLY. ExecStartPre runs
  # before the proxy starts, so this brief window has no live proxy traffic.
  "$NFT" delete table inet "$TABLE" 2>/dev/null || true
  emit_ruleset | "$NFT" -f -
  echo "OK: nftables ${TABLE} applied atomically (default-deny UID ${PROXY_UID}; DNS ${DNS})"
}

check() {
  # Pre-deploy gate: validate the FULL ruleset with `nft -c -f -` (real nftables parser) WITHOUT
  # applying. A syntax error here fails the deploy BEFORE the proxy starts.
  resolve
  emit_ruleset | "$NFT" -c -f -
  echo "OK: ${TABLE} ruleset válido (nft -c, sin aplicar)"
}

show() {
  "$NFT" list table inet "$TABLE"
}

flush_() {
  "$NFT" delete table inet "$TABLE" 2>/dev/null || true
  echo "OK: table $TABLE removed (other tables unaffected)"
}

case "${1:-apply}" in
  apply) apply ;;
  check) check ;;
  show) show ;;
  flush) flush_ ;;
  *) echo "usage: $0 apply|check|show|flush" >&2; exit 2 ;;
esac
