#!/bin/sh
# firewall_mcp_egress.sh — UID-specific default-deny nftables policy for hcma-mcp-egress.
#
# The dedicated inet hcma_mcp_egreso table does not modify the proxy, LLM-egress,
# or unrelated rules. The output chain accepts by default and drops remaining traffic
# only for the selected UID.
#
# Resolve the UID with id -u (fail closed if missing), discover DNS via /etc/resolv.conf
# unless HCMA_MCP_DNS overrides it, and validate the public address set produced by the
# root-owned /etc/hcma/ip_global_v4.py using --check. The apply command deletes this table
# and loads a replacement ruleset; check validates with nft -c -f - without applying it.
#
# Usage: sh firewall_mcp_egress.sh apply|check|show|flush (root)
# Test overrides: HCMA_MCP_UID=<uid> HCMA_MCP_DNS=<ip> IP_GLOBAL_V4_PY=<path> NFT=<path>
set -eu

NFT="${NFT:-/usr/sbin/nft}"
TABLE="hcma_mcp_egreso"
IP_GLOBAL_V4_PY="${IP_GLOBAL_V4_PY:-/etc/hcma/ip_global_v4.py}"

dns_resolver() {
  if [ -n "${HCMA_MCP_DNS:-}" ]; then echo "$HCMA_MCP_DNS"; return; fi
  awk '$1=="nameserver" && $2 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {print $2; exit}' /etc/resolv.conf
}

generate_global_v4() {
  if [ ! -f "$IP_GLOBAL_V4_PY" ]; then
    echo "ERROR: generator $IP_GLOBAL_V4_PY does not exist (deploy it as root-owned first)" >&2
    exit 1
  fi
  python3 "$IP_GLOBAL_V4_PY"
}

resolve() {
  MCP_UID="${HCMA_MCP_UID:-$(id -u hcma-mcp-egress 2>/dev/null || true)}"
  if [ -z "$MCP_UID" ]; then
    echo "ERROR: hcma-mcp-egress does not exist and HCMA_MCP_UID is unset" >&2
    exit 1
  fi
  DNS="$(dns_resolver)"
  if [ -z "$DNS" ]; then
    echo "ERROR: no IPv4 nameserver in /etc/resolv.conf (set HCMA_MCP_DNS)" >&2
    exit 1
  fi
  GLOBAL_V4="$(generate_global_v4)"
  if [ -z "$GLOBAL_V4" ]; then
    echo "ERROR: global_v4 set is empty" >&2
    exit 1
  fi
  if ! python3 "$IP_GLOBAL_V4_PY" --check $GLOBAL_V4; then
    echo "ERROR: generated global_v4 set failed validation" >&2
    exit 1
  fi
}

emit_ruleset() {
  echo "add table inet ${TABLE}"
  echo "add set inet ${TABLE} global_v4 { type ipv4_addr; flags interval; }"
  for r in ${GLOBAL_V4}; do
    echo "add element inet ${TABLE} global_v4 { ${r} }"
  done
  echo "add chain inet ${TABLE} egreso_mcp { type filter hook output priority 0; policy accept; }"
  echo "add rule inet ${TABLE} egreso_mcp meta skuid ${MCP_UID} udp dport 53 ip daddr ${DNS} accept"
  echo "add rule inet ${TABLE} egreso_mcp meta skuid ${MCP_UID} tcp dport 53 ip daddr ${DNS} accept"
  echo "add rule inet ${TABLE} egreso_mcp meta skuid ${MCP_UID} tcp dport 443 ip daddr @global_v4 accept"
  echo "add rule inet ${TABLE} egreso_mcp meta skuid ${MCP_UID} drop"
}

apply() {
  resolve
  "$NFT" delete table inet "$TABLE" 2>/dev/null || true
  emit_ruleset | "$NFT" -f -
  echo "OK: nftables ${TABLE} applied (default-deny only for UID ${MCP_UID}; DNS ${DNS})"
}

check() {
  resolve
  emit_ruleset | "$NFT" -c -f -
  echo "OK: ${TABLE} ruleset valid (nft -c, not applied)"
}

case "${1:-apply}" in
  apply) apply ;;
  check) check ;;
  show)  "$NFT" list table inet "$TABLE" ;;
  flush) "$NFT" delete table inet "$TABLE" 2>/dev/null || true; echo "OK: table $TABLE removed" ;;
  *) echo "usage: $0 apply|check|show|flush" >&2; exit 2 ;;
esac
