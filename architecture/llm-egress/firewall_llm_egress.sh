#!/bin/sh
# firewall_llm_egress.sh — nftables egress policy for the hcma-llm-egress UID.
#
# The dedicated inet hcma_llm_egreso table does not touch hcma_egreso or other
# rules. The output chain uses policy accept; rules drop traffic only for the
# selected UID, preventing an accidental host-wide outage.
# UDP/TCP 53 is allowed only to the designated IPv4 resolver; TCP 443 only to
# public global-unicast IPv4 addresses; all other traffic from this UID is dropped.
#
# Usage: sh firewall_llm_egress.sh apply|show|flush (root)
# Test overrides: HCMA_LLM_UID=<uid> HCMA_LLM_DNS=<ip> NFT=<path>
set -eu

NFT="${NFT:-/usr/sbin/nft}"
TABLE="hcma_llm_egreso"
LLM_UID="${HCMA_LLM_UID:-$(id -u hcma-llm-egress 2>/dev/null || true)}"

# Use the same address criteria as firewall_hcma_proxy.sh and hcma_proxy._ip_permitida.
GLOBAL_V4="1.0.0.0/8 101.0.0.0/8 102.0.0.0/7 104.0.0.0/5 11.0.0.0/8 112.0.0.0/5 12.0.0.0/6 120.0.0.0/6 124.0.0.0/7 126.0.0.0/8 128.0.0.0/2 16.0.0.0/4 193.0.0.0/8 194.0.0.0/7 196.0.0.0/7 199.0.0.0/8 2.0.0.0/7 200.0.0.0/5 208.0.0.0/4 32.0.0.0/3 4.0.0.0/6 64.0.0.0/3 8.0.0.0/7 96.0.0.0/6"

dns_resolver() {
  if [ -n "${HCMA_LLM_DNS:-}" ]; then echo "$HCMA_LLM_DNS"; return; fi
  awk '$1=="nameserver" && $2 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {print $2; exit}' /etc/resolv.conf
}

apply() {
  if [ -z "$LLM_UID" ]; then
    echo "ERROR: hcma-llm-egress does not exist and HCMA_LLM_UID is unset" >&2
    exit 1
  fi
  DNS="$(dns_resolver)"
  if [ -z "$DNS" ]; then
    echo "ERROR: no IPv4 nameserver in /etc/resolv.conf (set HCMA_LLM_DNS)" >&2
    exit 1
  fi
  # Idempotently recreate only this table.
  $NFT delete table inet "$TABLE" 2>/dev/null || true
  $NFT add table inet "$TABLE"
  $NFT add set inet "$TABLE" global_v4 '{ type ipv4_addr; flags interval; }'
  for r in $GLOBAL_V4; do
    $NFT add element inet "$TABLE" global_v4 "{ $r }"
  done
  $NFT add chain inet "$TABLE" egreso_llm '{ type filter hook output priority 0; policy accept; }'
  $NFT add rule inet "$TABLE" egreso_llm meta skuid "$LLM_UID" udp dport 53 ip daddr "$DNS" accept
  $NFT add rule inet "$TABLE" egreso_llm meta skuid "$LLM_UID" tcp dport 53 ip daddr "$DNS" accept
  $NFT add rule inet "$TABLE" egreso_llm meta skuid "$LLM_UID" tcp dport 443 ip daddr @global_v4 accept
  $NFT add rule inet "$TABLE" egreso_llm meta skuid "$LLM_UID" drop
  echo "OK: nftables $TABLE applied (default-deny only for UID $LLM_UID; DNS $DNS; other host traffic unchanged)"
}

case "${1:-apply}" in
  apply) apply ;;
  show)  $NFT list table inet "$TABLE" ;;
  flush) $NFT delete table inet "$TABLE" 2>/dev/null || true; echo "OK: table $TABLE removed" ;;
  *) echo "usage: $0 apply|show|flush" >&2; exit 2 ;;
esac
