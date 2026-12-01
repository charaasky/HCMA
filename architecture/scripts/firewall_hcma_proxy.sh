#!/bin/sh
# firewall_hcma_proxy.sh — nftables egress policy for the hcma-proxy UID.
#
# This kernel enforcement layer is independent of the process-level check in
# hcma_proxy._ip_permitida. The output chain must use policy accept: a policy
# drop would block the entire host. A final UID-specific rule denies the proxy's
# remaining traffic without affecting other users.
#
# IPv4 policy: allow DNS only to the designated resolver and TCP/443 only to
# public global-unicast addresses; drop the proxy UID's remaining traffic.
#
# Usage: sudo sh firewall_hcma_proxy.sh apply|show|flush
set -eu

NFT="/usr/sbin/nft"
PROXY_UID="$(id -u hcma-proxy 2>/dev/null || echo 997)"
TABLE="hcma_egreso"
DNS_RESOLVER="192.168.1.1"

# Public global-unicast IPv4 ranges use the same criteria as hcma_proxy._ip_permitida:
# ipaddress.is_global excluding reserved ranges, collapsed from non-overlapping /8s.
GLOBAL_V4="1.0.0.0/8 101.0.0.0/8 102.0.0.0/7 104.0.0.0/5 11.0.0.0/8 112.0.0.0/5 12.0.0.0/6 120.0.0.0/6 124.0.0.0/7 126.0.0.0/8 128.0.0.0/2 16.0.0.0/4 193.0.0.0/8 194.0.0.0/7 196.0.0.0/7 199.0.0.0/8 2.0.0.0/7 200.0.0.0/5 208.0.0.0/4 32.0.0.0/3 4.0.0.0/6 64.0.0.0/3 8.0.0.0/7 96.0.0.0/6"

apply() {
  # Delete only this table; do not flush unrelated rulesets.
  $NFT delete table inet "$TABLE" 2>/dev/null || true
  $NFT add table inet "$TABLE"
  # Public global-unicast interval set.
  $NFT add set inet "$TABLE" global_v4 '{ type ipv4_addr; flags interval; }'
  for r in $GLOBAL_V4; do
    $NFT add element inet "$TABLE" global_v4 "{ $r }"
  done

  # Keep policy accept for the host; the final rule drops only proxy UID traffic.
  # Never set policy drop on the output hook: it would block the whole host.
  $NFT add chain inet "$TABLE" egreso_proxy '{ type filter hook output priority 0; policy accept; }'

  # DNS: only the designated resolver for the proxy UID.
  $NFT add rule inet "$TABLE" egreso_proxy meta skuid "$PROXY_UID" udp dport 53 ip daddr "$DNS_RESOLVER" accept
  $NFT add rule inet "$TABLE" egreso_proxy meta skuid "$PROXY_UID" tcp dport 53 ip daddr "$DNS_RESOLVER" accept

  # HTTPS: TCP/443 to public global-unicast addresses for the proxy UID.
  $NFT add rule inet "$TABLE" egreso_proxy meta skuid "$PROXY_UID" tcp dport 443 ip daddr @global_v4 accept

  # Default-deny applies only to the proxy UID; other host traffic is unaffected.
  $NFT add rule inet "$TABLE" egreso_proxy meta skuid "$PROXY_UID" drop

  echo "OK: nftables firewall applied (default-deny only for UID $PROXY_UID; host unaffected)"
}

show() {
  $NFT list ruleset
}

flush_() {
  $NFT delete table inet "$TABLE" 2>/dev/null || true
  echo "OK: table $TABLE removed (other tables unaffected)"
}

case "${1:-apply}" in
  apply) apply ;;
  show) show ;;
  flush) flush_ ;;
  *) echo "usage: $0 apply|show|flush"; exit 2 ;;
esac
