#!/bin/sh
# firewall_llm_egress.sh — nftables egress policy for the hcma-llm-egress UID (FAIL-CLOSED).
#
# The dedicated inet hcma_llm_egreso table does not touch hcma_egreso or other rules. The output
# chain uses policy accept (never blocks the host); rules drop traffic only for the selected UID.
#
# FAIL-CLOSED: UID is resolved with `id -u` and aborts if missing; the resolver is read from
# /etc/resolv.conf (override HCMA_LLM_DNS); the public-unicast set comes from the single root-owned
# generator /etc/hcma/ip_global_v4.py and is validated with `--check`; the whole ruleset is applied
# atomically with `nft -f -`. `check` validates the ruleset with `nft -c -f -` without applying.
#
# Usage: sh firewall_llm_egress.sh apply|check|show|flush (root)
# Test overrides: HCMA_LLM_UID=<uid> HCMA_LLM_DNS=<ip> IP_GLOBAL_V4_PY=<path> NFT=<path>
set -eu

NFT="${NFT:-/usr/sbin/nft}"
TABLE="hcma_llm_egreso"
IP_GLOBAL_V4_PY="${IP_GLOBAL_V4_PY:-/etc/hcma/ip_global_v4.py}"

dns_resolver() {
  if [ -n "${HCMA_LLM_DNS:-}" ]; then echo "$HCMA_LLM_DNS"; return; fi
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
  LLM_UID="${HCMA_LLM_UID:-$(id -u hcma-llm-egress 2>/dev/null || true)}"
  if [ -z "$LLM_UID" ]; then
    echo "ERROR: hcma-llm-egress does not exist and HCMA_LLM_UID is unset" >&2
    exit 1
  fi
  DNS="$(dns_resolver)"
  if [ -z "$DNS" ]; then
    echo "ERROR: no IPv4 nameserver in /etc/resolv.conf (set HCMA_LLM_DNS)" >&2
    exit 1
  fi
  GLOBAL_V4="$(generate_global_v4)"
  if [ -z "$GLOBAL_V4" ]; then
    echo "ERROR: empty global_v4 set generated" >&2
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
  echo "add chain inet ${TABLE} egreso_llm { type filter hook output priority 0; policy accept; }"
  echo "add rule inet ${TABLE} egreso_llm meta skuid ${LLM_UID} udp dport 53 ip daddr ${DNS} accept"
  echo "add rule inet ${TABLE} egreso_llm meta skuid ${LLM_UID} tcp dport 53 ip daddr ${DNS} accept"
  echo "add rule inet ${TABLE} egreso_llm meta skuid ${LLM_UID} tcp dport 443 ip daddr @global_v4 accept"
  echo "add rule inet ${TABLE} egreso_llm meta skuid ${LLM_UID} drop"
}

apply() {
  resolve
  "$NFT" delete table inet "$TABLE" 2>/dev/null || true
  emit_ruleset | "$NFT" -f -
  echo "OK: nftables ${TABLE} applied atomically (default-deny UID ${LLM_UID}; DNS ${DNS})"
}

check() {
  resolve
  emit_ruleset | "$NFT" -c -f -
  echo "OK: ${TABLE} ruleset válido (nft -c, sin aplicar)"
}

case "${1:-apply}" in
  apply) apply ;;
  check) check ;;
  show)  "$NFT" list table inet "$TABLE" ;;
  flush) "$NFT" delete table inet "$TABLE" 2>/dev/null || true; echo "OK: table $TABLE removed" ;;
  *) echo "usage: $0 apply|check|show|flush" >&2; exit 2 ;;
esac
