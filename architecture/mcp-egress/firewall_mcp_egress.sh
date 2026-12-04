#!/bin/sh
# firewall_mcp_egress.sh — egreso por UID del daemon hcma-mcp-egress (nftables, default-deny SOLO ese UID, FAIL-CLOSED).
#
# Tabla PROPIA (inet hcma_mcp_egreso): NO toca hcma_egreso (proxy) ni hcma_llm_egreso ni el resto.
# policy accept en output + reglas por 'meta skuid <uid>' que terminan en drop SOLO para ese UID.
#
# FAIL-CLOSED: UID resuelto con `id -u` (aborta si falta); resolver desde /etc/resolv.conf
# (override HCMA_MCP_DNS); set público desde el generador root-owned ÚNICO /etc/hcma/ip_global_v4.py
# validado con `--check`; ruleset aplicado ATÓMICAMENTE con `nft -f -`. `check` valida con
# `nft -c -f -` sin aplicar.
#
# Uso: sh firewall_mcp_egress.sh apply|check|show|flush   (root)
# Overrides de test: HCMA_MCP_UID=<uid> HCMA_MCP_DNS=<ip> IP_GLOBAL_V4_PY=<path> NFT=<path>
set -eu

NFT="${NFT:-/usr/sbin/nft}"
TABLA="hcma_mcp_egreso"
IP_GLOBAL_V4_PY="${IP_GLOBAL_V4_PY:-/etc/hcma/ip_global_v4.py}"

dns_resolver() {
  if [ -n "${HCMA_MCP_DNS:-}" ]; then echo "$HCMA_MCP_DNS"; return; fi
  awk '$1=="nameserver" && $2 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {print $2; exit}' /etc/resolv.conf
}

generate_global_v4() {
  if [ ! -f "$IP_GLOBAL_V4_PY" ]; then
    echo "ERROR: no existe el generador $IP_GLOBAL_V4_PY (desplegalo root-owned primero)" >&2
    exit 1
  fi
  python3 "$IP_GLOBAL_V4_PY"
}

resolve() {
  MCP_UID="${HCMA_MCP_UID:-$(id -u hcma-mcp-egress 2>/dev/null || true)}"
  if [ -z "$MCP_UID" ]; then
    echo "ERROR: no existe hcma-mcp-egress (y HCMA_MCP_UID no está seteado)" >&2
    exit 1
  fi
  DNS="$(dns_resolver)"
  if [ -z "$DNS" ]; then
    echo "ERROR: no hay nameserver IPv4 en /etc/resolv.conf (definí HCMA_MCP_DNS)" >&2
    exit 1
  fi
  GLOBAL_V4="$(generate_global_v4)"
  if [ -z "$GLOBAL_V4" ]; then
    echo "ERROR: set global_v4 vacío" >&2
    exit 1
  fi
  if ! python3 "$IP_GLOBAL_V4_PY" --check $GLOBAL_V4; then
    echo "ERROR: el set global_v4 generado no pasó la validación" >&2
    exit 1
  fi
}

emit_ruleset() {
  echo "add table inet ${TABLA}"
  echo "add set inet ${TABLA} global_v4 { type ipv4_addr; flags interval; }"
  for r in ${GLOBAL_V4}; do
    echo "add element inet ${TABLA} global_v4 { ${r} }"
  done
  echo "add chain inet ${TABLA} egreso_mcp { type filter hook output priority 0; policy accept; }"
  echo "add rule inet ${TABLA} egreso_mcp meta skuid ${MCP_UID} udp dport 53 ip daddr ${DNS} accept"
  echo "add rule inet ${TABLA} egreso_mcp meta skuid ${MCP_UID} tcp dport 53 ip daddr ${DNS} accept"
  echo "add rule inet ${TABLA} egreso_mcp meta skuid ${MCP_UID} tcp dport 443 ip daddr @global_v4 accept"
  echo "add rule inet ${TABLA} egreso_mcp meta skuid ${MCP_UID} drop"
}

apply() {
  resolve
  "$NFT" delete table inet "$TABLA" 2>/dev/null || true
  emit_ruleset | "$NFT" -f -
  echo "OK: nftables ${TABLA} aplicada atómicamente (default-deny SOLO uid ${MCP_UID}; DNS ${DNS})"
}

check() {
  resolve
  emit_ruleset | "$NFT" -c -f -
  echo "OK: ${TABLA} ruleset válido (nft -c, sin aplicar)"
}

case "${1:-apply}" in
  apply) apply ;;
  check) check ;;
  show)  "$NFT" list table inet "$TABLA" ;;
  flush) "$NFT" delete table inet "$TABLA" 2>/dev/null || true; echo "OK: tabla $TABLA eliminada" ;;
  *) echo "uso: $0 apply|check|show|flush" >&2; exit 2 ;;
esac
