#!/bin/sh
# firewall_mcp_egress.sh — egreso por UID del daemon hcma-mcp-egress (nftables, default-deny SOLO ese UID).
#
# Tabla PROPIA (inet hcma_mcp_egreso): NO toca hcma_egreso (proxy) ni hcma_llm_egreso ni el resto.
# policy accept en output + reglas por 'meta skuid <uid>' que terminan en drop SOLO para ese UID
# (lección 2026-11-15: NO usar 'policy drop' en output, corta internet a todo el host).
#
#   - udp/tcp 53 SOLO al resolver designado.
#   - tcp/443 SOLO a unicast global público IPv4 (mismo criterio: set generado por ip_global_v4.py).
#   - todo lo demás del UID: drop.
#
# Uso: sh firewall_mcp_egress.sh apply|show|flush   (root)
set -eu

NFT="${NFT:-/usr/sbin/nft}"
TABLA="hcma_mcp_egreso"
MCP_UID="${HCMA_MCP_UID:-$(id -u hcma-mcp-egress 2>/dev/null || true)}"

IP_GLOBAL_V4_PY="${IP_GLOBAL_V4_PY:-}"
if [ -z "$IP_GLOBAL_V4_PY" ]; then
  for _c in \
    "$(dirname "$0")/ip_global_v4.py" \
    "/usr/local/lib/hcma-mcp-egress/ip_global_v4.py" \
    "/var/lib/hcma-proxy/lib/ip_global_v4.py"; do
    if [ -f "$_c" ]; then IP_GLOBAL_V4_PY="$_c"; break; fi
  done
fi
GLOBAL_V4="$(python3 "$IP_GLOBAL_V4_PY" 2>/dev/null || true)"
if [ -z "$GLOBAL_V4" ]; then
  echo "ERROR: no se pudo generar global_v4 desde ip_global_v4.py" >&2
  exit 1
fi

dns_resolver() {
  if [ -n "${HCMA_MCP_DNS:-}" ]; then echo "$HCMA_MCP_DNS"; return; fi
  awk '$1=="nameserver" && $2 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {print $2; exit}' /etc/resolv.conf
}

apply() {
  if [ -z "$MCP_UID" ]; then
    echo "ERROR: no existe hcma-mcp-egress (y HCMA_MCP_UID no está seteado)" >&2
    exit 1
  fi
  DNS="$(dns_resolver)"
  if [ -z "$DNS" ]; then
    echo "ERROR: no hay nameserver IPv4 en /etc/resolv.conf (definí HCMA_MCP_DNS)" >&2
    exit 1
  fi
  $NFT delete table inet "$TABLA" 2>/dev/null || true
  $NFT add table inet "$TABLA"
  $NFT add set inet "$TABLA" global_v4 '{ type ipv4_addr; flags interval; }'
  for r in $GLOBAL_V4; do
    $NFT add element inet "$TABLA" global_v4 "{ $r }"
  done
  $NFT add chain inet "$TABLA" egreso_mcp '{ type filter hook output priority 0; policy accept; }'
  $NFT add rule inet "$TABLA" egreso_mcp meta skuid "$MCP_UID" udp dport 53 ip daddr "$DNS" accept
  $NFT add rule inet "$TABLA" egreso_mcp meta skuid "$MCP_UID" tcp dport 53 ip daddr "$DNS" accept
  $NFT add rule inet "$TABLA" egreso_mcp meta skuid "$MCP_UID" tcp dport 443 ip daddr @global_v4 accept
  $NFT add rule inet "$TABLA" egreso_mcp meta skuid "$MCP_UID" drop
  echo "OK: nftables $TABLA aplicada (default-deny SOLO uid $MCP_UID; DNS $DNS; resto intacto)"
}

case "${1:-apply}" in
  apply) apply ;;
  show)  $NFT list table inet "$TABLA" ;;
  flush) $NFT delete table inet "$TABLA" 2>/dev/null || true; echo "OK: tabla $TABLA eliminada" ;;
  *) echo "uso: $0 apply|show|flush" >&2; exit 2 ;;
esac
