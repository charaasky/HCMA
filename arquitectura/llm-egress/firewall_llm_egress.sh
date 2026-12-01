#!/bin/sh
# firewall_llm_egress.sh — egreso por UID del daemon hcma-llm-egress (nftables, default-deny SOLO para ese UID).
#
# Tabla PROPIA (inet hcma_llm_egreso): NO toca 'hcma_egreso' (hcma-proxy) ni el resto del ruleset.
# (firewall_hcma_proxy.sh hacía 'flush ruleset' y se llevaba puestas las tablas ajenas; ahora solo
#  borra la suya.)
#
# LECCIÓN (incidente 2026-11-15): la cadena output NO usa 'policy drop' (cortaría internet a todo el
# host). Es 'policy accept' + reglas por 'meta skuid <uid>' que terminan en drop SOLO para ese UID.
#
#   - udp/tcp 53 SOLO al resolver designado (primer nameserver IPv4 de /etc/resolv.conf, o
#     HCMA_LLM_DNS).
#   - tcp/443 SOLO a unicast global público IPv4.
#   - todo lo demás del UID: drop.
#
# Uso: sh firewall_llm_egress.sh apply|show|flush      (root)
# Override para tests: HCMA_LLM_UID=<uid>  HCMA_LLM_DNS=<ip>  NFT=<ruta>
set -eu

NFT="${NFT:-/usr/sbin/nft}"
TABLA="hcma_llm_egreso"
LLM_UID="${HCMA_LLM_UID:-$(id -u hcma-llm-egress 2>/dev/null || true)}"

# mismo criterio que firewall_hcma_proxy.sh / hcma_proxy._ip_permitida (mantener sincronizados)
# Fuente única del criterio (hallazgos 8/17): set generado por ip_global_v4.py
# (is_global - exclusiones). Antes era un colapso de /8 hardcodeado con huecos (dejaba pasar
# 169.254/16 y 172.16/12) y sobrebloqueo (parte de 100.x/192.x/198.x).
IP_GLOBAL_V4_PY="${IP_GLOBAL_V4_PY:-}"
if [ -z "$IP_GLOBAL_V4_PY" ]; then
  for _c in \
    "$(dirname "$0")/ip_global_v4.py" \
    "/var/lib/hcma-llm-egress/lib/ip_global_v4.py" \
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
  if [ -n "${HCMA_LLM_DNS:-}" ]; then echo "$HCMA_LLM_DNS"; return; fi
  awk '$1=="nameserver" && $2 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {print $2; exit}' /etc/resolv.conf
}

apply() {
  if [ -z "$LLM_UID" ]; then
    echo "ERROR: no existe el usuario hcma-llm-egress (y HCMA_LLM_UID no está seteado)" >&2
    exit 1
  fi
  DNS="$(dns_resolver)"
  if [ -z "$DNS" ]; then
    echo "ERROR: no hay nameserver IPv4 en /etc/resolv.conf (definí HCMA_LLM_DNS)" >&2
    exit 1
  fi
  # idempotente: borrar SOLO nuestra tabla (si existe) y recrearla
  $NFT delete table inet "$TABLA" 2>/dev/null || true
  $NFT add table inet "$TABLA"
  $NFT add set inet "$TABLA" global_v4 '{ type ipv4_addr; flags interval; }'
  for r in $GLOBAL_V4; do
    $NFT add element inet "$TABLA" global_v4 "{ $r }"
  done
  $NFT add chain inet "$TABLA" egreso_llm '{ type filter hook output priority 0; policy accept; }'
  $NFT add rule inet "$TABLA" egreso_llm meta skuid "$LLM_UID" udp dport 53 ip daddr "$DNS" accept
  $NFT add rule inet "$TABLA" egreso_llm meta skuid "$LLM_UID" tcp dport 53 ip daddr "$DNS" accept
  $NFT add rule inet "$TABLA" egreso_llm meta skuid "$LLM_UID" tcp dport 443 ip daddr @global_v4 accept
  $NFT add rule inet "$TABLA" egreso_llm meta skuid "$LLM_UID" drop
  echo "OK: nftables $TABLA aplicada (default-deny SOLO uid $LLM_UID; DNS $DNS; resto del host intacto)"
}

case "${1:-apply}" in
  apply) apply ;;
  show)  $NFT list table inet "$TABLA" ;;
  flush) $NFT delete table inet "$TABLA" 2>/dev/null || true; echo "OK: tabla $TABLA eliminada" ;;
  *) echo "uso: $0 apply|show|flush" >&2; exit 2 ;;
esac
