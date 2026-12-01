#!/bin/sh
# firewall_hcma_proxy.sh — firewall nftables de egreso POR UID del proxy (hcma-proxy; UID resuelto con id -u, ver /etc/hcma/uids.env).
#
# Dictamen Fable (fable_proxy_red_fable.md §2): "el default-deny real va en kernel: nftables por
# UID del proxy, solo tcp/443 a rangos globales y DNS solo al resolver designado."
#
# El firewall en CÓDIGO (hcma_proxy._ip_permitida) es defensa en profundidad; ESTA es la capa de
# enforcement en kernel independiente del proceso.
#
# ⚠️ LECCIÓN (incidente 2026-11-15): la cadena output NO debe usar 'policy drop', porque el hook
# output aplica a TODO el egreso del host, no solo al UID del proxy. 'policy drop' cortó internet
# a toda la máquina. El diseño correcto es policy ACCEPT + una regla final 'skuid <proxy> drop'
# que restringe SOLO al proxy. No reintroducir 'policy drop' en output.
#
# Política (v1, IPv4-only):
#   - host normal: sin cambios (policy accept).
#   - UID del proxy (hcma-proxy, resuelto con id -u):
#       * udp/53 y tcp/53 SOLO al resolver designado (DNS).
#       * tcp/443 SOLO a unicast global IPv4 público.
#       * el resto se dropea (default-deny SOLO para el proxy).
#
# Uso:  sudo sh firewall_hcma_proxy.sh apply|show|flush
set -eu

NFT="/usr/sbin/nft"
PROXY_UID="$(id -u hcma-proxy 2>/dev/null || echo 997)"
TABLA="hcma_egreso"
DNS_RESOLVER="192.168.1.1"

# Rangos IPv4 de unicast global PÚBLICO (mismo criterio que hcma_proxy._ip_permitida:
# is_global del módulo ipaddress, restando reservados). Generado por colapso de /8 no solapados.
# Fuente única del criterio (hallazgos 8/17): set generado por ip_global_v4.py
# (is_global - exclusiones). Antes era un colapso de /8 hardcodeado con huecos (dejaba pasar
# 169.254/16 y 172.16/12) y sobrebloqueo (parte de 100.x/192.x/198.x).
IP_GLOBAL_V4_PY="${IP_GLOBAL_V4_PY:-}"
if [ -z "$IP_GLOBAL_V4_PY" ]; then
  for _c in \
    "$(dirname "$0")/ip_global_v4.py" \
    "/var/lib/hcma-proxy/lib/ip_global_v4.py"; do
    if [ -f "$_c" ]; then IP_GLOBAL_V4_PY="$_c"; break; fi
  done
fi
GLOBAL_V4="$(python3 "$IP_GLOBAL_V4_PY" 2>/dev/null || true)"
if [ -z "$GLOBAL_V4" ]; then
  echo "ERROR: no se pudo generar global_v4 desde ip_global_v4.py" >&2
  exit 1
fi

apply() {
  # borra SOLO nuestra tabla (antes 'flush ruleset' se llevaba puestas las tablas ajenas, p. ej. hcma_llm_egreso)
  $NFT delete table inet "$TABLA" 2>/dev/null || true
  $NFT add table inet "$TABLA"
  # set de unicast global público (interval)
  $NFT add set inet "$TABLA" global_v4 '{ type ipv4_addr; flags interval; }'
  for r in $GLOBAL_V4; do
    $NFT add element inet "$TABLA" global_v4 "{ $r }"
  done

  # Cadena de egreso. IMPORTANTE (bug corregido): policy debe ser ACCEPT para el host normal.
  # El default-deny se aplica SOLO al UID del proxy con una regla final 'skuid 997 drop'.
  # NUNCA usar 'policy drop' en output hook: bloquearía TODO el egreso del host, no solo el proxy.
  $NFT add chain inet "$TABLA" egreso_proxy '{ type filter hook output priority 0; policy accept; }'

  # DNS: solo al resolver designado (solo el proxy)
  $NFT add rule inet "$TABLA" egreso_proxy meta skuid "$PROXY_UID" udp dport 53 ip daddr "$DNS_RESOLVER" accept
  $NFT add rule inet "$TABLA" egreso_proxy meta skuid "$PROXY_UID" tcp dport 53 ip daddr "$DNS_RESOLVER" accept

  # HTTPS: tcp/443 solo a unicast global público (solo el proxy)
  $NFT add rule inet "$TABLA" egreso_proxy meta skuid "$PROXY_UID" tcp dport 443 ip daddr @global_v4 accept

  # Default-deny SOLO para el proxy: todo lo demás del UID del proxy se dropea.
  # El resto del host (otros UIDs) NO es tocado (policy accept).
  $NFT add rule inet "$TABLA" egreso_proxy meta skuid "$PROXY_UID" drop

  echo "OK: firewall nftables aplicado (default-deny SOLO UID $PROXY_UID; host intacto)"
}

show() {
  $NFT list ruleset
}

flush_() {
  $NFT delete table inet "$TABLA" 2>/dev/null || true
  echo "OK: tabla $TABLA eliminada (otras tablas intactas)"
}

case "${1:-apply}" in
  apply) apply ;;
  show) show ;;
  flush) flush_ ;;
  *) echo "uso: $0 apply|show|flush"; exit 2 ;;
esac
