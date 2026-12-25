#!/bin/sh
# firewall_local_deny.sh — nftables default-DENY egress for the LOCAL-ONLY service UIDs
# (hcma-signer and hcma-monitor) + loopback-only for the dashboard (hcma-dash, #186).
# These services sign/store locally and must NEVER reach the network; if one of them is
# compromised, it still has no egress (defense in depth).
#
# Own inet table (hcma_local_deny): does NOT touch hcma_egreso (proxy), hcma_llm_egreso nor
# hcma_mcp_egreso. The output chain keeps `policy accept` so the HOST is never blocked; UID-specific
# rules drop all remaining traffic from the local-only UIDs only.
#
# FAIL-CLOSED: UIDs are resolved with `id -u` and the script ABORTS if a user is missing (never
# guesses 102/999). The whole ruleset is applied atomically with `nft -f -`; `check` validates
# with `nft -c -f -` without applying.
#
# Usage: sh firewall_local_deny.sh apply|check|show|flush   (root)
# Test overrides: HCMA_SIGNER_UID=<uid> HCMA_MONITOR_UID=<uid> NFT=<path>
set -eu

NFT="${NFT:-/usr/sbin/nft}"
TABLE="hcma_local_deny"

resolve() {
  SIGNER_UID="${HCMA_SIGNER_UID:-$(id -u hcma-signer 2>/dev/null || true)}"
  if [ -z "$SIGNER_UID" ]; then
    echo "ERROR: hcma-signer does not exist (set HCMA_SIGNER_UID)" >&2
    exit 1
  fi
  MONITOR_UID="${HCMA_MONITOR_UID:-$(id -u hcma-monitor 2>/dev/null || true)}"
  if [ -z "$MONITOR_UID" ]; then
    echo "ERROR: hcma-monitor does not exist (set HCMA_MONITOR_UID)" >&2
    exit 1
  fi
  DASH_UID="${HCMA_DASH_UID:-$(id -u hcma-dash 2>/dev/null || true)}"
  if [ -z "$DASH_UID" ]; then
    echo "ERROR: hcma-dash does not exist (set HCMA_DASH_UID)" >&2
    exit 1
  fi
}

# El reemplazo se hace en UNA SOLA transacción de `nft -f -`: `add table` (idempotente) +
# `flush table` (limpia lo viejo) + reglas. Si cualquier línea falla, nft revierte TODA la
# transacción y la tabla vieja queda intacta (fail-closed). Antes se hacía `delete table` en un
# comando y la carga en otro: si la carga fallaba, la tabla vieja ya estaba borrada (fail-open).
emit_ruleset() {
  echo "add table inet ${TABLE}"
  echo "flush table inet ${TABLE}"
  echo "add chain inet ${TABLE} egreso_local { type filter hook output priority 0; policy accept; }"
  echo "add rule inet ${TABLE} egreso_local meta skuid ${SIGNER_UID} drop"
  echo "add rule inet ${TABLE} egreso_local meta skuid ${MONITOR_UID} drop"
  # dashboard (#186): SOLO loopback, en AMBAS familias (IPv4 127.x e IPv6 ::1 via oifname "lo").
  # A diferencia de signer/monitor (default-deny total), el dashboard SIRVE en loopback y responde.
  echo "add rule inet ${TABLE} egreso_local meta skuid ${DASH_UID} oifname \"lo\" accept"
  echo "add rule inet ${TABLE} egreso_local meta skuid ${DASH_UID} drop"
}

apply() {
  resolve
  emit_ruleset | "$NFT" -f -
  echo "OK: nftables ${TABLE} applied atomically (default-deny signer=${SIGNER_UID} monitor=${MONITOR_UID} loopback-only dash=${DASH_UID})"
}

check() {
  resolve
  emit_ruleset | "$NFT" -c -f -
  echo "OK: ${TABLE} ruleset válido (nft -c, sin aplicar)"
}

show() {
  "$NFT" list table inet "$TABLE"
}

flush() {
  "$NFT" delete table inet "$TABLE" 2>/dev/null || true
  echo "OK: table $TABLE removed (other tables unaffected)"
}

case "${1:-apply}" in
  apply) apply ;;
  check) check ;;
  show) show ;;
  flush) flush ;;
  *) echo "usage: $0 apply|check|show|flush" >&2; exit 2 ;;
esac
