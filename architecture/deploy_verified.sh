#!/bin/sh
# deploy_verified.sh — re-deploy VERIFICADO de los artefactos de seguridad de HCMA.
#
# Pensado para correr en el HOST (con sudo) sobre una instalación HCMA ya existente
# (usuarios hcma-* creados por hcma-install.sh). Para una instalación FRESCA usá:
#     sudo sh architecture/hcma-install.sh
#
# Qué hace, con checks intermedios y fail-closed (set -eu):
#   [1] valida la sintaxis nft de los 3 firewalls con `nft -c` (SIN aplicar).
#   [2] despliega el generador root-owned y el firewall del proxy a /etc/hcma.
#   [3] despliega las libs (monitor + proxy) con sus módulos actualizados.
#   [4] instala las unidades systemd (hcma-monitor + hcma-proxy) y daemon-reload.
#   [5] aplica el firewall (atómico) y muestra la tabla.
#
# Uso:   sudo sh architecture/deploy_verified.sh
set -eu

REPO="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPTS="$REPO/architecture/scripts"
ETC="/etc/hcma"

step() { echo ""; echo "=================================================="; echo " $1"; echo "=================================================="; }

# ── [0] preflight ────────────────────────────────────────────────────────────
step "[0/5] Preflight"
if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: requiere root. Ejecutá: sudo sh architecture/deploy_verified.sh" >&2
  exit 1
fi
for c in nft python3 sh install systemctl; do
  command -v "$c" >/dev/null 2>&1 || { echo "ERROR: falta '$c' en PATH" >&2; exit 1; }
done
# los usuarios deben existir (creados por hcma-install.sh)
for u in hcma-monitor hcma-proxy; do
  id "$u" >/dev/null 2>&1 || { echo "ERROR: usuario '$u' no existe; corré hcma-install.sh primero" >&2; exit 1; }
done
echo "  ok: root + nft/python3/systemctl + usuarios hcma-monitor/hcma-proxy"

# ── [1] sintaxis de los firewalls (nft -c, sin aplicar) ──────────────────────
step "[1/5] Validar sintaxis nft (nft -c, sin aplicar)"
sh "$SCRIPTS/firewall_hcma_proxy.sh" check
sh "$SCRIPTS/firewall_local_deny.sh" check
[ -f "$REPO/architecture/llm-egress/firewall_llm_egress.sh" ] && sh "$REPO/architecture/llm-egress/firewall_llm_egress.sh" check
[ -f "$REPO/architecture/mcp-egress/firewall_mcp_egress.sh" ] && sh "$REPO/architecture/mcp-egress/firewall_mcp_egress.sh" check

# ── [2] desplegar generador + firewall root-owned ────────────────────────────
step "[2/5] Desplegar generador + firewall a $ETC"
install -d -m 0755 "$ETC"
install -m 0644 -o root -g root "$SCRIPTS/ip_global_v4.py" "$ETC/ip_global_v4.py"
install -m 0755 -o root -g root "$SCRIPTS/firewall_hcma_proxy.sh" "$ETC/firewall_hcma_proxy.sh"
install -m 0755 -o root -g root "$SCRIPTS/firewall_local_deny.sh" "$ETC/firewall_local_deny.sh"
echo "  ok: $ETC/ip_global_v4.py (0644 root) + $ETC/firewall_hcma_proxy.sh + $ETC/firewall_local_deny.sh (0755 root)"

# ── [3] desplegar libs ───────────────────────────────────────────────────────
step "[3/5] Desplegar libs (monitor + proxy)"
sh "$SCRIPTS/deploy_monitor_lib.sh"
sh "$SCRIPTS/deploy_proxy_lib.sh"

# ── [4] unidades systemd ─────────────────────────────────────────────────────
step "[4/5] systemd units"
install -m 0644 "$SCRIPTS/hcma-monitor.service" /etc/systemd/system/hcma-monitor.service
install -m 0644 "$SCRIPTS/hcma-proxy.service" /etc/systemd/system/hcma-proxy.service
systemctl daemon-reload

# ── [5] aplicar firewall + verificar ─────────────────────────────────────────
step "[5/5] Aplicar firewall + verificar tabla"
sh "$ETC/firewall_hcma_proxy.sh" apply
sh "$ETC/firewall_local_deny.sh" apply
sh "$ETC/firewall_hcma_proxy.sh" show | head -20

echo ""
echo "OK: deploy verificado completo."
echo "  Reiniciá los servicios:"
echo "    systemctl restart hcma-monitor.service hcma-proxy.service"
echo "  y verificá:"
echo "    systemctl status hcma-monitor hcma-proxy"
