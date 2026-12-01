#!/usr/bin/env bash
# provision.sh — runs INSIDE the clean VM (Ubuntu 24.04). Clones HCMA and runs
# the installation end to end, leaving a log and a completion marker.
#
# It can run in two ways:
#   1) Automatic (cloud-init / run_vm_test.sh): copied via SSH and run as `ubuntu`.
#   2) Manual:  ssh -p 2222 ubuntu@localhost 'bash -s' < provision.sh
#
# Direct usage:  bash provision.sh
set -euo pipefail

LOG="/var/log/hcma-install.log"
DONE="/home/ubuntu/hcma-test.done"

echo "=================================================================="
echo " HCMA VM TEST — instalación desde cero"
echo " fecha: $(date -Is)  ·  host: $(hostname)"
echo "=================================================================="

# Re-run with sudo if not root (realistic path: ubuntu + sudo => SUDO_USER=ubuntu).
if [ "$(id -u)" -ne 0 ]; then
  echo "==> re-ejecutando con sudo"
  exec sudo bash "$0"
fi

# Reused image: a previous installation may leave services enabled and running at boot,
# occupying the dashboard port (8787) and contaminating the clean-install test.
# Stop them for a clean start and set port 8787, which run_vm_test.sh forwards
# from the host (host:8788 -> VM:8787, via hostfwd).
for svc in hcma-dashboard hcma-monitor hcma-proxy hcma-firecracker hcma-px-motor; do
  systemctl stop "$svc.service" 2>/dev/null || true
done
export HCMA_DASH_PORT=8787

echo "==> actualizando índices apt"
apt-get update -y

echo "==> instalando git (para clonar HCMA)"
apt-get install -y git

echo "==> clonando HCMA (rama main) en /opt/hcma"
rm -rf /opt/hcma
git clone --depth 1 https://github.com/charaasky/HMCA.git /opt/hcma

echo "==> ejecutando instalador (preflight + pasos 1..6)"
cd /opt/hcma
bash architecture/hcma-install.sh

echo ""
echo "==> verificación de salud"
bash architecture/setup/hcma-health-check.sh || true

echo ""
echo "==> estado de servicios"
for s in hcma-monitor hcma-proxy hcma-dashboard hcma-firecracker hcma-px-motor; do
  printf '  %-22s %s\n' "$s" "$(systemctl is-active "$s.service" 2>/dev/null || echo inactivo)"
done

IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
if [ -f /etc/hcma/dash.env ]; then
  . /etc/hcma/dash.env
fi
DASH_PORT="${HCMA_DASH_PORT:-8787}"
echo ""
echo "=================================================================="
echo " INSTALACIÓN COMPLETA"
echo "   Dashboard: https://${IP}:${DASH_PORT}/"
echo "   Log:       $LOG"
echo "=================================================================="

touch "$DONE"
echo "marcador de fin: $DONE"
