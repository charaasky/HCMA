#!/usr/bin/env bash
# hcma-vm-provision.sh — runs INSIDE the clean VM (Ubuntu 24.04). Clones HCMA and runs
# the installation end to end, leaving a log and a completion marker.
#
# It can run in two ways:
#   1) Automatic (cloud-init / hcma-vm-test.sh): copied via SSH and run as `ubuntu`.
#   2) Manual:  ssh -p 2222 ubuntu@localhost 'bash -s' < hcma-vm-provision.sh
#
# Direct usage:  bash hcma-vm-provision.sh
set -euo pipefail

LOG="/var/log/hcma-install.log"
DONE="/home/ubuntu/hcma-test.done"

echo "=================================================================="
echo " HCMA VM TEST — clean installation"
echo " date: $(date -Is)  ·  host: $(hostname)"
echo "=================================================================="

# Re-run with sudo if not root (realistic path: ubuntu + sudo => SUDO_USER=ubuntu).
if [ "$(id -u)" -ne 0 ]; then
  echo "==> re-running with sudo"
  exec sudo bash "$0"
fi

# Reused image: a previous installation may leave services enabled and running at boot,
# occupying the dashboard port (8787) and contaminating the clean-install test.
# Stop them for a clean start and set port 8787, which hcma-vm-test.sh forwards
# from the host (host:8788 -> VM:8787, via hostfwd).
for svc in hcma-dashboard hcma-monitor hcma-proxy hcma-firecracker hcma-px-motor; do
  systemctl stop "$svc.service" 2>/dev/null || true
done
export HCMA_DASH_PORT=8787

echo "==> updating apt indexes"
apt-get update -y

echo "==> installing git (to clone HCMA)"
apt-get install -y git

echo "==> cloning HCMA into /opt/hcma"
# (revisión #187) clonar la rama por variable para validar el E2E verde ANTES del merge a main.
HCMA_BRANCH="${HCMA_BRANCH:-main}"
rm -rf /opt/hcma
git clone --depth 1 -b "$HCMA_BRANCH" https://github.com/charaasky/HCMA.git /opt/hcma

echo "==> running installer (preflight + steps 1..6)"
cd /opt/hcma
# El installer propaga el exit del health-check (fail-closed): en dev (skips) sale non-zero.
# El E2E debe correr IGUAL para reportar el estado real; no abortamos acá.
bash architecture/hcma-install.sh || true

echo ""
echo "==> health check"
bash architecture/setup/hcma-health-check.sh || true

echo ""
echo "==> service status"
for s in hcma-monitor hcma-proxy hcma-dashboard hcma-signer hcma-firecracker hcma-px-motor; do
  printf '  %-22s %s\n' "$s" "$(systemctl is-active "$s.service" 2>/dev/null || echo inactive)"
done

echo ""
echo "==> E2E checks (A–E: hardening block — firmas/signer, nft, ttyS0, ancla_firmada, negativos)"
bash architecture/vm/hcma-vm-e2e.sh

IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
if [ -f /etc/hcma/dash.env ]; then
  . /etc/hcma/dash.env
fi
DASH_PORT="${HCMA_DASH_PORT:-8787}"
echo ""
echo "=================================================================="
echo " INSTALLATION COMPLETE"
echo "   Dashboard: https://${IP}:${DASH_PORT}/"
echo "   Log:       $LOG"
echo "=================================================================="

touch "$DONE"
echo "completion marker: $DONE"
