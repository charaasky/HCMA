#!/bin/sh
# hcma-health-check.sh — post-setup health check. Exit 0 = OK, 1 = failures.
# SPDX-License-Identifier: Apache-2.0
# Usage:  sudo sh hcma-health-check.sh   (also runs from hcma-setup.sh)
set -u

if [ "$(id -u)" -ne 0 ]; then
  exec sudo sh "$0" "$@"
fi

FAIL=0
ok()  { echo "  ✅ $1"; }
bad() { echo "  ❌ $1"; FAIL=1; }

echo "=== HCMA health check ==="

# Actual dashboard port (may differ from 8787 if it was occupied during installation).
if [ -f /etc/hcma/dash.env ]; then
  . /etc/hcma/dash.env
fi
DASH_PORT="${HCMA_DASH_PORT:-8787}"

id hcma-agent   >/dev/null 2>&1 && ok "hcma-agent   (uid $(id -u hcma-agent))"   || bad "hcma-agent"
id hcma-signer  >/dev/null 2>&1 && ok "hcma-signer  (uid $(id -u hcma-signer))"  || bad "hcma-signer"
id hcma-monitor >/dev/null 2>&1 && ok "hcma-monitor (uid $(id -u hcma-monitor))" || bad "hcma-monitor"
id hcma-proxy   >/dev/null 2>&1 && ok "hcma-proxy   (uid $(id -u hcma-proxy))"   || bad "hcma-proxy"
getent group hcma-red >/dev/null 2>&1 && ok "hcma-red group present" || bad "hcma-red group present"

# Hardware boundary: Firecracker replaces gVisor. gVisor remains legacy (informational).
[ -x /usr/bin/firecracker ] \
  && ok "firecracker installed (/usr/bin/firecracker)" || bad "firecracker installed (/usr/bin/firecracker)"
[ -f /var/lib/hcma-firecracker/vmlinux ] \
  && ok "guest vmlinux present" || bad "guest vmlinux present (/var/lib/hcma-firecracker/vmlinux)"
[ -f /var/lib/hcma-firecracker/rootfs.ext4 ] \
  && ok "guest rootfs present" || bad "guest rootfs present (/var/lib/hcma-firecracker/rootfs.ext4)"
runsc --version >/dev/null 2>&1 \
  && ok "runsc (gVisor) present (legacy)" \
  || echo "  · legacy gVisor not installed (expected after Firecracker cutover)"

systemctl is-enabled --quiet hcma-monitor.service  && ok "hcma-monitor  enabled" || bad "hcma-monitor  enabled"
systemctl is-enabled --quiet hcma-proxy.service    && ok "hcma-proxy    enabled" || bad "hcma-proxy    enabled"
systemctl is-enabled --quiet hcma-dashboard.service && ok "hcma-dashboard enabled" || bad "hcma-dashboard enabled"
systemctl is-enabled --quiet hcma-firecracker.service && ok "hcma-firecracker enabled" || bad "hcma-firecracker enabled"
systemctl is-enabled --quiet hcma-px-motor.service && ok "hcma-px-motor enabled" || bad "hcma-px-motor enabled"
systemctl is-enabled --quiet hcma-audit-watcher.service && ok "hcma-audit-watcher enabled" || bad "hcma-audit-watcher enabled"
systemctl is-enabled --quiet hcma-llm-egress.service && ok "hcma-llm-egress enabled" || bad "hcma-llm-egress enabled (sudo sh arquitectura/llm-egress/deploy.sh)"

[ -f /etc/hcma/publica.pin ] && ok "trust anchor pin present" || bad "pin present"

# Synchronization of repository and deployed signing modules (two copies: if they diverge,
# human signatures fail silently). cmp -s compares bytes directly.
SCRIPTS="$(cd "$(dirname "$0")/../scripts" && pwd)"
CRYPTO_SYNC=1
for m in gobernanza_accion.py asymmetric_signature.py epoca.py ablation.py signer_uid.py; do
  if [ ! -f "${SCRIPTS}/${m}" ] || [ ! -f "/var/lib/hcma-monitor/lib/${m}" ]; then
    echo "  · ${m} missing (repository or deployed copy)"
    CRYPTO_SYNC=0
  elif ! cmp -s "${SCRIPTS}/${m}" "/var/lib/hcma-monitor/lib/${m}"; then
    echo "  · ${m} differs (repository vs /var/lib/hcma-monitor/lib)"
    CRYPTO_SYNC=0
  fi
done
if [ "$CRYPTO_SYNC" -eq 1 ]; then
  ok "signing modules in sync (repository == deployed copy)"
else
  bad "signing modules in sync (redeploy: sudo sh deploy_monitor_lib.sh)"
fi

[ -f /var/lib/hcma-monitor/store/memoria.db ] \
  && ok "monitor store present" \
  || bad "monitor store present (is the cutover ceremony missing?)"

# UID boundary: the AGENT must not be able to read the signer's private key.
if su -s /bin/sh hcma-agent -c 'cat /var/lib/hcma-signer/humano_ed25519.key' >/dev/null 2>&1; then
  bad "agent can read signer private key (boundary BROKEN)"
else
  ok "agent cannot read signer private key (boundary active)"
fi

# The dashboard may take a few seconds to bind after startup (Python + TLS).
# Retry for up to ~12s before marking failure to avoid a false negative.
dash_ok=0
for _ in 1 2 3 4 5 6; do
  if curl -skS -o /dev/null --max-time 3 https://localhost:${DASH_PORT}/; then
    dash_ok=1
    break
  fi
  sleep 2
done
[ "$dash_ok" -eq 1 ] \
  && ok "dashboard responds on :${DASH_PORT}" || bad "dashboard does not respond on :${DASH_PORT}"

echo ""
if [ "$FAIL" -eq 0 ]; then
  echo "HEALTH CHECK: OK"
else
  echo "HEALTH CHECK: FAILURES"
fi
exit "$FAIL"
