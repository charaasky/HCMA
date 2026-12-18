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

# (Fase 1.6) VMM activo: /etc/hcma/vmm.env (autoritativo) -> env -> firecracker.
VMM="${HCMA_VMM:-firecracker}"
if [ -f /etc/hcma/vmm.env ]; then
  . /etc/hcma/vmm.env
fi
case "$VMM" in
  cloud-hypervisor) VMM_BIN="/usr/bin/cloud-hypervisor"; VMM_UNIT="hcma-cloud-hypervisor.service" ;;
  *) VMM_BIN="/usr/bin/firecracker"; VMM_UNIT="hcma-firecracker.service" ;;
esac

id hcma-agent   >/dev/null 2>&1 && ok "hcma-agent   (uid $(id -u hcma-agent))"   || bad "hcma-agent"
id hcma-signer  >/dev/null 2>&1 && ok "hcma-signer  (uid $(id -u hcma-signer))"  || bad "hcma-signer"
id hcma-monitor >/dev/null 2>&1 && ok "hcma-monitor (uid $(id -u hcma-monitor))" || bad "hcma-monitor"
id hcma-proxy   >/dev/null 2>&1 && ok "hcma-proxy   (uid $(id -u hcma-proxy))"   || bad "hcma-proxy"
getent group hcma-red >/dev/null 2>&1 && ok "hcma-red group present" || bad "hcma-red group present"

# Hardware boundary: Firecracker replaces gVisor. gVisor remains legacy (informational).
[ -x "$VMM_BIN" ] \
  && ok "${VMM} installed ($VMM_BIN)" || bad "${VMM} installed ($VMM_BIN)"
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
systemctl is-enabled --quiet hcma-signer.service && ok "hcma-signer   enabled" || bad "hcma-signer   enabled"
if [ "${HCMA_SKIP_FIRECRACKER:-0}" = "1" ]; then
  echo "  · ${VMM_UNIT} omitted (dev mode, HCMA_SKIP_FIRECRACKER=1)"
else
  systemctl is-enabled --quiet "$VMM_UNIT" && ok "${VMM_UNIT} enabled" || bad "${VMM_UNIT} enabled"
fi
if [ "${HCMA_SKIP_PX_MOTOR:-0}" = "1" ]; then
  echo "  · hcma-px-motor omitted (dev mode, HCMA_SKIP_PX_MOTOR=1)"
else
  systemctl is-enabled --quiet hcma-px-motor.service && ok "hcma-px-motor enabled" || bad "hcma-px-motor enabled"
fi
systemctl is-enabled --quiet hcma-audit-watcher.service && ok "hcma-audit-watcher enabled" || bad "hcma-audit-watcher enabled"
systemctl is-enabled --quiet hcma-llm-egress.service && ok "hcma-llm-egress enabled" || bad "hcma-llm-egress enabled (sudo sh architecture/llm-egress/deploy.sh)"

[ -f /etc/hcma/publica.pin ] && ok "trust anchor pin present" || bad "pin present"

# Synchronization of repository and deployed signing modules (two copies: if they diverge,
# human signatures fail silently). cmp -s compares bytes directly.
SCRIPTS="$(cd "$(dirname "$0")/../scripts" && pwd)"
CRYPTO_SYNC=1
for m in action_governance.py asymmetric_signature.py epoch.py ablation.py signer_uid.py; do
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

# (#188) tamper-evidence en producción: exigir 'ancla_firmada' (checkpoint firmado), no solo
# 'consistencia_interna' (una reescritura coherente store+ancla recomputaría la cadena sin firma).
if [ -f /var/lib/hcma-monitor/store/memoria.db ]; then
  GARANTIA="$(HCMA_ANCLA_PATH=/var/lib/hcma-monitor/ancla.log \
    python3 "$SCRIPTS/hcma_audit.py" /var/lib/hcma-monitor/store/memoria.db --garantia 2>/dev/null || true)"
  if [ "$GARANTIA" = "ancla_firmada" ]; then
    ok "tamper-evidence: ancla firmada (checkpoint firmado)"
  else
    bad "tamper-evidence: garantia=${GARANTIA:-indeterminada} — producción exige 'ancla_firmada' (ceremonia CORTE / sign_anchor.py)"
  fi
fi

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
if [ "$dash_ok" -eq 1 ]; then
  ok "dashboard responds on :${DASH_PORT}"
else
  # Diagnóstico: reportar el puerto REAL del dashboard para no adivinar. Cubre el desfase
  # /etc/hcma/dash.env vs proceso en ejecución (p.ej. el puerto cambió y el servicio no se
  # reinició). Pista de remedio incluida.
  DASH_PID="$(systemctl show -p MainPID --value hcma-dashboard.service 2>/dev/null)"
  ACTUAL=""
  if [ -n "$DASH_PID" ] && [ "$DASH_PID" != "0" ]; then
    ACTUAL="$(ss -ltnp 2>/dev/null | awk -v pid="$DASH_PID" '$0 ~ ("pid=" pid ",") {print $4}' | sed 's/.*://' | sort -u | tr '\n' ' ')"
  fi
  if [ -n "$ACTUAL" ]; then
    bad "dashboard does not respond on :${DASH_PORT} (actually listening on: ${ACTUAL}— run: sudo systemctl restart hcma-dashboard)"
  else
    bad "dashboard does not respond on :${DASH_PORT} (no dashboard listener; run: sudo systemctl start hcma-dashboard)"
  fi
fi

echo ""
if [ "$FAIL" -eq 0 ]; then
  echo "HEALTH CHECK: OK"
else
  echo "HEALTH CHECK: FAILURES"
fi
exit "$FAIL"
