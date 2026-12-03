#!/bin/sh
# deploy.sh — install the governed LLM HTTPS egress daemon idempotently.
# SPDX-License-Identifier: Apache-2.0
#
# Creates the daemon user and group, installs root-owned code and configuration,
# provisions optional key custody, installs the systemd unit and dashboard
# drop-in, and verifies connectivity as the dashboard user.
#
# Usage: sudo sh architecture/llm-egress/deploy.sh
# Emergency direct mode requires a human decision: set
# HCMA_LLM_EGRESS_MODE=direct in /etc/hcma/dash.env and restart the dashboard.
# The Overview panel marks direct mode in red.
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "Re-running with sudo (root access required)..."
  exec sudo sh "$0" "$@"
fi

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
SCRIPTS="$REPO/architecture/scripts"
LIB="/usr/local/lib/hcma-llm-egress"
DASH_USER="${HCMA_DASH_USER:-${SUDO_USER:-$(logname 2>/dev/null || true)}}"
step() { echo ""; echo "=== $1 ==="; }

if [ -z "$DASH_USER" ] || ! id "$DASH_USER" >/dev/null 2>&1; then
  echo "ERROR: cannot determine dashboard user (set HCMA_DASH_USER)" >&2
  exit 1
fi
DASH_UID="$(id -u "$DASH_USER")"

step "[1/7] User and group"
getent group hcma-llm >/dev/null 2>&1 || groupadd --system hcma-llm
if ! id hcma-llm-egress >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin -g hcma-llm hcma-llm-egress
  echo "  created: hcma-llm-egress (uid $(id -u hcma-llm-egress))"
else
  echo "  ok: hcma-llm-egress (uid $(id -u hcma-llm-egress))"
fi

step "[2/7] Code → $LIB"
install -d -m 0755 -o root -g root "$LIB"
<<<<<<< HEAD
for f in llm_egress_daemon.py llm_egress_proto.py hcma_proxy.py; do
  install -m 0644 -o root -g root "$SCRIPTS/$f" "$LIB/$f"; echo "  copied $f"
=======
for f in llm_egress_daemon.py llm_egress_proto.py hcma_proxy.py ip_global_v4.py; do
  install -m 0644 -o root -g root "$SCRIPTS/$f" "$LIB/$f"; echo "  copiado $f"
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
done
install -m 0755 -o root -g root "$HERE/firewall_llm_egress.sh" "$LIB/firewall_llm_egress.sh"
echo "  copied firewall_llm_egress.sh"

step "[3/7] Config en /etc/hcma"
install -d -m 0755 /etc/hcma
printf 'HCMA_LLM_CLIENT_UIDS=%s\nHCMA_LLM_KEYS_DIR=/etc/hcma/llm-keys\nHCMA_LLM_EGRESS_CONFIG=/etc/hcma/llm-egress.json\n' "$DASH_UID" > /etc/hcma/llm-egress.env
chmod 0644 /etc/hcma/llm-egress.env
echo "  ok: llm-egress.env (authorized client: uid $DASH_UID = $DASH_USER)"
if [ ! -f /etc/hcma/llm-egress.json ]; then
  PYTHONPATH="$LIB" python3 -c "
import json, llm_egress_daemon as D
json.dump({'hosts': D.DEFAULT_HOSTS}, open('/etc/hcma/llm-egress.json', 'w'), indent=2)
open('/etc/hcma/llm-egress.json', 'a').write('\n')"
  chmod 0644 /etc/hcma/llm-egress.json
  echo "  created default allowlist (7 providers): /etc/hcma/llm-egress.json"
else
  echo "  ok: preserved existing allowlist (/etc/hcma/llm-egress.json)"
fi

step "[4/7] Key custody (optional)"
install -d -m 0700 -o hcma-llm-egress /etc/hcma/llm-keys
<<<<<<< HEAD
echo "  ok: /etc/hcma/llm-keys (0700, hcma-llm-egress only). To store a key: sh $HERE/hcma-key-custody.sh <host>"
=======
echo "  ok: /etc/hcma/llm-keys (0700, solo hcma-llm-egress). Para custodiar una key: sh $HERE/custodia.sh <host>"
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d

step "[5/7] systemd unit"
install -m 0644 "$HERE/hcma-llm-egress.service" /etc/systemd/system/hcma-llm-egress.service
echo "  ok: /etc/systemd/system/hcma-llm-egress.service"

step "[6/7] Dashboard: hcma-llm group + proxy mode"
install -d -m 0755 /etc/systemd/system/hcma-dashboard.service.d
printf '[Service]\nSupplementaryGroups=hcma-llm\n' > /etc/systemd/system/hcma-dashboard.service.d/llm-egress.conf
if [ -f /etc/hcma/dash.env ]; then
  grep -q '^HCMA_LLM_EGRESS_MODE=' /etc/hcma/dash.env || echo 'HCMA_LLM_EGRESS_MODE=proxy' >> /etc/hcma/dash.env
  echo "  ok: dash.env → $(grep '^HCMA_LLM_EGRESS_MODE=' /etc/hcma/dash.env)"
else
  echo "  WARNING: /etc/hcma/dash.env does not exist (the gateway still defaults to proxy mode)"
fi

step "[7/7] Startup and verification"
systemctl daemon-reload
systemctl enable hcma-llm-egress.service >/dev/null 2>&1 || true
systemctl restart hcma-llm-egress.service
for i in 1 2 3 4 5 6 7 8 9 10; do
  [ -S /run/hcma-llm-egress/llm.sock ] && break
  sleep 0.5
done
if systemctl is-active --quiet hcma-llm-egress.service; then
  echo "  ✅ hcma-llm-egress active"
else
  echo "  ❌ hcma-llm-egress failed to start. Log:" >&2
  journalctl -u hcma-llm-egress -n 25 --no-pager >&2 || true
  exit 1
fi
systemctl restart hcma-dashboard.service
sleep 1
# Test the real channel as the dashboard user in the hcma-llm group.
if sudo -u "$DASH_USER" -g hcma-llm env PYTHONPATH="$SCRIPTS" python3 -c "
import llm_egress_client as C, sys
r = C.ping()
print('  ping:', r)
sys.exit(0 if r.get('ok') else 1)"; then
  echo "  ✅ the dashboard can reach the daemon at /run/hcma-llm-egress/llm.sock"
else
  echo "  ⚠️  ping as $DASH_USER failed: inspect  journalctl -u hcma-llm-egress -n 40" >&2
fi
echo ""
echo "Done. Overview → LLM egress (gateway → proxy). Allowlist: /etc/hcma/llm-egress.json (root)."
echo "UID firewall: sudo sh $LIB/firewall_llm_egress.sh show"
