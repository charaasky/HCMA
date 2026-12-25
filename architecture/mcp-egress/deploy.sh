#!/bin/sh
# deploy.sh — install hcma-mcp-egress (governed MCP egress, tools/call). Idempotent.
# SPDX-License-Identifier: Apache-2.0
#
#  1) hcma-mcp-egress system user and hcma-mcp group (dynamic UID)
#  2) code in /usr/local/lib/hcma-mcp-egress (root:root 0644)
#  3) /etc/hcma/mcp-egress.env (authorized UIDs = dashboard UID)
#  4) /etc/hcma/mcp.json (server_id-to-network mapping and pinned tools, root-owned) and /etc/hcma/mcp-keys
#  5) systemd unit (UID-specific nftables firewall applied in ExecStartPre)
#  6) dashboard drop-in (hcma-mcp group) for socket access
#  7) start and verify through the actual channel
#
# Usage: sudo sh architecture/mcp-egress/deploy.sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "Re-running with sudo (root is required)..."
  exec sudo sh "$0" "$@"
fi

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
SCRIPTS="$REPO/architecture/scripts"
LIB="/usr/local/lib/hcma-mcp-egress"
# (#186/#220) el dashboard corre bajo el usuario de sistema hcma-dash; el default debe reflejar
# ese UID dedicado (no el operador humano que invoca sudo), o SO_PEERCRED dejaría al dashboard
# real fuera de HCMA_MCP_CLIENT_UIDS.
DASH_USER="${HCMA_DASH_USER:-hcma-dash}"
step() { echo ""; echo "=== $1 ==="; }

if [ -z "$DASH_USER" ] || ! id "$DASH_USER" >/dev/null 2>&1; then
  echo "ERROR: cannot determine the dashboard user (set HCMA_DASH_USER)" >&2
  exit 1
fi
DASH_UID="$(id -u "$DASH_USER")"

step "[1/7] User and group"
getent group hcma-mcp >/dev/null 2>&1 || groupadd --system hcma-mcp
if ! id hcma-mcp-egress >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin -g hcma-mcp hcma-mcp-egress
  echo "  created: hcma-mcp-egress (uid $(id -u hcma-mcp-egress))"
else
  echo "  ok: hcma-mcp-egress (uid $(id -u hcma-mcp-egress))"
fi

step "[2/7] Code → $LIB"
install -d -m 0755 -o root -g root "$LIB"
for f in mcp_egress_daemon.py mcp_egress_proto.py canonical_intent.py hcma_proxy.py ip_global_v4.py; do
  install -m 0644 -o root -g root "$SCRIPTS/$f" "$LIB/$f"; echo "  copied $f"
done
install -m 0755 -o root -g root "$HERE/firewall_mcp_egress.sh" "$LIB/firewall_mcp_egress.sh"
echo "  copied firewall_mcp_egress.sh"

step "[3/7] Configuration in /etc/hcma"
install -d -m 0755 /etc/hcma
install -m 0644 -o root -g root "$SCRIPTS/ip_global_v4.py" /etc/hcma/ip_global_v4.py
printf 'HCMA_MCP_CLIENT_UIDS=%s\nHCMA_MCP_KEYS_DIR=/etc/hcma/mcp-keys\nHCMA_MCP_EGRESS_CONFIG=/etc/hcma/mcp.json\n' "$DASH_UID" > /etc/hcma/mcp-egress.env
chmod 0644 /etc/hcma/mcp-egress.env
echo "  ok: mcp-egress.env (authorized client: uid $DASH_UID = $DASH_USER)"
if [ ! -f /etc/hcma/mcp.json ]; then
  printf '{\n  "servers": {},\n  "tools": {}\n}\n' > /etc/hcma/mcp.json
  chmod 0644 /etc/hcma/mcp.json
  echo "  created empty configuration (no pinned servers): /etc/hcma/mcp.json"
else
  echo "  ok: preserved existing configuration (/etc/hcma/mcp.json)"
fi

step "[4/7] Credential custody (optional)"
install -d -m 0700 -o hcma-mcp-egress /etc/hcma/mcp-keys
echo "  ok: /etc/hcma/mcp-keys (0700, hcma-mcp-egress only). Reference it using 'key_file' in mcp.json"

step "[5/7] Systemd unit"
install -m 0644 "$HERE/hcma-mcp-egress.service" /etc/systemd/system/hcma-mcp-egress.service
echo "  ok: /etc/systemd/system/hcma-mcp-egress.service"

step "[6/7] Dashboard: hcma-mcp group"
install -d -m 0755 /etc/systemd/system/hcma-dashboard.service.d
printf '[Service]\nSupplementaryGroups=hcma-mcp\n' > /etc/systemd/system/hcma-dashboard.service.d/mcp-egress.conf
echo "  ok: dashboard has hcma-mcp group (can access /run/hcma-mcp-egress/mcp.sock)"

step "[7/7] Startup and verification"
systemctl daemon-reload
systemctl enable hcma-mcp-egress.service >/dev/null 2>&1 || true
systemctl restart hcma-mcp-egress.service
for i in 1 2 3 4 5 6 7 8 9 10; do
  [ -S /run/hcma-mcp-egress/mcp.sock ] && break
  sleep 0.5
done
if systemctl is-active --quiet hcma-mcp-egress.service; then
  echo "  ✅ hcma-mcp-egress is active"
else
  echo "  ❌ hcma-mcp-egress failed to start. Log:" >&2
  journalctl -u hcma-mcp-egress -n 25 --no-pager >&2 || true
  exit 1
fi
if sudo -u "$DASH_USER" -g hcma-mcp env PYTHONPATH="$SCRIPTS" python3 -c "
import mcp_egress_client as C, sys
r = C.ping()
print('  ping:', r)
sys.exit(0 if r.get('ok') else 1)"; then
  echo "  ✅ the dashboard can reach the daemon through /run/hcma-mcp-egress/mcp.sock"
else
  echo "  ⚠️  ping as $DASH_USER failed; inspect journalctl -u hcma-mcp-egress -n 40" >&2
fi
echo ""
echo "==> Next: pin servers and tools in /etc/hcma/mcp.json and the governed catalog."
echo "    See architecture/mcp-egress/README.md"
