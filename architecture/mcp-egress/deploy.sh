#!/bin/sh
# deploy.sh — instala hcma-mcp-egress (egreso MCP gobernado, tools/call). Idempotente.
# SPDX-License-Identifier: Apache-2.0
#
#  1) usuario de sistema hcma-mcp-egress + grupo hcma-mcp (UID dinámico)
#  2) código en /usr/local/lib/hcma-mcp-egress (root:root 0644)
#  3) /etc/hcma/mcp-egress.env (UIDs autorizados = UID del dashboard)
#  4) /etc/hcma/mcp.json (mapa server_id->red + tools PINEADAS, root-owned) y /etc/hcma/mcp-keys
#  5) unidad systemd (el firewall nft por UID se aplica en ExecStartPre)
#  6) drop-in del dashboard (grupo hcma-mcp) para alcanzar el socket
#  7) arranca y verifica por el canal real
#
# Uso:  sudo sh architecture/mcp-egress/deploy.sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "Re-ejecutando con sudo (necesito root)..."
  exec sudo sh "$0" "$@"
fi

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
SCRIPTS="$REPO/architecture/scripts"
LIB="/usr/local/lib/hcma-mcp-egress"
DASH_USER="${HCMA_DASH_USER:-${SUDO_USER:-$(logname 2>/dev/null || true)}}"
paso() { echo ""; echo "=== $1 ==="; }

if [ -z "$DASH_USER" ] || ! id "$DASH_USER" >/dev/null 2>&1; then
  echo "ERROR: no pude determinar el usuario del dashboard (definí HCMA_DASH_USER)" >&2
  exit 1
fi
DASH_UID="$(id -u "$DASH_USER")"

paso "[1/7] Usuario y grupo"
getent group hcma-mcp >/dev/null 2>&1 || groupadd --system hcma-mcp
if ! id hcma-mcp-egress >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin -g hcma-mcp hcma-mcp-egress
  echo "  creado: hcma-mcp-egress (uid $(id -u hcma-mcp-egress))"
else
  echo "  ok: hcma-mcp-egress (uid $(id -u hcma-mcp-egress))"
fi

paso "[2/7] Código → $LIB"
install -d -m 0755 -o root -g root "$LIB"
for f in mcp_egress_daemon.py mcp_egress_proto.py canonical_intent.py hcma_proxy.py ip_global_v4.py; do
  install -m 0644 -o root -g root "$SCRIPTS/$f" "$LIB/$f"; echo "  copiado $f"
done
install -m 0755 -o root -g root "$HERE/firewall_mcp_egress.sh" "$LIB/firewall_mcp_egress.sh"
echo "  copiado firewall_mcp_egress.sh"

paso "[3/7] Config en /etc/hcma"
install -d -m 0755 /etc/hcma
install -m 0644 -o root -g root "$SCRIPTS/ip_global_v4.py" /etc/hcma/ip_global_v4.py
printf 'HCMA_MCP_CLIENT_UIDS=%s\nHCMA_MCP_KEYS_DIR=/etc/hcma/mcp-keys\nHCMA_MCP_EGRESS_CONFIG=/etc/hcma/mcp.json\n' "$DASH_UID" > /etc/hcma/mcp-egress.env
chmod 0644 /etc/hcma/mcp-egress.env
echo "  ok: mcp-egress.env (cliente autorizado: uid $DASH_UID = $DASH_USER)"
if [ ! -f /etc/hcma/mcp.json ]; then
  printf '{\n  "servers": {},\n  "tools": {}\n}\n' > /etc/hcma/mcp.json
  chmod 0644 /etc/hcma/mcp.json
  echo "  creada config vacía (sin servers pineados): /etc/hcma/mcp.json"
else
  echo "  ok: config existente conservada (/etc/hcma/mcp.json)"
fi

paso "[4/7] Custodia de credenciales (opcional)"
install -d -m 0700 -o hcma-mcp-egress /etc/hcma/mcp-keys
echo "  ok: /etc/hcma/mcp-keys (0700, solo hcma-mcp-egress). Referenciar con 'key_file' en mcp.json"

paso "[5/7] Unidad systemd"
install -m 0644 "$HERE/hcma-mcp-egress.service" /etc/systemd/system/hcma-mcp-egress.service
echo "  ok: /etc/systemd/system/hcma-mcp-egress.service"

paso "[6/7] Dashboard: grupo hcma-mcp"
install -d -m 0755 /etc/systemd/system/hcma-dashboard.service.d
printf '[Service]\nSupplementaryGroups=hcma-mcp\n' > /etc/systemd/system/hcma-dashboard.service.d/mcp-egress.conf
echo "  ok: dashboard con grupo hcma-mcp (alcanza /run/hcma-mcp-egress/mcp.sock)"

paso "[7/7] Arranque y verificación"
systemctl daemon-reload
systemctl enable hcma-mcp-egress.service >/dev/null 2>&1 || true
systemctl restart hcma-mcp-egress.service
for i in 1 2 3 4 5 6 7 8 9 10; do
  [ -S /run/hcma-mcp-egress/mcp.sock ] && break
  sleep 0.5
done
if systemctl is-active --quiet hcma-mcp-egress.service; then
  echo "  ✅ hcma-mcp-egress activo"
else
  echo "  ❌ hcma-mcp-egress NO arrancó. Log:" >&2
  journalctl -u hcma-mcp-egress -n 25 --no-pager >&2 || true
  exit 1
fi
if sudo -u "$DASH_USER" -g hcma-mcp env PYTHONPATH="$SCRIPTS" python3 -c "
import mcp_egress_client as C, sys
r = C.ping()
print('  ping:', r)
sys.exit(0 if r.get('ok') else 1)"; then
  echo "  ✅ el dashboard alcanza al daemon por /run/hcma-mcp-egress/mcp.sock"
else
  echo "  ⚠️  el ping como $DASH_USER falló: mirá journalctl -u hcma-mcp-egress -n 40" >&2
fi
echo ""
echo "==> Siguiente paso: pinear servers/tools en /etc/hcma/mcp.json y el catálogo gobernado."
echo "    Ver architecture/mcp-egress/README.md"
