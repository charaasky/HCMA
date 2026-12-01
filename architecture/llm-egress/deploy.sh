#!/bin/sh
# deploy.sh — instala hcma-llm-egress (egreso HTTPS gobernado del gateway LLM). Idempotente.
# SPDX-License-Identifier: Apache-2.0
#
# Hace:
#   1) usuario de sistema hcma-llm-egress + grupo hcma-llm (UID dinámico: NO se fija, lección de colisiones)
#   2) código en /usr/local/lib/hcma-llm-egress (root:root 0644: el daemon no puede modificarse)
#   3) /etc/hcma/llm-egress.env (UIDs autorizados = UID del dashboard) y llm-egress.json (allowlist)
#   4) /etc/hcma/llm-keys (custodia opcional de keys, solo legible por el daemon)
#   5) unidad systemd (el firewall nft por UID se aplica en ExecStartPre)
#   6) drop-in del dashboard (grupo hcma-llm) + HCMA_LLM_EGRESS_MODE=proxy en dash.env
#   7) arranca, verifica por el canal real y reinicia el dashboard
#
# Uso:  sudo sh architecture/llm-egress/deploy.sh
# Salida de emergencia (NO automática, decisión humana): HCMA_LLM_EGRESS_MODE=direct en
# /etc/hcma/dash.env + restart del dashboard. Queda marcado en rojo en el Resumen.
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "Re-ejecutando con sudo (necesito root)..."
  exec sudo sh "$0" "$@"
fi

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
SCRIPTS="$REPO/architecture/scripts"
LIB="/usr/local/lib/hcma-llm-egress"
DASH_USER="${HCMA_DASH_USER:-${SUDO_USER:-$(logname 2>/dev/null || true)}}"
paso() { echo ""; echo "=== $1 ==="; }

if [ -z "$DASH_USER" ] || ! id "$DASH_USER" >/dev/null 2>&1; then
  echo "ERROR: no pude determinar el usuario del dashboard (definí HCMA_DASH_USER)" >&2
  exit 1
fi
DASH_UID="$(id -u "$DASH_USER")"

paso "[1/7] Usuario y grupo"
getent group hcma-llm >/dev/null 2>&1 || groupadd --system hcma-llm
if ! id hcma-llm-egress >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin -g hcma-llm hcma-llm-egress
  echo "  creado: hcma-llm-egress (uid $(id -u hcma-llm-egress))"
else
  echo "  ok: hcma-llm-egress (uid $(id -u hcma-llm-egress))"
fi

paso "[2/7] Código → $LIB"
install -d -m 0755 -o root -g root "$LIB"
for f in llm_egress_daemon.py llm_egress_proto.py hcma_proxy.py ip_global_v4.py; do
  install -m 0644 -o root -g root "$SCRIPTS/$f" "$LIB/$f"; echo "  copiado $f"
done
install -m 0755 -o root -g root "$HERE/firewall_llm_egress.sh" "$LIB/firewall_llm_egress.sh"
echo "  copiado firewall_llm_egress.sh"

paso "[3/7] Config en /etc/hcma"
install -d -m 0755 /etc/hcma
printf 'HCMA_LLM_CLIENT_UIDS=%s\nHCMA_LLM_KEYS_DIR=/etc/hcma/llm-keys\nHCMA_LLM_EGRESS_CONFIG=/etc/hcma/llm-egress.json\n' "$DASH_UID" > /etc/hcma/llm-egress.env
chmod 0644 /etc/hcma/llm-egress.env
echo "  ok: llm-egress.env (cliente autorizado: uid $DASH_UID = $DASH_USER)"
if [ ! -f /etc/hcma/llm-egress.json ]; then
  PYTHONPATH="$LIB" python3 -c "
import json, llm_egress_daemon as D
json.dump({'hosts': D.DEFAULT_HOSTS}, open('/etc/hcma/llm-egress.json', 'w'), indent=2)
open('/etc/hcma/llm-egress.json', 'a').write('\n')"
  chmod 0644 /etc/hcma/llm-egress.json
  echo "  creada allowlist por defecto (7 proveedores): /etc/hcma/llm-egress.json"
else
  echo "  ok: allowlist existente conservada (/etc/hcma/llm-egress.json)"
fi

paso "[4/7] Custodia de keys (opcional)"
install -d -m 0700 -o hcma-llm-egress /etc/hcma/llm-keys
echo "  ok: /etc/hcma/llm-keys (0700, solo hcma-llm-egress). Para custodiar una key: sh $HERE/custodia.sh <host>"

paso "[5/7] Unidad systemd"
install -m 0644 "$HERE/hcma-llm-egress.service" /etc/systemd/system/hcma-llm-egress.service
echo "  ok: /etc/systemd/system/hcma-llm-egress.service"

paso "[6/7] Dashboard: grupo hcma-llm + modo proxy"
install -d -m 0755 /etc/systemd/system/hcma-dashboard.service.d
printf '[Service]\nSupplementaryGroups=hcma-llm\n' > /etc/systemd/system/hcma-dashboard.service.d/llm-egress.conf
if [ -f /etc/hcma/dash.env ]; then
  grep -q '^HCMA_LLM_EGRESS_MODE=' /etc/hcma/dash.env || echo 'HCMA_LLM_EGRESS_MODE=proxy' >> /etc/hcma/dash.env
  echo "  ok: dash.env → $(grep '^HCMA_LLM_EGRESS_MODE=' /etc/hcma/dash.env)"
else
  echo "  AVISO: no existe /etc/hcma/dash.env (el default del gateway es proxy igualmente)"
fi

paso "[7/7] Arranque y verificación"
systemctl daemon-reload
systemctl enable hcma-llm-egress.service >/dev/null 2>&1 || true
systemctl restart hcma-llm-egress.service
for i in 1 2 3 4 5 6 7 8 9 10; do
  [ -S /run/hcma-llm-egress/llm.sock ] && break
  sleep 0.5
done
if systemctl is-active --quiet hcma-llm-egress.service; then
  echo "  ✅ hcma-llm-egress activo"
else
  echo "  ❌ hcma-llm-egress NO arrancó. Log:" >&2
  journalctl -u hcma-llm-egress -n 25 --no-pager >&2 || true
  exit 1
fi
systemctl restart hcma-dashboard.service
sleep 1
# prueba por el canal REAL: como el usuario del dashboard, con el grupo hcma-llm
if sudo -u "$DASH_USER" -g hcma-llm env PYTHONPATH="$SCRIPTS" python3 -c "
import llm_egress_client as C, sys
r = C.ping()
print('  ping:', r)
sys.exit(0 if r.get('ok') else 1)"; then
  echo "  ✅ el dashboard alcanza al daemon por /run/hcma-llm-egress/llm.sock"
else
  echo "  ⚠️  el ping como $DASH_USER falló: mirá  journalctl -u hcma-llm-egress -n 40" >&2
fi
echo ""
echo "Listo. Resumen → «Egreso LLM (gateway → proxy)». Allowlist: /etc/hcma/llm-egress.json (root)."
echo "Firewall por UID: sudo sh $LIB/firewall_llm_egress.sh show"
