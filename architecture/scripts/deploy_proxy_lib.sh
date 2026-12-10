#!/bin/sh
# deploy_proxy_lib.sh — copia los MÓDULOS DEL PROXY a /var/lib/hcma-proxy/lib/.
#
# Diseño A (DISENO_RED_MCP.md): el proxy-red (UID hcma-proxy) es un proceso SEPARADO del monitor
# y del agente, dueño de la red de egreso. Su código vive en su propio home (legible por él),
# separado del monitor y del humano. El proxy NO importa sqlite_memory ni nada del monitor.
#
# Uso:  sudo sh deploy_proxy_lib.sh
set -eu

PROXY_HOME="/var/lib/hcma-proxy"
LIB_DIR="${PROXY_HOME}/lib"
SRC="$(cd "$(dirname "$0")" && pwd)"
. "${SRC}/i18n.sh"
hcmai_parse_lang "$@"

# Cierre de dependencias del proxy: SOLO lo necesario para validar intent + egreso + framing.
# NO sqlite_memory, NO gobernanza, NO objective (eso es del monitor).
MODULOS="
hcma_proxy.py
hcma_proxy_daemon.py
canonical_intent.py
monitor_ipc.py
execution_ledger.py
ip_global_v4.py
"

t "==> Deploying proxy modules to ${LIB_DIR} ..." "==> Desplegando módulos del proxy a ${LIB_DIR} ..."
install -d -m 0700 -o hcma-proxy -g hcma-proxy "${LIB_DIR}"
for m in ${MODULOS}; do
  if [ -f "${SRC}/${m}" ]; then
    install -m 0600 -o hcma-proxy -g hcma-proxy "${SRC}/${m}" "${LIB_DIR}/${m}"
    t "  copied ${m}" "  copiado ${m}"
  else
    t "  WARNING: ${SRC}/${m} does not exist" "  AVISO: no existe ${SRC}/${m}"
  fi
done

# Limpieza de módulos obsoletos: eliminar .py en LIB_DIR que ya NO están en MODULOS.
for f in "${LIB_DIR}"/*.py; do
  [ -f "$f" ] || continue
  base="$(basename "$f")"
  if ! printf '%s\n' ${MODULOS} | grep -qxF "${base}"; then
    rm -f "$f"
    t "  removed stale: ${base}" "  eliminado obsoleto: ${base}"
  fi
done
t "==> proxy modules deployed to ${LIB_DIR}" "==> módulos del proxy desplegados en ${LIB_DIR}"
ls -la "${LIB_DIR}"

# Dashboard access info (skip when nested under hcma-setup.sh, which prints it once at the end).
if [ -z "${HCMA_ACCESS_SUPPRESS:-}" ]; then
  sh "${SRC}/dashboard_access.sh"
fi
