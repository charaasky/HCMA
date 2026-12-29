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
# (#226) código root:hcma-red (0750/0640), NO hcma-proxy:hcma-proxy: un compromiso en memoria
# del daemon no debe poder modificar sus propios .py desplegados. El proxy (UID hcma-proxy, grupo
# hcma-red según Group= del unit) sigue pudiendo LEER (g+r/g+rx) pero no ESCRIBIR su código.
install -d -m 0750 -o root -g hcma-red "${LIB_DIR}"
for m in ${MODULOS}; do
  if [ -f "${SRC}/${m}" ]; then
    install -m 0640 -o root -g hcma-red "${SRC}/${m}" "${LIB_DIR}/${m}"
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

# (#226) limpiar el __pycache__ del nivel raíz de LIB_DIR: en un upgrade no deben quedar .pyc
# viejos propiedad del daemon (cuando éste aún podía escribir su propio código).
rm -rf "${LIB_DIR}/__pycache__"
# (post-#296) install -d es idempotente: NO repara un LIB_DIR con ownership/mode rotos. Forzar
# owner root:hcma-red y mode 0750/0640. El daemon corre con Group=hcma-red (no hcma-proxy), así
# que el grupo correcto es hcma-red; con hcma-proxy moría 'Permission denied' al abrir su entrypoint.
chown -R root:hcma-red "${LIB_DIR}"
find "${LIB_DIR}" -type d -exec chmod 0750 {} +
find "${LIB_DIR}" -type f -exec chmod 0640 {} +
t "==> proxy modules deployed to ${LIB_DIR}" "==> módulos del proxy desplegados en ${LIB_DIR}"
ls -la "${LIB_DIR}"

# Dashboard access info (skip when nested under hcma-setup.sh, which prints it once at the end).
if [ -z "${HCMA_ACCESS_SUPPRESS:-}" ]; then
  sh "${SRC}/dashboard_access.sh"
fi
