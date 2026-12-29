#!/bin/sh
# deploy_monitor_lib.sh — copy monitor modules to /var/lib/hcma-monitor/lib/.
#
# The monitor (UID 999) cannot traverse the developer's private home directory.
# Its code therefore lives in its own readable home, separate from agent and human
# code. The monitor imports its modules only from a location it controls.
# The canonical source remains in architecture/scripts/; this creates the runtime
# copy. The monitor does not import prototype.py or agent/orchestrator modules.
#
# Usage: sudo sh deploy_monitor_lib.sh
set -eu

MONITOR_HOME="/var/lib/hcma-monitor"
LIB_DIR="${MONITOR_HOME}/lib"
SRC="$(cd "$(dirname "$0")" && pwd)"
. "${SRC}/i18n.sh"
hcmai_parse_lang "$@"

# Monitor dependency closure (excluding prototype.py and agent modules).
MODULOS="
sqlite_memory.py
alias_backfill.py
slug_canon.py
nonces_monitor.py
action_governance.py
objective.py
asymmetric_signature.py
epoch.py
monitor_facade.py
_monitor_ops_base.py
_monitor_ops_memory_gov.py
_monitor_ops_incidents.py
_monitor_ops_tools_mcp.py
monitor_ipc.py
monitor_multiplex.py
monitor_channels.py
safe_mode.py
hcma_services.py
lean_spec_audit.py
mcp_catalog.py
mcp_egress_client.py
mcp_egress_proto.py
mcp_ingestor.py
hcma_monitor_daemon.py
signer_uid.py
ablation.py
provenance.py
connectors.py
canonical_intent.py
proxy_client.py
public_anchor.py
execution_ledger.py
multisignatures.py
signature_scheme.py
incident_lifecycle.py
tool_lifecycle.py
security_scan.py
gvisor_monitoring.py
audit_observer.py
px_observer.py
sessions.py
task_pool.py
# Carril 2 (Issue #274): wiring interno del Monitor — runner real de cross_check en sandbox
# bwrap (ngspice). El daemon ahora depende de esta cadena (fail-closed si falta el binario).
_monitor_ops_quarantine.py
verifier_dispatch.py
cross_check.py
simulator.py
sandbox.py
vcs.py
topology.py
calculator.py
lean_verifier.py
symbolic_verification.py
"

t "==> Deploying monitor modules to ${LIB_DIR} ..." "==> Desplegando módulos del monitor a ${LIB_DIR} ..."
# (#226) código root:hcma-monitor (0750/0640), NO hcma-monitor:hcma-monitor: un compromiso en
# memoria del daemon no debe poder modificar sus propios .py desplegados y sobrevivir a reinicios.
# El monitor (grupo hcma-monitor) sigue pudiendo LEER (g+r/g+rx), pero no ESCRIBIR su código.
install -d -m 0750 -o root -g hcma-monitor "${LIB_DIR}"
for m in ${MODULOS}; do
  if [ -f "${SRC}/${m}" ]; then
    install -m 0640 -o root -g hcma-monitor "${SRC}/${m}" "${LIB_DIR}/${m}"
    t "  copied ${m}" "  copiado ${m}"
  else
    t "  WARNING: ${SRC}/${m} does not exist" "  AVISO: no existe ${SRC}/${m}"
  fi
done

# Limpieza de módulos obsoletos (migración ES→EN / refactors): eliminar .py en LIB_DIR que ya NO
# están en MODULOS. Sin esto, un rename deja el archivo viejo como dead code (y con permisos viejos).
# El paquete hcma/ (subdirectorio) se reemplaza aparte más abajo.
for f in "${LIB_DIR}"/*.py; do
  [ -f "$f" ] || continue
  base="$(basename "$f")"
  if ! printf '%s\n' ${MODULOS} | grep -qxF "${base}"; then
    rm -f "$f"
    t "  removed stale: ${base}" "  eliminado obsoleto: ${base}"
  fi
done

# (#226) limpiar también el __pycache__ del nivel raíz de LIB_DIR (bytecode de los módulos
# top-level): en un upgrade no deben quedar .pyc viejos propiedad del daemon (cuando éste aún
# podía escribir su propio código). El __pycache__ dentro de hcma/ se limpia más abajo.
rm -rf "${LIB_DIR}/__pycache__"

# (post-#296) install -d es idempotente: NO repara un LIB_DIR con ownership/mode rotos. Forzar
# owner root:hcma-monitor y mode 0750/0640 del dir y los .py top-level (el paquete hcma/ se
# chown/chmod aparte más abajo). Evita el mismo fallo de traverse que dejó el proxy caído.
chown -R root:hcma-monitor "${LIB_DIR}"
find "${LIB_DIR}" -type d -exec chmod 0750 {} +
find "${LIB_DIR}" -type f -exec chmod 0640 {} +

# El paquete hcma (librería core) es la fuente canónica de sqlite_memory/hcma_recall/etc.; los
# shims de architecture/scripts re-exportan desde hcma._core, así que el monitor necesita el paquete
# (incluido hcma/_core) junto a los módulos. Sin esto, `import sqlite_memory` no arranca.
HCMA_PKG="$(cd "${SRC}/../.." && pwd)/hcma"
if [ -d "${HCMA_PKG}" ]; then
  rm -rf "${LIB_DIR}/hcma"
  cp -r "${HCMA_PKG}" "${LIB_DIR}/hcma"
  find "${LIB_DIR}/hcma" -name '__pycache__' -type d -exec rm -rf {} + 2>/dev/null || true
  # cp -r as root creates root-owned files; the monitor (UID hcma-monitor) must be able to read
  # hcma/_core (the shims do `from hcma._core import ...`). (#226) owner root, group hcma-monitor:
  # legible (g=rX) pero NO escribible por el daemon. u=rwX,g=rX,o= => dirs 0750 / files 0640.
  chown -R root:hcma-monitor "${LIB_DIR}/hcma"
  chmod -R u=rwX,g=rX,o= "${LIB_DIR}/hcma"
  t "  copied hcma/ package" "  copiado paquete hcma/"
else
  t "  WARNING: ${HCMA_PKG} does not exist" "  AVISO: no existe ${HCMA_PKG}"
fi
t "==> monitor modules deployed to ${LIB_DIR}" "==> módulos del monitor desplegados en ${LIB_DIR}"
ls -la "${LIB_DIR}"

# Dashboard access info (skip when nested under hcma-setup.sh, which prints it once at the end).
if [ -z "${HCMA_ACCESS_SUPPRESS:-}" ]; then
  sh "${SRC}/dashboard_access.sh"
fi
