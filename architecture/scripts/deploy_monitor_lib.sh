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
monitor_ipc.py
monitor_multiplex.py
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
incident_lifecycle.py
tool_lifecycle.py
security_scan.py
gvisor_monitoring.py
audit_observer.py
px_observer.py
sessions.py
task_pool.py
"

echo "==> Deploying monitor modules to ${LIB_DIR} ..."
install -d -m 0700 -o hcma-monitor -g hcma-monitor "${LIB_DIR}"
for m in ${MODULOS}; do
  if [ -f "${SRC}/${m}" ]; then
    install -m 0600 -o hcma-monitor -g hcma-monitor "${SRC}/${m}" "${LIB_DIR}/${m}"
    echo "  copied ${m}"
  else
    echo "  WARNING: ${SRC}/${m} does not exist"
  fi
done
echo "==> monitor modules deployed to ${LIB_DIR}"
ls -la "${LIB_DIR}"
