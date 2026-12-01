#!/bin/sh
# deploy_proxy_lib.sh — copy proxy modules to /var/lib/hcma-proxy/lib/.
#
# The network proxy (UID hcma-proxy) is a separate process responsible for
# outbound traffic. Its code lives in its own readable home, separate from the
# monitor and human. It does not import sqlite_memory or monitor modules.
#
# Usage: sudo sh deploy_proxy_lib.sh
set -eu

PROXY_HOME="/var/lib/hcma-proxy"
LIB_DIR="${PROXY_HOME}/lib"
SRC="$(cd "$(dirname "$0")" && pwd)"

# Proxy dependency closure: only intent validation, egress, and framing.
# SQLite memory, governance, and objectives belong to the monitor.
MODULOS="
hcma_proxy.py
hcma_proxy_daemon.py
canonical_intent.py
monitor_ipc.py
execution_ledger.py
"

echo "==> Deploying proxy modules to ${LIB_DIR} ..."
install -d -m 0700 -o hcma-proxy -g hcma-proxy "${LIB_DIR}"
for m in ${MODULOS}; do
  if [ -f "${SRC}/${m}" ]; then
    install -m 0600 -o hcma-proxy -g hcma-proxy "${SRC}/${m}" "${LIB_DIR}/${m}"
    echo "  copied ${m}"
  else
    echo "  WARNING: ${SRC}/${m} does not exist"
  fi
done
echo "==> proxy modules deployed to ${LIB_DIR}"
ls -la "${LIB_DIR}"
