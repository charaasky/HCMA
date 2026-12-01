#!/bin/sh
# build_rootfs_agent.sh — builds the production AGENT rootfs (Python + tools + pipeline).
#
# Integration gap identified by Fable (closure 2): root filesystems were fragmented
# (bundle/ = containment with ngspice without Python; bundle-python/ = computation without ngspice).
# This rootfs combines what the COMPLETE BENIGN PATH requires:
#   python3 + numpy + scipy + sympy   (from bundle-python)
#   ngspice rebuilt without GUI        (from bundle/artifacts)
#   agent pipeline modules             (simulador, conectores, monitor_ipc, agente_cliente)
#
# Does not include KiCad or OpenFOAM (separate per-tool images). The final production
# agent may use a rootfs per tool (Fable ruling), but for the benign-path harness
# ngspice suffices as a high-security derivation tool.
#
# Usage:  sudo sh build_rootfs_agent.sh
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOTFS="$HERE/bundle-agent/rootfs"
PYTHON_RF="$HERE/bundle-python/rootfs"
NGSPICE_BIN="$HERE/artifacts/ngspice/bin/ngspice"
SCRIPTS="$HERE/../scripts"

echo "==> Building agent rootfs in $ROOTFS ..."
rm -rf "$ROOTFS"
mkdir -p "$ROOTFS"

# 1. copy the Python rootfs (computation) as the base
echo "   copying Python base ..."
cp -a "$PYTHON_RF/." "$ROOTFS/"

# 2. ngspice rebuilt without GUI
echo "   installing minimal ngspice ..."
mkdir -p "$ROOTFS/usr/local/bin"
cp "$NGSPICE_BIN" "$ROOTFS/usr/local/bin/ngspice"
chmod 755 "$ROOTFS/usr/local/bin/ngspice"

# 3. agent pipeline modules (only what is needed at runtime)
echo "   installing pipeline modules ..."
mkdir -p "$ROOTFS/usr/local/lib/hcma_agente"
AGENT_MODS="monitor_ipc.py agente_cliente.py memoria_sqlite_cliente.py"
# copy modules used by the agent (IPC client + entry point). NOT the full memoria_sqlite
# (that belongs to the monitor): the agent only speaks over IPC. simulador/conectores stay on
# the orchestrator side or are mounted separately in the final per-tool rootfs.
cp "$SCRIPTS/monitor_ipc.py" "$ROOTFS/usr/local/lib/hcma_agente/" 2>/dev/null || true
cp "$SCRIPTS/agente_cliente.py" "$ROOTFS/usr/local/lib/hcma_agente/" 2>/dev/null || true
chmod 644 "$ROOTFS/usr/local/lib/hcma_agente/"*.py 2>/dev/null || true

echo "==> Checking inside the rootfs:"
chroot "$ROOTFS" /usr/bin/python3 -c "import sys, numpy, scipy, sympy; print('python', sys.version.split()[0], 'numpy', numpy.__version__)" 2>&1
chroot "$ROOTFS" /usr/local/bin/ngspice --version 2>&1 | sed -n '2p'

echo "==> agent rootfs ready ($(du -sh "$ROOTFS" | cut -f1))"
