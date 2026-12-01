#!/bin/sh
# build_rootfs.sh — builds the minimal Debian rootfs with mmdebstrap (reproducible, root-owned).
#
# Usage (requires sudo and mmdebstrap):
#   sudo sh build_rootfs.sh
#
# The rootfs is NOT versioned (see .gitignore). This script rebuilds it.
# For the REAL production rootfs (with ngspice/kicad/openfoam + Python + .deps), add
# packages below the "--include" line. For now this is the CONTAINMENT rootfs:
# busybox-static (robust shell) + coreutils (dmesg/getent/head/id) for the containment probe.
# The OCI entry point is installed from hcma-containment-probe.sh below.
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOTFS="$HERE/bundle/rootfs"
SUITE="${HCMA_DEBIAN_SUITE:-forky}"

echo "==> Building rootfs in $ROOTFS (suite $SUITE) ..."
rm -rf "$ROOTFS"
mkdir -p "$ROOTFS"

mmdebstrap \
  --variant=minbase \
  --arch="$(dpkg --print-architecture)" \
  --include="busybox-static,coreutils,bash,dash" \
  "$SUITE" "$ROOTFS"

install -d -m 0755 "$ROOTFS/usr/local/bin"
install -m 0755 "$HERE/hcma-containment-probe.sh" "$ROOTFS/usr/local/bin/hcma-containment-probe.sh"

echo "==> rootfs built: $(du -sh "$ROOTFS" | cut -f1)"
echo "==> essential binaries:"
ls "$ROOTFS/bin/busybox" "$ROOTFS/bin/dash" "$ROOTFS/bin/bash" 2>&1
