#!/bin/sh
# build_rootfs_firecracker.sh — minimal rootfs.ext4 for the Firecracker microVM.
# SPDX-License-Identifier: Apache-2.0
#
# Build a Debian rootfs (mmdebstrap minbase) with:
#   python3 + busybox-static   -> agent runtime + minimal tools
#   agente_vsock.py + monitor_ipc.py -> the agent communicating over vsock
#   /init                      -> PID 1 (mounts pseudo-filesystems and starts the agent)
#
# Requirements: mmdebstrap, e2fsprogs (mkfs.ext4), mount (loop).
#
# Usage:
#   sudo sh build_rootfs_firecracker.sh          # rootfs.ext4 in ./
#   HCMA_DEBIAN_SUITE=trixie HCMA_ROOTFS_SIZE_MB=512 sudo sh build_rootfs_firecracker.sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "Re-running with sudo (root is required for mmdebstrap + mount)..."
  exec sudo sh "$0" "$@"
fi

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOTFS="$HERE/rootfs-firecracker"
IMG="$HERE/rootfs.ext4"
SUITE="${HCMA_DEBIAN_SUITE:-trixie}"
SIZE_MB="${HCMA_ROOTFS_SIZE_MB:-512}"
SCRIPTS="$HERE/../scripts"

command -v mmdebstrap >/dev/null 2>&1 || { echo "  missing mmdebstrap" >&2; exit 1; }
command -v mkfs.ext4 >/dev/null 2>&1 || { echo "  missing mkfs.ext4 (e2fsprogs)" >&2; exit 1; }

echo "==> building Debian rootfs ($SUITE) with python3 + busybox-static ..."
rm -rf "$ROOTFS"
mkdir -p "$ROOTFS"
mmdebstrap --variant=minbase --arch="$(dpkg --print-architecture)" \
  --include="python3,busybox-static" "$SUITE" "$ROOTFS"

echo "==> installing agent (vsock) + init ..."
mkdir -p "$ROOTFS/usr/local/lib/hcma_agente"
cp "$SCRIPTS/monitor_ipc.py"   "$ROOTFS/usr/local/lib/hcma_agente/"
cp "$SCRIPTS/agente_vsock.py"  "$ROOTFS/usr/local/lib/hcma_agente/"
cp "$HERE/guest_init"          "$ROOTFS/init"
chmod 755 "$ROOTFS/init" "$ROOTFS/usr/local/lib/hcma_agente/agente_vsock.py"

echo "==> creating rootfs.ext4 (${SIZE_MB}M) ..."
rm -f "$IMG"
truncate -s "${SIZE_MB}M" "$IMG"
mkfs.ext4 -F "$IMG" >/dev/null 2>&1

TMP_MNT="$(mktemp -d)"
mount -o loop "$IMG" "$TMP_MNT"
cp -a "$ROOTFS/." "$TMP_MNT/"
umount "$TMP_MNT"
rmdir "$TMP_MNT"

echo "==> rootfs.ext4 ready: $IMG ($(du -sh "$IMG" | cut -f1))"
