#!/bin/sh
# build_rootfs_kicad.sh — builds the EDA rootfs (kicad + kicad-cli) WITHOUT recommends.
#
# Fable ruling: "Install kicad-cli in its own image, without recommends. Libraries
# and 3D models consume gigabytes. Bind-mounting host binaries and libraries disguises option C.
# Pin the same version that generates the files. It may write outside /tmp: point HOME
# and XDG to tmpfs."
#
# Per-tool image: ONLY kicad for schematic/PDF export. No extra Python (kicad already
# brings python-wxgtk), no recommends (do NOT download symbol libraries or 3D models).
#
# Usage (requires sudo + mmdebstrap):
#   sudo sh build_rootfs_kicad.sh
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOTFS="$HERE/bundle-kicad/rootfs"
SUITE="${HCMA_DEBIAN_SUITE:-forky}"

echo "==> Building EDA rootfs in $ROOTFS (suite $SUITE) ..."
rm -rf "$ROOTFS"
mkdir -p "$ROOTFS"

# --variant=minbase + kicad. No recommends in --include: mmdebstrap does NOT install
# recommends unless requested. kicad includes kicad-cli (version 10).
mmdebstrap \
  --variant=minbase \
  --arch="$(dpkg --print-architecture)" \
  --include="kicad" \
  "$SUITE" "$ROOTFS"

echo "==> Checking kicad-cli inside the rootfs:"
chroot "$ROOTFS" kicad-cli version 2>&1 | head -5

echo "==> EDA rootfs ready ($(du -sh "$ROOTFS" | cut -f1))"
