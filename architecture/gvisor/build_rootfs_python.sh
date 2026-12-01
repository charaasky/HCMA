#!/bin/sh
# build_rootfs_python.sh — builds the COMPUTATION rootfs (python3 + numpy + scipy + sympy).
#
# Fable ruling: "Python belongs in the image, not a bind mount of .deps. The minimum is
# interpreter, stdlib, numpy, scipy, sympy, and BLAS. No pip, compiler, or headers."
#
# Per-tool image: this rootfs is ONLY for numerical computation. No extra interactive shell,
# no unnecessary busybox beyond minbase, and no pip/compiler.
#
# Usage (requires sudo + mmdebstrap):
#   sudo sh build_rootfs_python.sh
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOTFS="$HERE/bundle-python/rootfs"
SUITE="${HCMA_DEBIAN_SUITE:-forky}"

echo "==> Building computation rootfs in $ROOTFS (suite $SUITE) ..."
rm -rf "$ROOTFS"
mkdir -p "$ROOTFS"

mmdebstrap \
  --variant=minbase \
  --arch="$(dpkg --print-architecture)" \
  --include="python3,python3-numpy,python3-scipy,python3-sympy" \
  "$SUITE" "$ROOTFS"

echo "==> Checking versions inside the rootfs:"
chroot "$ROOTFS" python3 -c "import sys, numpy, scipy, sympy; print('python', sys.version.split()[0]); print('numpy', numpy.__version__); print('scipy', scipy.__version__); print('sympy', sympy.__version__)" 2>&1

echo "==> computation rootfs ready ($(du -sh "$ROOTFS" | cut -f1))"
