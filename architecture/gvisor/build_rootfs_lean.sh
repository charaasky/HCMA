#!/bin/sh
# build_rootfs_lean.sh — builds the FORMAL VERIFIER rootfs (Lean 4), copying the toolchain
# already installed by elan and system libraries required by the `lean` binary.
#
# Does NOT use mmdebstrap (apt has no pinned Lean version): copies the toolchain from ~/.elan and
# system libraries (libc/ld) so gVisor can start the binary. REAL containment comes from gVisor
# (root.readonly, network=none, empty capabilities) + the systemd unit (MemoryMax/CPUQuota).
#
# Usage (no sudo required: only copies into the local bundle):
#   sh build_rootfs_lean.sh
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOTFS="$HERE/bundle-lean/rootfs"

# Resolve the actual toolchain (not the elan proxy).
if ! command -v elan >/dev/null 2>&1 && [ ! -x "$HOME/.elan/bin/elan" ]; then
  echo "ERROR: elan is not installed. Install Lean first:" >&2
  echo "  curl https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh -sSf | sh" >&2
  exit 1
fi
ELAN=$(command -v elan 2>/dev/null || echo "$HOME/.elan/bin/elan")
LEAN_BIN=$("$ELAN" which lean)
TOOLCHAIN_ROOT=$(CDPATH= cd -- "$(dirname -- "$LEAN_BIN")/.." && pwd)

echo "==> Toolchain: $TOOLCHAIN_ROOT"
echo "==> Building rootfs in $ROOTFS ..."

rm -rf "$ROOTFS"
mkdir -p "$ROOTFS/opt/lean"
mkdir -p "$ROOTFS/lib/x86_64-linux-gnu"
mkdir -p "$ROOTFS/lib64"
# standard directories (mount points for gVisor/bwrap: /proc /dev /sys /tmp /work /etc /usr)
mkdir -p "$ROOTFS/proc" "$ROOTFS/dev" "$ROOTFS/sys" "$ROOTFS/tmp" "$ROOTFS/work" "$ROOTFS/etc" "$ROOTFS/usr"

# 1) Toolchain: bin + lib (kernel runtime + Init oleans) + share. No src/include (not runtime).
echo "==> Copying toolchain (bin, lib, share) ..."
cp -a "$TOOLCHAIN_ROOT/bin" "$ROOTFS/opt/lean/bin"
cp -a "$TOOLCHAIN_ROOT/lib" "$ROOTFS/opt/lean/lib"
[ -d "$TOOLCHAIN_ROOT/share" ] && cp -a "$TOOLCHAIN_ROOT/share" "$ROOTFS/opt/lean/share"

# 2) System libraries linked by `lean` (see `ldd "$LEAN_BIN"`). Dereference them (cp -L) to
#    copy the actual file, not the symlink.
echo "==> Copying system libraries ..."
for lib in libc.so.6 libpthread.so.0 libdl.so.2 libm.so.6 librt.so.1; do
  src="/usr/lib/x86_64-linux-gnu/$lib"
  [ -e "$src" ] || src="/lib/x86_64-linux-gnu/$lib"
  cp -L "$src" "$ROOTFS/lib/x86_64-linux-gnu/$lib"
done
cp -L /lib64/ld-linux-x86-64.so.2 "$ROOTFS/lib64/ld-linux-x86-64.so.2"

echo "==> Checking inside the rootfs:"
echo "  lean:      $([ -x "$ROOTFS/opt/lean/bin/lean" ] && echo OK || echo MISSING)"
echo "  liblean:   $([ -d "$ROOTFS/opt/lean/lib/lean" ] && echo OK || echo MISSING)"
echo "  ld-linux:  $([ -e "$ROOTFS/lib64/ld-linux-x86-64.so.2" ] && echo OK || echo MISSING)"
echo "  libc:      $([ -e "$ROOTFS/lib/x86_64-linux-gnu/libc.so.6" ] && echo OK || echo MISSING)"

echo "==> Lean rootfs ready ($(du -sh "$ROOTFS" | cut -f1))"
echo "   To test with gVisor (requires root):"
echo "   sudo install -d -o 101 -g 981 /var/lib/hcma-lean/work"
echo "   sudo runsc --network=none run --bundle=$HERE/bundle-lean hcma-lean"
