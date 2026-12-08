#!/bin/sh
# build_vmlinux.sh — builds a minimal vmlinux (ELF) for Firecracker.
# SPDX-License-Identifier: Apache-2.0
#
# Builds the microVM guest kernel with all requirements BUILT-IN (no modules):
#   virtio-blk + ext4   -> mount the rootfs
#   virtio-vsock        -> agent <-> monitor transport (CID 2)
#   serial 8250         -> ttyS0 console
#
# Requirements (install using your distribution package manager):
#   gcc make bc bison flex libelf-dev curl xz-utils
#
# Usage:
#   sudo sh build_vmlinux.sh                 # vmlinux at ./vmlinux (perfil firecracker: virtio-MMIO)
#   HCMA_KERNEL_PROFILE=ch sudo sh build_vmlinux.sh   # vmlinux-ch (PCI + virtio-pci, para Cloud Hypervisor)
#   HCMA_KERNEL_VERSION=6.6.62 sudo sh build_vmlinux.sh
#
# vmlinux is NOT versioned (see .gitignore); this script rebuilds it.
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "Re-running with sudo (root is required to install/build)..."
  exec sudo sh "$0" "$@"
fi

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
KVER="${HCMA_KERNEL_VERSION:-6.6.62}"
PROFILE="${HCMA_KERNEL_PROFILE:-firecracker}"
SRC="$HERE/linux-$KVER"
if [ "$PROFILE" = "ch" ]; then
  OUT="${HCMA_VMLINUX_OUT:-$HERE/vmlinux-ch}"
else
  OUT="${HCMA_VMLINUX_OUT:-$HERE/vmlinux}"
fi
URL="https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-${KVER}.tar.xz"

for t in gcc make bc bison flex curl tar xz; do
  command -v "$t" >/dev/null 2>&1 || { echo "  missing '$t' (required)" >&2; exit 1; }
done
[ -f /usr/include/libelf.h ] || { echo "  missing libelf-dev (required)" >&2; exit 1; }

echo "==> downloading kernel $KVER (first time only) ..."
if [ ! -d "$SRC" ]; then
  # (hallazgo #5) no descargar a una ruta fija en /tmp como root: usar un dir temporal propio.
  TMPDIR_K="$(mktemp -d)"
  trap 'rm -rf "$TMPDIR_K"' EXIT
  curl -fsSL -o "$TMPDIR_K/linux-${KVER}.tar.xz" "$URL"
  # (hallazgo #4) verificar integridad contra un SHA-256 FIJADO (kernel.org lo publica). El kernel
  # arranca la VM del agente no confiable: sin hash fijado no se compila.
  EXPECT="${HCMA_KERNEL_SHA256:-}"
  if [ -z "$EXPECT" ]; then
    if [ "${HCMA_ALLOW_UNVERIFIED_KERNEL:-0}" = "1" ]; then
      echo "  AVISO: kernel $KVER descargado SIN verificar (HCMA_ALLOW_UNVERIFIED_KERNEL=1)" >&2
    else
      echo "  FATAL: HCMA_KERNEL_SHA256 no fijado. Fijá el SHA-256 auditado de linux-${KVER}.tar.xz" >&2
      echo "         (kernel.org lo publica) o, SOLO en dev, HCMA_ALLOW_UNVERIFIED_KERNEL=1." >&2
      exit 1
    fi
  else
    ACTUAL=$(sha256sum "$TMPDIR_K/linux-${KVER}.tar.xz" | awk '{print $1}')
    if [ "$ACTUAL" != "$EXPECT" ]; then
      echo "  FATAL: SHA-256 del kernel no coincide (esperado $EXPECT, obtenido $ACTUAL)" >&2
      exit 1
    fi
    echo "  ok: kernel $KVER verificado (sha256=$ACTUAL)"
  fi
  tar -xJf "$TMPDIR_K/linux-${KVER}.tar.xz" -C "$HERE"
fi

cd "$SRC"
echo "==> configuring (defconfig, no modules, virtio/vsock/ext4 built-in) ..."
make defconfig
scripts/config \
  --disable MODULES \
  --disable DEBUG_INFO \
  --disable DEBUG_INFO_BTF \
  --disable WERROR \
  --disable SYSTEM_TRUSTED_KEYRING \
  --disable SECONDARY_TRUSTED_KEYRING \
  --disable SYSTEM_REVOCATION_LIST \
  --enable VIRTIO \
  --enable VIRTIO_MMIO \
  --enable VIRTIO_BLK \
  --enable VSOCKETS \
  --enable VIRTIO_VSOCKETS \
  --enable VIRTIO_VSOCKETS_COMMON \
  --enable EXT4_FS \
  --enable SERIAL_8250 \
  --enable SERIAL_8250_CONSOLE \
  --enable DEVTMPFS \
  --enable DEVTMPFS_MOUNT \
  --enable BINFMT_ELF \
  --enable PROC_FS \
  --enable SYSFS \
  --enable TTY \
  --enable PRINTK \
  --enable PVH

if [ "$PROFILE" = "ch" ]; then
  echo "==> profile 'ch': habilitar PCI + virtio-pci (Cloud Hypervisor usa virtio sobre PCI) ..."
  scripts/config --enable PCI --enable VIRTIO_PCI
fi
make olddefconfig

# gcc >= 15 defaults to C23; realmode (16-bit) code overrides KBUILD_CFLAGS
# without -std=gnu11, breaking bool/false/true (C23 keywords). Force gnu11 there.
grep -q 'REALMODE_CFLAGS.*-std=gnu11' arch/x86/Makefile || \
  sed -i -E 's/^(REALMODE_CFLAGS[[:space:]]*:= )/\1-std=gnu11 /' arch/x86/Makefile

# The EFI stub (drivers/firmware/efi/libstub) also overrides KBUILD_CFLAGS without -std=gnu11.
grep -q -- '-D__DISABLE_EXPORTS -std=gnu11' drivers/firmware/efi/libstub/Makefile || \
  sed -i 's/-D__DISABLE_EXPORTS$/-D__DISABLE_EXPORTS -std=gnu11/' drivers/firmware/efi/libstub/Makefile

echo "==> building vmlinux (may take several minutes) ..."
make -j"$(nproc)" vmlinux

install -m 0644 "$SRC/vmlinux" "$OUT"
echo "==> vmlinux ready: $OUT"
