#!/bin/sh
# hcma-vm-boot-ch.sh — smoke test: bootea Cloud Hypervisor (kernel 'ch' + rootfs) y verifica que
# el guest llega a guest_init (el agente arranca). NO corre el monitor; solo valida boot + serial.
# SPDX-License-Identifier: Apache-2.0
#
# Requiere: cloud-hypervisor instalado, kernel 'ch' (vmlinux-ch) y rootfs.ext4 ya construidos.
#   sudo sh build_vmlinux.sh           # con HCMA_KERNEL_PROFILE=ch + HCMA_KERNEL_SHA256
#   sudo sh build_rootfs_firecracker.sh
#
# Uso: sudo sh hcma-vm-boot-ch.sh
# Exit 0 = el guest arrancó (guest_init → agent supervisor), 1 = falló.
set -u

HERE="$(cd "$(dirname "$0")/.." && pwd)"
FC="$HERE/firecracker"
KERNEL="${HCMA_CH_KERNEL:-$FC/vmlinux-ch}"
ROOTFS="${HCMA_CH_ROOTFS:-$FC/rootfs.ext4}"
CH="${HCMA_CLOUD_HYPERVISOR:-/usr/bin/cloud-hypervisor}"
TMPD="$(mktemp -d)"
VSOCK="$TMPD/ch.vsock"
SERIAL="$TMPD/serial.log"    # serial del guest (--serial file=, escritura directa sin buffering)
CHOUT="$TMPD/ch.stdout.log"  # stdout de CH (banner)
CHERR="$TMPD/ch.stderr.log"  # stderr de CH (errores de config/arranque)
TIMEOUT="${HCMA_CH_TIMEOUT:-25}"
CMDLINE="console=ttyS0 reboot=k panic=1 init=/init root=/dev/vda"   # sin 'pci=off' (el perfil ch necesita PCI)

[ -x "$CH" ] || { echo "❌ cloud-hypervisor no encontrado en $CH" >&2; exit 1; }
[ -f "$KERNEL" ] || { echo "❌ kernel 'ch' no encontrado: $KERNEL" >&2; \
  echo "   corré: sudo sh $FC/build_vmlinux.sh con HCMA_KERNEL_PROFILE=ch (+ HCMA_KERNEL_SHA256)" >&2; exit 1; }
[ -f "$ROOTFS" ] || { echo "❌ rootfs no encontrado: $ROOTFS" >&2; \
  echo "   corré: sudo sh $FC/build_rootfs_firecracker.sh" >&2; exit 1; }

echo "== booteando Cloud Hypervisor (stdout → $CHOUT, stderr → $CHERR) =="
"$CH" \
  --kernel "$KERNEL" \
  --disk "path=$ROOTFS,readonly=on,image_type=raw" \
  --cpus boot=1 \
  --memory size=512M \
  --vsock "cid=3,socket=$VSOCK" \
  --cmdline "$CMDLINE" \
  --serial "file=$SERIAL" \
  --console off \
  >"$CHOUT" 2>"$CHERR" &
PID=$!

found=0
i=0
while [ "$i" -lt "$TIMEOUT" ]; do
  if grep -q "starting agent supervisor" "$SERIAL" 2>/dev/null; then
    found=1
    break
  fi
  if ! kill -0 "$PID" 2>/dev/null; then
    break   # CH murió antes de arrancar el guest
  fi
  i=$((i+1))
  sleep 1
done

kill "$PID" 2>/dev/null || true
wait "$PID" 2>/dev/null || true

if [ "$found" -eq 1 ]; then
  echo "✅ guest arrancó: guest_init → agent supervisor"
  rm -rf "$TMPD"
  exit 0
else
  echo "❌ guest NO arrancó en ${TIMEOUT}s." >&2
  echo "  --- serial del guest ---" >&2
  tail -60 "$SERIAL" 2>/dev/null >&2 || true
  echo "  --- stdout de CH ---" >&2
  tail -20 "$CHOUT" 2>/dev/null >&2 || true
  echo "  --- stderr de cloud-hypervisor ---" >&2
  tail -40 "$CHERR" 2>/dev/null >&2 || true
  rm -rf "$TMPD"
  exit 1
fi
