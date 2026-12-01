#!/usr/bin/env bash
# hcma-vm-test.sh — starts a clean Ubuntu 24.04 VM (QEMU/KVM) and runs the
# HCMA installation automatically, end to end.
#
# Requirements:
#   - KVM on the host (/dev/kvm) and nested virtualization enabled (for Firecracker inside the VM).
#   - ~40 GB free disk space and ~8 GB of free RAM.
#
# Usage:
#   bash hcma-vm-test.sh
#
# What it does:
#   1) install qemu + cloud-image-utils (if missing)
#   2) download the Ubuntu 24.04 cloud image
#   3) generate a cloud-init seed (`ubuntu` user + your SSH key)
#   4) start the VM with -cpu host (nested virtualization) and forward SSH to port 2222
#   5) wait for the VM, copy hcma-vm-provision.sh, and execute it
#   6) print the result
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
VM_DIR="$HERE/.vm"
IMAGE="$VM_DIR/ubuntu-24.04.img"
BASE="$VM_DIR/base-ubuntu-24.04.img"
SEED="$VM_DIR/seed.iso"
USER_DATA="$VM_DIR/user-data"
META_DATA="$VM_DIR/meta-data"
SSH_PUB="$HOME/.ssh/id_ed25519.pub"

IMAGE_URL="https://cloud-images.ubuntu.com/releases/24.04/release/ubuntu-24.04-server-cloudimg-amd64.img"
RAM_MB=8192
CPUS=4
DISK_GB=40
SSH_PORT=2222
DASH_FWD="${HCMA_DASH_FWD:-8788}"   # host port for the dashboard (8787 is often occupied)

. "$HERE/../scripts/distro.sh" 2>/dev/null || true
echo "==> checking dependencies (qemu + cloud-image-utils)"
if ! command -v qemu-system-x86_64 >/dev/null 2>&1 || ! command -v cloud-localds >/dev/null 2>&1; then
  if [ "${distro_ok:-0}" -ne 0 ]; then
    echo "    unsupported distribution (${DISTRO_ID:-unknown}); install qemu + cloud-image-utils manually" >&2
    exit 1
  fi
  echo "    installing ${QEMU_PKGS} (${DISTRO_ID}) ..."
  sudo ${PKG_UPDATE} || true
  sudo ${PKG_INSTALL} ${QEMU_PKGS}
fi

[ -e /dev/kvm ] || { echo "ERROR: /dev/kvm unavailable"; exit 1; }

echo "==> SSH key for cloud-init"
if [ ! -f "$SSH_PUB" ]; then
  echo "    generating ~/.ssh/id_ed25519 ..."
  ssh-keygen -t ed25519 -N "" -f "$HOME/.ssh/id_ed25519" -q
fi
KEY="$(cat "$SSH_PUB")"

mkdir -p "$VM_DIR"

echo "==> downloading Ubuntu 24.04 base image (first time only; kept pristine)"
if [ ! -f "$BASE" ]; then
  wget -O "$BASE" "$IMAGE_URL"
fi

echo "==> stopping any previous test VM (releases the image lock)"
pkill -f "qemu-system-x86_64.*${VM_DIR}" 2>/dev/null || true
sleep 1

echo "==> creating a clean overlay (snapshot) on the pristine base"
rm -f "$IMAGE"
qemu-img create -f qcow2 -F qcow2 -b "$BASE" "$IMAGE" >/dev/null
qemu-img resize "$IMAGE" "${DISK_GB}G" >/dev/null

echo "==> generating cloud-init seed (ubuntu user + SSH key)"
cat > "$USER_DATA" <<EOF
#cloud-config
hostname: hcma-vm-test
users:
  - name: ubuntu
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - $KEY
EOF
printf 'instance-id: hcma-vm-test\nlocal-hostname: hcma-vm-test\n' > "$META_DATA"
cloud-localds "$SEED" "$USER_DATA" "$META_DATA"

echo "==> starting VM (QEMU/KVM, -cpu host for nested virtualization)"
qemu-system-x86_64 \
  -enable-kvm -cpu host -smp "$CPUS" -m "$RAM_MB" \
  -drive file="$IMAGE",if=virtio \
  -drive file="$SEED",if=virtio,format=raw \
  -netdev user,id=net0,hostfwd=tcp::${SSH_PORT}-:22,hostfwd=tcp::${DASH_FWD}-:8787 \
  -device virtio-net-pci,netdev=net0 \
  -display none -daemonize

echo "==> waiting for the VM to start (SSH :$SSH_PORT)"
SSH_OPTS="-p $SSH_PORT -o ConnectTimeout=3 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
# scp uses uppercase -P for the port; ssh uses lowercase -p.
SCP_OPTS="-P $SSH_PORT -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
for i in $(seq 1 60); do
  if ssh $SSH_OPTS ubuntu@localhost true 2>/dev/null; then
    echo "    VM ready (attempt $i)"
    break
  fi
  if [ "$i" -eq 60 ]; then
    echo "ERROR: VM did not respond to SSH within 5 minutes" >&2
    exit 1
  fi
  sleep 5
done

echo "==> copying hcma-vm-provision.sh and running the installation (may take several minutes)"
scp $SCP_OPTS "$HERE/hcma-vm-provision.sh" ubuntu@localhost:/tmp/hcma-vm-provision.sh
ssh $SSH_OPTS ubuntu@localhost 'bash /tmp/hcma-vm-provision.sh'

echo ""
echo ""
echo "==> TEST COMPLETE =="
echo "    Dashboard:   https://localhost:${DASH_FWD}/   (accept the self-signed certificate)"
echo "    VM SSH: ssh -p $SSH_PORT ubuntu@localhost"
echo "    log:         tail -f /var/log/hcma-install.log   (inside the VM)"
echo ""
echo "    To stop the VM:  sh hcma-vm-teardown.sh"
