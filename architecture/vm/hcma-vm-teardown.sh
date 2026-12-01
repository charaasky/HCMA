#!/bin/sh
# hcma-vm-teardown.sh — stops the installation test VM and deletes its image/seed (.vm/).
# Runs on the HOST (where hcma-vm-test.sh was executed).
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"

echo "==> stopping the test VM"
# The qemu process was started with the $HERE/.vm/ubuntu-24.04.img image.
pkill -f "qemu-system-x86_64.*${HERE}/.vm/ubuntu-24.04.img" 2>/dev/null || true
# Fallback: stop any qemu process using a .vm image from this tree.
pkill -f "qemu-system-x86_64.*/\.vm/ubuntu-24.04.img" 2>/dev/null || true

sleep 1

echo "==> removing image and seed (.vm/)"
rm -rf "$HERE/.vm"

echo "==> done. VM stopped and ~40 GB freed."
