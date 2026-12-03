#!/bin/sh
# distro.sh — Linux distribution detection and package mapping.
# Source this file (`.`) from installation scripts; do not execute it directly.
#
# Exposes:
#   DISTRO_ID     -> ubuntu / debian / fedora / arch / opensuse / alpine / ...
#   distro_ok     -> 0 for supported distributions, 1 otherwise
#   PKG_UPDATE    -> refresh package indexes
#   PKG_INSTALL   -> install packages without confirmation
#   HEADERS_PKG   -> kernel headers package
#   GO_PKG, BPFTOOL_PKG, NFT_PKG, AUDIT_PKG, SS_PKG, SHADOW_PKG, PYTHON_PKG
#   BUILD_PKGS    -> toolchain to build the guest kernel (vmlinux)
#   ROOTFS_PKGS   -> ext4 rootfs build tools (mmdebstrap is Debian/Ubuntu only)
#   LIBELF_PKG    -> libelf headers for the guest kernel build
#   QEMU_PKGS     -> QEMU and cloud-image tools for the VM test host

if [ -f /etc/os-release ]; then
  . /etc/os-release
else
  ID=unknown
  ID_LIKE=""
fi

DISTRO_ID="${ID:-unknown}"
distro_ok=0

case "$DISTRO_ID" in
  # ── Debian / Ubuntu (apt) ──────────────────────────────────────────────
  debian|ubuntu|linuxmint|pop|elementary|kali|raspbian|devuan|zorin|mx|deepin|uos|tuxedo|neon)
    PKG_UPDATE="apt-get update"
    PKG_INSTALL="apt-get install -y"
    case "$DISTRO_ID" in
      debian) HEADERS_PKG="linux-headers-amd64" ;;
      *)      HEADERS_PKG="linux-headers-generic" ;;
    esac
    GO_PKG="golang-go"; BPFTOOL_PKG="bpftool"; NFT_PKG="nftables"; AUDIT_PKG="auditd"
    SS_PKG="iproute2"; SHADOW_PKG="passwd"; PYTHON_PKG="python3"
    BUILD_PKGS="gcc make bc bison flex libelf-dev xz-utils"
    ROOTFS_PKGS="mmdebstrap e2fsprogs"
    LIBELF_PKG="libelf-dev"
    QEMU_PKGS="qemu-system-x86 qemu-utils cloud-image-utils"
    ;;
  # ── RHEL / Fedora (dnf) ────────────────────────────────────────────────
  fedora|rhel|centos|rocky|almalinux|ol|amzn|oracle|virtuozzo|cloudlinux|sangoma)
    PKG_UPDATE="dnf check-update"
    PKG_INSTALL="dnf install -y"
    HEADERS_PKG="kernel-devel"; GO_PKG="golang"; BPFTOOL_PKG="bpftool"; NFT_PKG="nftables"
    AUDIT_PKG="audit"; SS_PKG="iproute"; SHADOW_PKG="shadow-utils"; PYTHON_PKG="python3"
    BUILD_PKGS="gcc make bc bison flex elfutils-libelf-devel xz"
    ROOTFS_PKGS=""
    LIBELF_PKG="elfutils-libelf-devel"
    QEMU_PKGS="qemu-system-x86 qemu-img cloud-utils"
    ;;
  # ── Arch (pacman) ──────────────────────────────────────────────────────
  arch|manjaro|endeavouros|garuda|artix|cachyos)
    PKG_UPDATE="pacman -Sy"
    PKG_INSTALL="pacman -S --noconfirm"
    HEADERS_PKG="linux-headers"; GO_PKG="go"; BPFTOOL_PKG="bpftool"; NFT_PKG="nftables"
    AUDIT_PKG="audit"; SS_PKG="iproute2"; SHADOW_PKG="shadow"; PYTHON_PKG="python"
    BUILD_PKGS="gcc make bc bison flex libelf xz"
    ROOTFS_PKGS=""
    LIBELF_PKG="libelf"
    QEMU_PKGS="qemu-system-x86 qemu-img"
    ;;
  # ── openSUSE (zypper) ──────────────────────────────────────────────────
  opensuse*|sles|suse)
    PKG_UPDATE="zypper refresh"
    PKG_INSTALL="zypper --non-interactive install"
    HEADERS_PKG="kernel-devel"; GO_PKG="go"; BPFTOOL_PKG="bpftool"; NFT_PKG="nftables"
    AUDIT_PKG="audit"; SS_PKG="iproute2"; SHADOW_PKG="shadow"; PYTHON_PKG="python3"
    BUILD_PKGS="gcc make bc bison flex libelf-devel xz"
    ROOTFS_PKGS=""
    LIBELF_PKG="libelf-devel"
    QEMU_PKGS="qemu-x86 qemu-tools"
    ;;
  # ── Alpine (apk) ───────────────────────────────────────────────────────
  alpine)
    PKG_UPDATE="apk update"
    PKG_INSTALL="apk add"
    HEADERS_PKG="linux-headers"; GO_PKG="go"; BPFTOOL_PKG="bpftool"; NFT_PKG="nftables"
    AUDIT_PKG="audit"; SS_PKG="iproute2"; SHADOW_PKG="shadow"; PYTHON_PKG="python3"
    BUILD_PKGS="gcc make bc bison flex elfutils-dev xz"
    ROOTFS_PKGS=""
    LIBELF_PKG="elfutils-dev"
    QEMU_PKGS="qemu-system-x86_64 qemu-img"
    ;;
  # ── fallback by ID_LIKE ───────────────────────────────────────────────
  *)
    case "${ID_LIKE:-}" in
      *debian*|*ubuntu*)
        PKG_UPDATE="apt-get update"; PKG_INSTALL="apt-get install -y"
        HEADERS_PKG="linux-headers-generic"; GO_PKG="golang-go"; BPFTOOL_PKG="bpftool"
        NFT_PKG="nftables"; AUDIT_PKG="auditd"; SS_PKG="iproute2"; SHADOW_PKG="passwd"; PYTHON_PKG="python3"
        BUILD_PKGS="gcc make bc bison flex libelf-dev xz-utils"
        ROOTFS_PKGS="mmdebstrap e2fsprogs"
        LIBELF_PKG="libelf-dev"
        QEMU_PKGS="qemu-system-x86 qemu-utils cloud-image-utils" ;;
      *rhel*|*fedora*)
        PKG_UPDATE="dnf check-update"; PKG_INSTALL="dnf install -y"
        HEADERS_PKG="kernel-devel"; GO_PKG="golang"; BPFTOOL_PKG="bpftool"
        NFT_PKG="nftables"; AUDIT_PKG="audit"; SS_PKG="iproute"; SHADOW_PKG="shadow-utils"; PYTHON_PKG="python3"
        BUILD_PKGS="gcc make bc bison flex elfutils-libelf-devel xz"
        ROOTFS_PKGS=""
        LIBELF_PKG="elfutils-libelf-devel"
        QEMU_PKGS="qemu-system-x86 qemu-img cloud-utils" ;;
      *arch*)
        PKG_UPDATE="pacman -Sy"; PKG_INSTALL="pacman -S --noconfirm"
        HEADERS_PKG="linux-headers"; GO_PKG="go"; BPFTOOL_PKG="bpftool"
        NFT_PKG="nftables"; AUDIT_PKG="audit"; SS_PKG="iproute2"; SHADOW_PKG="shadow"; PYTHON_PKG="python"
        BUILD_PKGS="gcc make bc bison flex libelf xz"
        ROOTFS_PKGS=""
        LIBELF_PKG="libelf"
        QEMU_PKGS="qemu-system-x86 qemu-img" ;;
      *)
        distro_ok=1
        PKG_UPDATE=""; PKG_INSTALL=""
        HEADERS_PKG=""; GO_PKG=""; BPFTOOL_PKG=""; NFT_PKG=""; AUDIT_PKG=""
        SS_PKG=""; SHADOW_PKG=""; PYTHON_PKG=""; QEMU_PKGS=""
        BUILD_PKGS=""; ROOTFS_PKGS=""; LIBELF_PKG="" ;;
    esac
    ;;
esac
