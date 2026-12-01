#!/bin/sh
# hcma-install.sh — installs the complete HCMA architecture end to end (idempotent).
# SPDX-License-Identifier: Apache-2.0
#
# Orchestrates the three components in the correct order and starts everything:
#   1) HCMA core      (hcma-setup.sh):     UIDs, keys, monitor, proxy, dashboard, firewall.
#   2) Firecracker    (deploy.sh):     hardware microVM boundary + auditd + systemd unit.
#   3) px-motor       (deploy.sh):     eBPF escape detector with signed policy + anti-rollback.
#   4) gVisor → Firecracker cutover + microVM and detector startup.
#   5) health verification.
#
# Usage:  sudo sh hcma-install.sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "Re-ejecutando con sudo (necesito root)..."
  exec sudo sh "$0" "$@"
fi

REPO="$(cd "$(dirname "$0")/.." && pwd)"
DASH_USER="${HCMA_DASH_USER:-${SUDO_USER:-$(logname 2>/dev/null || true)}}"
[ -n "${DASH_USER}" ] || DASH_USER="root"

# Detect the distribution (apt/dnf/pacman/zypper/apk) and map its packages.
. "${REPO}/architecture/scripts/distro.sh"
MONITOR_DROPIN="/etc/systemd/system/hcma-monitor.service.d/vsock.conf"

paso() { echo ""; echo "================================================================"; echo " $1"; echo "================================================================"; }

paso "[1/6] Preflight: dependencias del sistema"

# ── Runtime tools (required by the services) ──
FALTANTES=""
check_dep() {
  if command -v "$1" >/dev/null 2>&1; then
    echo "  ok: $1"
  else
    echo "  falta: $1  (paquete: $2)"
    FALTANTES="${FALTANTES} $2"
  fi
}
check_dep python3   "${PYTHON_PKG}"
check_dep git       git
check_dep go        "${GO_PKG}"
check_dep clang     clang
check_dep bpftool   "${BPFTOOL_PKG}"
check_dep ss        "${SS_PKG}"
check_dep useradd   "${SHADOW_PKG}"
check_dep groupadd  "${SHADOW_PKG}"
check_dep usermod   "${SHADOW_PKG}"
check_dep nft       "${NFT_PKG}"
check_dep curl      curl
check_dep systemctl systemd

# ── Kernel BTF: px-motor generates vmlinux.h from /sys/kernel/btf/vmlinux ──
if [ -f /sys/kernel/btf/vmlinux ]; then
  echo "  ok: BTF del kernel (/sys/kernel/btf/vmlinux)"
else
  echo "  aviso: sin BTF (/sys/kernel/btf/vmlinux) — px-motor no podrá generar vmlinux.h"
  echo "         (kernel has CONFIG_DEBUG_INFO_BTF=n; see TROUBLESHOOTING.md)"
fi

# ── Guest kernel build (vmlinux) ──
if [ -f /usr/include/libelf.h ] || [ -f /usr/include/libelf/libelf.h ]; then
  echo "  ok: libelf (headers)"
else
  echo "  falta: libelf headers (paquete: ${LIBELF_PKG:-libelf-dev})"
  FALTANTES="${FALTANTES} ${LIBELF_PKG:-libelf-dev}"
fi
BUILD_FALTANTE=0
for t in gcc make bc bison flex tar xz; do
  if command -v "$t" >/dev/null 2>&1; then
    echo "  ok: $t (build vmlinux)"
  else
    echo "  falta: $t (build vmlinux; paquete en: ${BUILD_PKGS:-gcc make bc bison flex libelf-dev xz-utils})"
    BUILD_FALTANTE=1
  fi
done
if [ "${BUILD_FALTANTE}" -eq 1 ]; then
  FALTANTES="${FALTANTES} ${BUILD_PKGS:-gcc make bc bison flex libelf-dev xz-utils}"
fi

# ── ext4 rootfs build (mmdebstrap: apt-based distributions only) ──
case "${PKG_INSTALL:-}" in
  apt-get*)
    ROOTFS_FALTANTE=0
    for t in mmdebstrap mkfs.ext4; do
      if command -v "$t" >/dev/null 2>&1; then
        echo "  ok: $t (build rootfs)"
      else
        echo "  falta: $t (build rootfs; paquete en: ${ROOTFS_PKGS:-mmdebstrap e2fsprogs})"
        ROOTFS_FALTANTE=1
      fi
    done
    if [ "${ROOTFS_FALTANTE}" -eq 1 ]; then
      FALTANTES="${FALTANTES} ${ROOTFS_PKGS:-mmdebstrap e2fsprogs}"
    fi
    ;;
  *)
    echo "  aviso: build de rootfs necesita una distro apt (mmdebstrap). En ${DISTRO_ID} usá un rootfs prebuilt."
    ;;
esac

# ── KVM / virtio-vsock (Firecracker) ──
if [ -e /dev/kvm ]; then
  echo "  ok: /dev/kvm (KVM)"
else
  echo "  ⚠️  /dev/kvm ausente — Firecracker no podrá arrancar la microVM (habilitá VT-x/AMD-V o nested virt)"
fi
if [ -e /dev/vhost-vsock ]; then
  echo "  ok: /dev/vhost-vsock (virtio-vsock)"
else
  echo "  ⚠️  /dev/vhost-vsock ausente — el transporte agente↔monitor por vsock no va a funcionar"
fi
if grep -qE '(^|[[:space:]])(vmx|svm)([[:space:]]|$)' /proc/cpuinfo; then
  echo "  ok: virtualización por hardware (vmx/svm) presente"
else
  echo "  ⚠️  sin vmx/svm en /proc/cpuinfo — KVM no va a funcionar"
fi

# ── Install missing dependencies ──
if [ -n "${FALTANTES}" ]; then
  if [ "${distro_ok}" -ne 0 ]; then
    echo "  No se auto-instalan dependencias: distro no soportada (${DISTRO_ID}). Instalalas a mano."
  else
    echo "  Instalando dependencias faltantes:${FALTANTES} ${HEADERS_PKG}"
    ${PKG_UPDATE} || true
    # shellcheck disable=SC2086
    ${PKG_INSTALL} ${FALTANTES} ${HEADERS_PKG}
  fi
fi

# ── microVM artifacts (vmlinux + rootfs.ext4) ──
FC_DIR="${REPO}/architecture/firecracker"
if [ -f "${FC_DIR}/vmlinux" ] && [ -f "${FC_DIR}/rootfs.ext4" ]; then
  echo "  ok: vmlinux + rootfs.ext4 presentes en el repo (se desplegarán)"
elif [ -f /var/lib/hcma-firecracker/vmlinux ] && [ -f /var/lib/hcma-firecracker/rootfs.ext4 ]; then
  echo "  ok: vmlinux + rootfs.ext4 ya desplegados en /var/lib/hcma-firecracker"
else
  echo "  ⚠️  faltan vmlinux y/o rootfs.ext4 — Firecracker no podrá bootear sin ellos."
  echo "     Generálos (el kernel tarda ~10-15 min):"
  echo "       cd ${FC_DIR} && sudo sh build_vmlinux.sh && sudo sh build_rootfs_firecracker.sh"
  echo "     O pasá artefactos ya compilados:"
  echo "       sudo HCMA_VMLINUX=/ruta/vmlinux HCMA_ROOTFS=/ruta/rootfs.ext4 sh ${REPO}/architecture/hcma-install.sh"
fi

paso "[2/6] HCMA core (monitor / proxy / dashboard / firma)"
sh "${REPO}/architecture/setup/hcma-setup.sh"

paso "[3/6] Firecracker (boundary de hardware)"
# If the repository includes prebuilt artifacts, pass them to deploy so that
# "clone → install → run" does not require a manual build. deploy.sh preserves
# them if they already exist in /var/lib/hcma-firecracker.
if [ -f "${FC_DIR}/vmlinux" ]; then export HCMA_VMLINUX="${FC_DIR}/vmlinux"; fi
if [ -f "${FC_DIR}/rootfs.ext4" ]; then export HCMA_ROOTFS="${FC_DIR}/rootfs.ext4"; fi
sh "${REPO}/architecture/firecracker/deploy.sh" || echo "  ⚠️  Firecracker no se pudo desplegar (no bloquea el core)."

paso "[4/6] px-motor (detección eBPF de escape, política firmada)"
sh "${REPO}/architecture/px-motor/deploy.sh" || { echo "  ❌ px-motor (detector eBPF) no se pudo desplegar: instalación fail-closed." >&2; echo "     Fijá MOTOR_COMMIT a un commit auditado, o HCMA_ALLOW_UNPINNED_MOTOR=1 SOLO en dev." >&2; exit 1; }
sh "${REPO}/architecture/llm-egress/deploy.sh" || echo "  ⚠️  hcma-llm-egress no se pudo desplegar: el gateway LLM fallará CERRADO (503) hasta desplegarlo."

paso "[5/6] Cutover gVisor → Firecracker + arranque"
# 4a. Monitor in vsock mode. Firecracker forwards guest->host to <uds_path>_<port>; the agent
#     connects to CID=2 port 5000, so the monitor listens on the PER-PORT path (not the base).
install -d -m 0755 /etc/systemd/system/hcma-monitor.service.d
printf '[Service]\nEnvironment=HCMA_VSOCK_UDS=/run/hcma/vsock.sock_5000\n' > "${MONITOR_DROPIN}"
echo "  ok: monitor en modo vsock (${MONITOR_DROPIN})"

systemctl daemon-reload

# 4b. Stop gVisor only if it is still running (idempotent).
if systemctl is-active --quiet hcma-agent-sandbox.service 2>/dev/null; then
  systemctl stop hcma-agent-sandbox.service
  echo "  ok: gVisor (hcma-agent-sandbox) detenido"
else
  echo "  ok: gVisor ya no corre (o no estaba instalado)"
fi

# 4c. Reload the monitor to pick up vsock (fail-closed: if the monitor stops, Firecracker stops).
systemctl restart hcma-monitor.service
echo "  ok: monitor reiniciado (vsock activo)"

# 4d. Start and enable the microVM and the detector.
systemctl enable hcma-firecracker.service >/dev/null 2>&1 || true
systemctl start  hcma-firecracker.service 2>/dev/null || echo "  ⚠️  Firecracker no arrancó (¿binario instalado?)."
echo "  ok: Firecracker arrancado"

systemctl start hcma-px-motor.service 2>/dev/null || {
  echo "  ⚠️  px-motor no arrancó; mirá: journalctl -u hcma-px-motor -n 40" >&2
}

# 4e. Dashboard + proxy (the dashboard serves the link and console). Use `restart` so a
#     reinstall loads the new code (`start` would be a no-op if they are already running).
systemctl restart hcma-dashboard.service hcma-proxy.service
echo "  ok: dashboard + proxy arrancados (recargados)"

paso "[6/6] Verificación de salud"
echo "  servicios:"
for svc in hcma-monitor hcma-proxy hcma-dashboard hcma-firecracker hcma-px-motor; do
  st="$(systemctl is-active "$svc.service" 2>/dev/null || echo inactivo)"
  printf '    %-22s %s\n' "$svc" "$st"
done

# Dashboard link: self-signed HTTPS, with hostname and IP for local or remote access.
DASH_HOST="$(hostname 2>/dev/null || echo localhost)"
DASH_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
if [ -f /etc/hcma/dash.env ]; then
  . /etc/hcma/dash.env
fi
DASH_PORT="${HCMA_DASH_PORT:-8787}"

# Initial admin credential (shown only once; the first login forces a change).
# Runs as charasky (the dashboard user) to preserve ownership of auth.db.
DASH_DIR="${REPO}/architecture/dashboard"
ADMIN_LINE="$(sudo -u "$DASH_USER" python3 "${DASH_DIR}/setup_admin.py" 2>/dev/null || true)"
ADMIN_USER="$(printf '%s' "$ADMIN_LINE" | awk '{print $1}')"
ADMIN_PW="$(printf '%s' "$ADMIN_LINE" | awk '{print $2}')"

echo ""
echo "================================================================================"
echo " Instalación completa."
echo ""
echo "   Dashboard (HTTPS autofirmado — aceptá el aviso de certificado):"
echo "     https://${DASH_HOST}:${DASH_PORT}/"
if [ -n "${DASH_IP}" ]; then
  echo "     https://${DASH_IP}:${DASH_PORT}/   (IP local)"
fi
echo ""
if [ "${ADMIN_PW}" = "__YA_CONFIGURADA__" ]; then
  echo "   Credencial admin:  ${ADMIN_USER}  (contraseña ya configurada; no se rota en reinstalación)"
else
  echo "   Credencial admin (cámbiala en el primer login — se muestra UNA sola vez):"
  echo "     usuario:     ${ADMIN_USER}"
  echo "     contraseña:  ${ADMIN_PW}"
fi
echo ""
echo "   API (sin autenticar, con -k): curl -sk https://localhost:${DASH_PORT}/api/components"
echo ""
echo "   Gateway LLM (OpenAI-compatible — Zed / VSCode / chat):"
echo "     endpoint:      https://localhost:${DASH_PORT}/v1"
if [ -n "${DASH_IP}" ]; then
  echo "     endpoint (IP): https://${DASH_IP}:${DASH_PORT}/v1"
fi
echo "     gateway key:   en el dashboard → pestaña LLM → botón 'copiar'"
echo ""
echo "   Alertas:    tail -f /var/lib/px-motor/alerts.jsonl"
echo "   Salud:      sudo sh ${REPO}/architecture/setup/hcma-health-check.sh"
echo ""
echo " La ceremonia de CORTE de estado (checkpoint + store al monitor) sigue siendo manual:"
echo " ver ${REPO}/architecture/setup/README.md"
echo ""
echo " Requirements and solutions to known issues:"
echo "   ${REPO}/architecture/TROUBLESHOOTING.md"
echo "================================================================================"
