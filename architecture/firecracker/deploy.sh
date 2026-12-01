#!/bin/sh
# deploy.sh — deploys the Firecracker microVM (hardware boundary) and out-of-band signal.
# SPDX-License-Identifier: Apache-2.0
#
# Consolidates the ROOT steps for gVisor→Firecracker migration (one-time, idempotent):
#   1) install Firecracker (apt or verify an existing binary)
#   2) place the guest kernel (vmlinux) and ext4 rootfs in /var/lib/hcma-firecracker/
#   3) hcma-audit group (read ledgers/store for the dashboard)
#   4) monitor store permissions (read-only for hcma-audit)
#   5) auditd rules (out-of-band signal) → /etc/audit/rules.d/hcma.rules
#   6) hcma-firecracker.service systemd unit + daemon-reload
#
# Does NOT automatically perform CUTOVER (stop gVisor + start Firecracker): this is a one-time
# human decision. The cutover commands are printed at the end.
#
# Pass the kernel and rootfs through environment variables (or arguments):
#   sudo HCMA_VMLINUX=/ruta/vmlinux HCMA_ROOTFS=/ruta/rootfs.ext4 sh deploy.sh
# or:
#   sudo sh deploy.sh /ruta/vmlinux /ruta/rootfs.ext4
#
# Usage:  sudo sh deploy.sh [vmlinux] [rootfs.ext4]
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "Re-ejecutando con sudo (necesito root)..."
  exec sudo sh "$0" "$@"
fi

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
DASH_USER="${HCMA_DASH_USER:-${SUDO_USER:-$(logname 2>/dev/null || true)}}"
[ -n "${DASH_USER}" ] || DASH_USER="root"
FIRECRACKER_DIR="/var/lib/hcma-firecracker"
FIRECRACKER_BIN="/usr/bin/firecracker"

VMLINUX="${HCMA_VMLINUX:-${1:-}}"
ROOTFS="${HCMA_ROOTFS:-${2:-}}"

paso() { echo ""; echo "=== $1 ==="; }

# Resolve __HCMA_REPO__ to the actual repository path when installing a systemd
# unit (portability: the .service files do not hard-code /home/charasky).
instalar_servicio() {
  sed -e "s|__HCMA_REPO__|${REPO}|g" -e "s|__HCMA_DASH_USER__|${DASH_USER:-}|g" "$1" > "$2"
  chmod 0644 "$2"
  echo "  ok: $2"
}


# ---- 1. firecracker ----
paso "[1/6] Instalar firecracker"
if [ -x "${FIRECRACKER_BIN}" ]; then
  echo "  ok: firecracker ya instalado en ${FIRECRACKER_BIN}"
else
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update || true
    if apt-cache show firecracker >/dev/null 2>&1; then
      echo "  instalando firecracker vía apt..."
      apt-get install -y firecracker
      FC_OK=1
    fi
  fi
  if [ "${FC_OK:-0}" != "1" ]; then
    echo "  firecracker no está en los repos; descargando binario de GitHub..."
    FC_VERSION="${FIRECRACKER_VERSION:-1.18.0}"
    # Atomic download: use a dedicated temporary file and directory to avoid conflicts
    # with another user's existing .tgz and transient write failures; retry network requests.
    FC_TGZ="$(mktemp /tmp/firecracker-v${FC_VERSION}-XXXXXX.tgz)"
    FC_EXT="$(mktemp -d /tmp/fc-extract-XXXXXX)"
    curl -fsSL --retry 3 --retry-delay 2 -o "$FC_TGZ" \
      "https://github.com/firecracker-microvm/firecracker/releases/download/v${FC_VERSION}/firecracker-v${FC_VERSION}-x86_64.tgz"
    tar -xzf "$FC_TGZ" -C "$FC_EXT" --strip-components=1
    install -m 0755 "$FC_EXT/firecracker-v${FC_VERSION}-x86_64" "${FIRECRACKER_BIN}"
    rm -rf "$FC_TGZ" "$FC_EXT"
  fi
  if [ ! -x "${FIRECRACKER_BIN}" ]; then
    echo "  ❌ firecracker no quedó en ${FIRECRACKER_BIN}; verificalo e instalalo a mano." >&2
    exit 1
  fi
fi
"${FIRECRACKER_BIN}" --version 2>/dev/null | head -n 1 || true

# ---- 2. kernel + rootfs ----
paso "[2/6] Kernel huésped (vmlinux) + rootfs ext4"
install -d -m 0755 "${FIRECRACKER_DIR}"

if [ -n "${VMLINUX}" ] && [ -f "${VMLINUX}" ]; then
  install -m 0644 "${VMLINUX}" "${FIRECRACKER_DIR}/vmlinux"
  echo "  vmlinux: ${VMLINUX} → ${FIRECRACKER_DIR}/vmlinux"
elif [ -f "${FIRECRACKER_DIR}/vmlinux" ]; then
  echo "  ok: vmlinux ya presente en ${FIRECRACKER_DIR}/vmlinux"
else
  echo "  ⚠️  no se encontró vmlinux. Pasalo como: sudo HCMA_VMLINUX=/ruta/vmlinux sh deploy.sh" >&2
fi

if [ -n "${ROOTFS}" ] && [ -f "${ROOTFS}" ]; then
  install -m 0644 "${ROOTFS}" "${FIRECRACKER_DIR}/rootfs.ext4"
  echo "  rootfs: ${ROOTFS} → ${FIRECRACKER_DIR}/rootfs.ext4"
elif [ -f "${FIRECRACKER_DIR}/rootfs.ext4" ]; then
  echo "  ok: rootfs ya presente en ${FIRECRACKER_DIR}/rootfs.ext4"
else
  echo "  ⚠️  no se encontró rootfs.ext4. Pasalo como: sudo HCMA_ROOTFS=/ruta/rootfs.ext4 sh deploy.sh" >&2
fi

# ---- 2b. config.json + lanzar.py (read from /var/lib, NOT /home due to ProtectHome) ----
paso "[2b/6] config.json (parámetros de VM) + lanzar.py → /var/lib/hcma-firecracker"
# Parameters selectable during installation (and subsequently editable in the dashboard):
#   HCMA_VM_VCPU (default 1), HCMA_VM_MEM (default 512, multiple of 64), HCMA_VM_SMT (default false).
HCMA_VM_VCPU="${HCMA_VM_VCPU:-1}"
HCMA_VM_MEM="${HCMA_VM_MEM:-512}"
HCMA_VM_SMT="${HCMA_VM_SMT:-false}"
HCMA_VM_VCPU="$HCMA_VM_VCPU" HCMA_VM_MEM="$HCMA_VM_MEM" HCMA_VM_SMT="$HCMA_VM_SMT" \
  python3 "${REPO}/architecture/firecracker/generar_config.py" \
  "${REPO}/architecture/firecracker/config.json" > "${FIRECRACKER_DIR}/config.json"
# systemd limits drop-in derived from the parameters (so MemoryMax/CPUQuota do NOT diverge)
install -d -m 0755 /etc/systemd/system/hcma-firecracker.service.d
printf '[Service]\nMemoryMax=%dM\nCPUQuota=%d%%\n' \
  "$((HCMA_VM_MEM + 64))" "$(((HCMA_VM_VCPU + 1) * 100))" \
  > /etc/systemd/system/hcma-firecracker.service.d/10-limits.conf
install -m 0755 "${REPO}/architecture/firecracker/lanzar.py" "${FIRECRACKER_DIR}/lanzar.py"
echo "  ok: config.json (vcpu=${HCMA_VM_VCPU} mem=${HCMA_VM_MEM}M smt=${HCMA_VM_SMT}) + lanzar.py instalados"

# ---- 3. audit group ----
paso "[3/6] Grupo de auditoría hcma-audit"
if getent group hcma-audit >/dev/null 2>&1; then
  echo "  ok: grupo hcma-audit ya existe (gid $(getent group hcma-audit | cut -d: -f3))"
else
  groupadd --system --gid 1002 hcma-audit
  echo "  creado: grupo hcma-audit (gid 1002)"
fi
usermod -a -G hcma-audit "$DASH_USER" 2>/dev/null || echo "  AVISO: no se pudo agregar $DASH_USER a hcma-audit"

# ---- 4. store permissions (read-only for the dashboard) ----
paso "[4/6] Permisos del store del monitor (read-only hcma-audit)"
if [ -d /var/lib/hcma-monitor ]; then
  chgrp -R hcma-audit /var/lib/hcma-monitor 2>/dev/null || true
  chmod 750 /var/lib/hcma-monitor /var/lib/hcma-monitor/store 2>/dev/null || true
  [ -f /var/lib/hcma-monitor/store/memoria.db ] && chmod 640 /var/lib/hcma-monitor/store/memoria.db || true
  [ -f /var/lib/hcma-monitor/nonces.log ] && chmod 640 /var/lib/hcma-monitor/nonces.log || true
  echo "  ok: /var/lib/hcma-monitor legible por hcma-audit (escritura sigue del UID del monitor)"
else
  echo "  AVISO: /var/lib/hcma-monitor no existe aún (¿montaste la arquitectura?)"
fi

# ---- 4b. non-root user for Firecracker + hcma-vsock group ----
paso "[4b/6] Usuario hcma-firecracker (NO-root) + grupo hcma-vsock"
if getent group hcma-vsock >/dev/null 2>&1; then
  echo "  ok: grupo hcma-vsock ya existe (gid $(getent group hcma-vsock | cut -d: -f3))"
else
  groupadd --system hcma-vsock
  echo "  creado: grupo hcma-vsock"
fi
if getent passwd hcma-firecracker >/dev/null 2>&1; then
  echo "  ok: usuario hcma-firecracker ya existe (uid $(id -u hcma-firecracker))"
else
  # FIXED UID 995: the px-motor policy pins the subject by UID. If 995 is occupied, another
  # is AUTO-ASSIGNED and resolved dynamically in px-motor/deploy.sh (id -u). Do not hard-code it.
  if getent passwd 995 >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin hcma-firecracker
    echo "  creado: usuario hcma-firecracker (uid $(id -u hcma-firecracker); el 995 estaba ocupado)"
  else
    useradd --system --no-create-home --uid 995 --shell /usr/sbin/nologin hcma-firecracker
    echo "  creado: usuario hcma-firecracker (uid 995)"
  fi
fi
usermod -a -G kvm,hcma-vsock hcma-firecracker
echo "  hcma-firecracker en grupos: kvm + hcma-vsock (sin capabilities, sin home)"

# ---- 5. auditd rules ----
paso "[5/6] Reglas auditd (señal fuera de banda)"
if [ -d /etc/audit/rules.d ]; then
  install -m 0640 "${REPO}/architecture/firecracker/auditd.rules" /etc/audit/rules.d/hcma.rules
  if command -v augenrules >/dev/null 2>&1; then
    # The -w watches fail if the path does not exist yet (e.g. deploy.sh without core setup).
    # This is expected and must NOT abort deployment: the out-of-band signal is defense in depth.
    augenrules --load || echo "  ⚠️  algunas reglas auditd no cargaron (rutas aún no montadas; se cargan en el flujo completo)"
  elif command -v auditctl >/dev/null 2>&1; then
    auditctl -R /etc/audit/rules.d/hcma.rules || echo "  ⚠️  algunas reglas auditd no cargaron (rutas aún no montadas)"
  else
    echo "  ⚠️  auditd instalado pero augenrules/auditctl no disponible" >&2
  fi
else
  echo "  ⚠️  auditd no instalado (sin /etc/audit/rules.d). Se omite la señal fuera de banda."
  echo "     Para activarla: sudo apt-get install -y auditd y re-correr este script." >&2
fi

# ---- 6. systemd units ----
paso "[6/6] Unidades systemd (firecracker + audit-watcher + monitor actualizado)"
instalar_servicio "${REPO}/architecture/firecracker/hcma-firecracker.service" \
  /etc/systemd/system/hcma-firecracker.service
instalar_servicio "${REPO}/architecture/scripts/hcma-audit-watcher.service" \
  /etc/systemd/system/hcma-audit-watcher.service
# Reinstall the monitor to pick up SupplementaryGroups=hcma-vsock (needed for vsock socket
# ownership). The actual restart occurs during CUTOVER.
install -m 0644 "${REPO}/architecture/scripts/hcma-monitor.service" \
  /etc/systemd/system/hcma-monitor.service
systemctl daemon-reload
# audit-watcher = DETECTION (out-of-band auditd → monitor signal). Enable it
# (starts at boot) and start it now, like the rest of the host TCB. If auditd has no
# rules loaded, it starts but sees no lines: detection fails open (static
# containment remains in effect).
systemctl enable hcma-audit-watcher.service >/dev/null 2>&1 || true
systemctl start  hcma-audit-watcher.service 2>/dev/null \
  || echo "  ⚠️  audit-watcher no arrancó; mirá: journalctl -u hcma-audit-watcher -n 40"
echo "  unidades instaladas, daemon recargado y audit-watcher habilitado"

echo ""
echo "================================================================================"
echo " Despliegue Firecracker completo."
echo ""
echo " CUTOVER (decisión humana): reemplaza gVisor por Firecracker:"
echo "   1. Configurar el monitor en modo vsock (drop-in):"
echo "        sudo mkdir -p /etc/systemd/system/hcma-monitor.service.d"
echo "        printf '[Service]\\nEnvironment=HCMA_VSOCK_UDS=/run/hcma/vsock.sock_5000\\n' |"
echo "          sudo tee /etc/systemd/system/hcma-monitor.service.d/vsock.conf"
echo "   2. sudo systemctl stop hcma-agent-sandbox.service    # apagar gVisor"
echo "   3. sudo systemctl restart hcma-monitor.service      # recargar con vsock"
echo "   4. sudo systemctl start hcma-firecracker.service    # arrancar la microVM"
echo "      (para que quede fijo: sudo systemctl enable hcma-firecracker.service)"
echo ""
echo " Mientras no hagas el cutover, el sandbox gVisor + auditd sigue siendo la defensa vigente."
echo "================================================================================"
