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
#   sudo HCMA_VMLINUX=/path/vmlinux HCMA_ROOTFS=/path/rootfs.ext4 sh deploy.sh
# or:
#   sudo sh deploy.sh /path/vmlinux /path/rootfs.ext4
#
# Usage:  sudo sh deploy.sh [vmlinux] [rootfs.ext4]
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "Re-running with sudo (root is required)..."
  exec sudo sh "$0" "$@"
fi

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
. "${REPO}/architecture/scripts/i18n.sh"
hcmai_parse_lang "$@"
# (#226) el dashboard corre bajo el usuario de sistema hcma-dash; el default debe reflejar ese UID
# dedicado (no el operador humano que invoca sudo), o el grupo hcma-audit se asignaría al humano.
DASH_USER="${HCMA_DASH_USER:-hcma-dash}"
if [ -z "${DASH_USER}" ] || [ "${DASH_USER}" = "root" ]; then
  echo "ERROR: DASH_USER is unset or 'root'; the dashboard/services must NEVER run as root." >&2
  echo "       Set HCMA_DASH_USER=<unprivileged-user> (default: hcma-dash)." >&2
  exit 1
fi
FIRECRACKER_DIR="/var/lib/hcma-firecracker"
FIRECRACKER_BIN="/usr/bin/firecracker"

VMLINUX="${HCMA_VMLINUX:-${1:-}}"
ROOTFS="${HCMA_ROOTFS:-${2:-}}"

paso() { echo ""; echo "=== $1 ==="; }

# Resolve __HCMA_REPO__ to the actual repository path when installing a systemd
# unit (portability: the .service files do not hard-code the operator's home).
instalar_servicio() {
  sed -e "s|__HCMA_REPO__|${REPO}|g" -e "s|__HCMA_DASH_USER__|${DASH_USER:-}|g" "$1" > "$2"
  chmod 0644 "$2"
  echo "  ok: $2"
}


# ---- 1. firecracker ----
paso "[1/6] Install Firecracker"
if [ -x "${FIRECRACKER_BIN}" ]; then
  echo "  ok: firecracker already installed at ${FIRECRACKER_BIN}"
else
  # (#227) instalar SIEMPRE desde el release de GitHub con SHA-256 FIJADO: el path apt instalaba
  # firecracker SIN pin (el binario de la distro no es el release auditado). Sin pin no se instala.
  FC_VERSION="${FIRECRACKER_VERSION:-1.18.0}"
    # Atomic download: use a dedicated temporary directory (not just a file) so the .tgz keeps
    # its release filename and sha256sum -c can match it; retry network requests on failure.
    FC_DIR="$(mktemp -d /tmp/fc-download-XXXXXX)"
    # cleanup ante fallo de curl/tar (set -e): no dejar el dir temporal huérfano.
    trap 'rm -rf "${FC_DIR}"' EXIT INT TERM
    FC_TGZ="$FC_DIR/firecracker-v${FC_VERSION}-x86_64.tgz"
    FC_BASE="https://github.com/firecracker-microvm/firecracker/releases/download/v${FC_VERSION}"
    curl -fsSL --retry 3 --retry-delay 2 -o "$FC_TGZ" \
      "${FC_BASE}/firecracker-v${FC_VERSION}-x86_64.tgz"
    # (hallazgo #3) verificar contra un SHA-256 FIJADO en el repo/entorno, NO contra el
    # .sha256.txt descargado del MISMO origen (eso solo detecta corrupción, no un release alterado).
    # Sin hash fijado no se instala: Firecracker es parte del ancla de confianza (boundary de HW).
    EXPECT="${FIRECRACKER_SHA256:-}"
    if [ -z "$EXPECT" ]; then
      if [ "${HCMA_ALLOW_UNVERIFIED_FIRECRACKER:-0}" = "1" ]; then
        echo "  AVISO: firecracker descargado SIN hash fijado (HCMA_ALLOW_UNVERIFIED_FIRECRACKER=1)" >&2
      else
        te "  ❌ FIRECRACKER_SHA256 not pinned. Pin the audited SHA-256 of v${FC_VERSION} and retry," "  ❌ FIRECRACKER_SHA256 no fijado. Fijá el SHA-256 auditado de v${FC_VERSION} y reintentá,"
        te "     or ONLY in dev HCMA_ALLOW_UNVERIFIED_FIRECRACKER=1." "     o SOLO en dev HCMA_ALLOW_UNVERIFIED_FIRECRACKER=1."
        rm -rf "$FC_DIR"
        exit 1
      fi
    else
      ACTUAL=$(sha256sum "$FC_TGZ" | awk '{print $1}')
      if [ "$ACTUAL" != "$EXPECT" ]; then
        echo "  ❌ Firecracker SHA-256 mismatch (esperado $EXPECT, obtenido $ACTUAL); refusing." >&2
        rm -rf "$FC_DIR"
        exit 1
      fi
      echo "  ok: firecracker v${FC_VERSION} verificado (sha256=$ACTUAL)"
    fi
    FC_EXT="$FC_DIR/extract"
    mkdir -p "$FC_EXT"
    tar -xzf "$FC_TGZ" -C "$FC_EXT" --strip-components=1
    install -m 0755 "$FC_EXT/firecracker-v${FC_VERSION}-x86_64" "${FIRECRACKER_BIN}"
    rm -rf "$FC_DIR"
    trap - EXIT INT TERM
  if [ ! -x "${FIRECRACKER_BIN}" ]; then
    echo "  ❌ firecracker was not installed at ${FIRECRACKER_BIN}; check and install it manually." >&2
    exit 1
  fi
fi
"${FIRECRACKER_BIN}" --version 2>/dev/null | head -n 1 || true

# ---- 2. kernel + rootfs ----
paso "[2/6] Guest kernel (vmlinux) + rootfs ext4"
install -d -m 0755 "${FIRECRACKER_DIR}"

if [ -n "${VMLINUX}" ] && [ -f "${VMLINUX}" ]; then
  install -m 0644 "${VMLINUX}" "${FIRECRACKER_DIR}/vmlinux"
  echo "  vmlinux: ${VMLINUX} → ${FIRECRACKER_DIR}/vmlinux"
elif [ -f "${FIRECRACKER_DIR}/vmlinux" ]; then
  echo "  ok: vmlinux already present at ${FIRECRACKER_DIR}/vmlinux"
else
  echo "  ⚠️  vmlinux not found. Provide it as: sudo HCMA_VMLINUX=/path/vmlinux sh deploy.sh" >&2
fi

if [ -n "${ROOTFS}" ] && [ -f "${ROOTFS}" ]; then
  install -m 0644 "${ROOTFS}" "${FIRECRACKER_DIR}/rootfs.ext4"
  echo "  rootfs: ${ROOTFS} → ${FIRECRACKER_DIR}/rootfs.ext4"
elif [ -f "${FIRECRACKER_DIR}/rootfs.ext4" ]; then
  echo "  ok: rootfs already present at ${FIRECRACKER_DIR}/rootfs.ext4"
else
  echo "  ⚠️  rootfs.ext4 not found. Provide it as: sudo HCMA_ROOTFS=/path/rootfs.ext4 sh deploy.sh" >&2
fi

# ---- 2b. config.json + launch.py (read from /var/lib, NOT /home due to ProtectHome) ----
paso "[2b/6] config.json (VM parameters) + launch.py → /var/lib/hcma-firecracker"
# Parameters selectable during installation (and subsequently editable in the dashboard):
#   HCMA_VM_VCPU (default 1), HCMA_VM_MEM (default 512, multiple of 64), HCMA_VM_SMT (default false).
HCMA_VM_VCPU="${HCMA_VM_VCPU:-1}"
HCMA_VM_MEM="${HCMA_VM_MEM:-512}"
HCMA_VM_SMT="${HCMA_VM_SMT:-false}"
# Pesos del LLM local (segundo disco read-only, Fase 3.5): se instalan y se referencian en
# config.json como drive 'weights' (el guest los ve como /dev/vdb y los monta en /mnt/weights).
HCMA_LLM_WEIGHTS_PATH=""
if [ -n "${HCMA_LLM_WEIGHTS:-}" ] && [ -f "${HCMA_LLM_WEIGHTS}" ]; then
  install -m 0644 "${HCMA_LLM_WEIGHTS}" "${FIRECRACKER_DIR}/weights.ext4"
  HCMA_LLM_WEIGHTS_PATH="${FIRECRACKER_DIR}/weights.ext4"
  echo "  weights: ${HCMA_LLM_WEIGHTS} → ${FIRECRACKER_DIR}/weights.ext4"
elif [ -f "${FIRECRACKER_DIR}/weights.ext4" ]; then
  HCMA_LLM_WEIGHTS_PATH="${FIRECRACKER_DIR}/weights.ext4"
  echo "  ok: weights.ext4 already present at ${FIRECRACKER_DIR}/weights.ext4"
else
  echo "  (HCMA_LLM_WEIGHTS no fijado: sin LLM local; forwarder/shim quedan inactivos)"
fi
HCMA_VM_VCPU="$HCMA_VM_VCPU" HCMA_VM_MEM="$HCMA_VM_MEM" HCMA_VM_SMT="$HCMA_VM_SMT" \
  HCMA_LLM_WEIGHTS="$HCMA_LLM_WEIGHTS_PATH" \
  python3 "${REPO}/architecture/firecracker/generate_config.py" \
  "${REPO}/architecture/firecracker/config.json" > "${FIRECRACKER_DIR}/config.json"
# systemd limits drop-in derived from the parameters (so MemoryMax/CPUQuota do NOT diverge).
# MemoryMax = guest RAM (HCMA_VM_MEM) + Firecracker/KVM/wrapper overhead margin; MemoryHigh is a
# soft backpressure point BELOW MemoryMax so a runaway VMM throttles before the OOM-killer,
# without constraining the fixed-size guest (mem_size_mib). See hcma-firecracker.service.
install -d -m 0755 /etc/systemd/system/hcma-firecracker.service.d
printf '[Service]\nMemoryMax=%dM\nMemoryHigh=%dM\nCPUQuota=%d%%\n' \
  "$((HCMA_VM_MEM + 256))" "$((HCMA_VM_MEM + 128))" "$(((HCMA_VM_VCPU + 1) * 100))" \
  > /etc/systemd/system/hcma-firecracker.service.d/10-limits.conf
install -m 0755 "${REPO}/architecture/firecracker/launch.py" "${FIRECRACKER_DIR}/launch.py"
# Forwarder del LLM local (loopback -> vsock): se instala siempre (idempotente); se habilita
# con HCMA_LOCAL_LLM=1 en el paso opcional [8/8].
install -m 0755 "${REPO}/architecture/scripts/llm_vsock_forward.py" "${FIRECRACKER_DIR}/llm_vsock_forward.py"
echo "  ok: config.json (vcpu=${HCMA_VM_VCPU} mem=${HCMA_VM_MEM}M smt=${HCMA_VM_SMT}) + launch.py + llm_vsock_forward.py installed"

# ---- 3. audit group ----
paso "[3/6] hcma-audit audit group"
if getent group hcma-audit >/dev/null 2>&1; then
  echo "  ok: hcma-audit group already exists (gid $(getent group hcma-audit | cut -d: -f3))"
else
  groupadd --system --gid 1002 hcma-audit
  echo "  created: hcma-audit group (gid 1002)"
fi
usermod -a -G hcma-audit "$DASH_USER" 2>/dev/null || echo "  WARNING: could not add $DASH_USER to hcma-audit"

# ---- 4. store permissions (read-only for the dashboard) ----
paso "[4/6] Monitor store permissions (read-only hcma-audit)"
if [ -d /var/lib/hcma-monitor ]; then
  # (#226) NO chgrp -R sobre TODO /var/lib/hcma-monitor: pisa el grupo de lib/ (root:hcma-monitor,
  # 0750/0640) a hcma-audit y expone el código del monitor. Acotar: top dir (sin -R), store/ (setgid
  # 2750 para que -wal/-shm nazcan bajo hcma-audit) y nonces.log. lib/ queda intacto.
  chgrp hcma-audit /var/lib/hcma-monitor 2>/dev/null || true
  chgrp -R hcma-audit /var/lib/hcma-monitor/store 2>/dev/null || true
  chmod 750 /var/lib/hcma-monitor 2>/dev/null || true
  chmod 2750 /var/lib/hcma-monitor/store 2>/dev/null || true
  [ -f /var/lib/hcma-monitor/store/memoria.db ] && { chgrp hcma-audit /var/lib/hcma-monitor/store/memoria.db 2>/dev/null; chmod 640 /var/lib/hcma-monitor/store/memoria.db; } || true
  [ -f /var/lib/hcma-monitor/nonces.log ] && { chgrp hcma-audit /var/lib/hcma-monitor/nonces.log 2>/dev/null; chmod 640 /var/lib/hcma-monitor/nonces.log; } || true
  echo "  ok: /var/lib/hcma-monitor readable by hcma-audit (writes remain restricted to the monitor UID)"
else
  echo "  WARNING: /var/lib/hcma-monitor does not exist yet (has the architecture been set up?)"
fi

# ---- 4b. non-root user for Firecracker + hcma-vsock group ----
paso "[4b/6] hcma-firecracker user (non-root) + hcma-vsock group"
if getent group hcma-vsock >/dev/null 2>&1; then
  echo "  ok: hcma-vsock group already exists (gid $(getent group hcma-vsock | cut -d: -f3))"
else
  groupadd --system hcma-vsock
  echo "  created: hcma-vsock group"
fi
if getent passwd hcma-firecracker >/dev/null 2>&1; then
  echo "  ok: hcma-firecracker user already exists (uid $(id -u hcma-firecracker))"
else
  # FIXED UID 995: the px-motor policy pins the subject by UID. If 995 is occupied, another
  # is AUTO-ASSIGNED and resolved dynamically in px-motor/deploy.sh (id -u). Do not hard-code it.
  if getent passwd 995 >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin hcma-firecracker
    echo "  created: hcma-firecracker user (uid $(id -u hcma-firecracker); 995 was occupied)"
  else
    useradd --system --no-create-home --uid 995 --shell /usr/sbin/nologin hcma-firecracker
    echo "  created: hcma-firecracker user (uid 995)"
  fi
fi
usermod -a -G kvm,hcma-vsock hcma-firecracker
echo "  hcma-firecracker groups: kvm + hcma-vsock (no capabilities, no home)"
# Forwarder del LLM local: usuario no-root propio (conecta al UDS del vsock vía hcma-vsock).
# (#226) renombrado a hcma-llm-fwd: el grupo de sistema hcma-llm ya lo usa llm-egress/deploy.sh
# para el socket del daemon de egreso; useradd con el mismo nombre fallaría o heredaría ese grupo.
if getent passwd hcma-llm-fwd >/dev/null 2>&1; then
  echo "  ok: hcma-llm-fwd user already exists (uid $(id -u hcma-llm-fwd))"
else
  useradd --system --no-create-home --shell /usr/sbin/nologin hcma-llm-fwd
  echo "  created: hcma-llm-fwd user (uid $(id -u hcma-llm-fwd))"
fi
usermod -a -G hcma-vsock hcma-llm-fwd
echo "  hcma-llm-fwd groups: hcma-vsock (conecta al UDS del vsock; no capabilities)"

# ---- 5. auditd rules ----
paso "[5/6] auditd rules (out-of-band signal)"
if [ -d /etc/audit/rules.d ]; then
  install -m 0640 "${REPO}/architecture/firecracker/auditd.rules" /etc/audit/rules.d/hcma.rules
  if command -v augenrules >/dev/null 2>&1; then
    # The -w watches fail if the path does not exist yet (e.g. deploy.sh without core setup).
    # This is expected and must NOT abort deployment: the out-of-band signal is defense in depth.
    augenrules --load || echo "  ⚠️  some auditd rules did not load (paths not yet mounted; loaded in the full flow)"
  elif command -v auditctl >/dev/null 2>&1; then
    auditctl -R /etc/audit/rules.d/hcma.rules || echo "  ⚠️  some auditd rules did not load (paths not yet mounted)"
  else
    echo "  ⚠️  auditd installed but augenrules/auditctl unavailable" >&2
  fi
else
  echo "  ⚠️  auditd not installed (no /etc/audit/rules.d). Out-of-band signal skipped."
  echo "     To enable it: sudo apt-get install -y auditd and rerun this script." >&2
fi

# ---- 6. systemd units ----
paso "[6/6] systemd units (firecracker + audit-watcher + updated monitor)"
instalar_servicio "${REPO}/architecture/firecracker/hcma-firecracker.service" \
  /etc/systemd/system/hcma-firecracker.service
instalar_servicio "${REPO}/architecture/firecracker/hcma-llm-vsock-forward.service" \
  /etc/systemd/system/hcma-llm-vsock-forward.service
instalar_servicio "${REPO}/architecture/scripts/hcma-audit-watcher.service" \
  /etc/systemd/system/hcma-audit-watcher.service
# Reinstall the monitor to pick up SupplementaryGroups=hcma-vsock (needed for vsock socket
# ownership). The actual restart occurs during CUTOVER. (#227) usar instalar_servicio para
# expandir __HCMA_REPO__/__HCMA_DASH_USER__ (un install directo no sustituía esas marcas).
instalar_servicio "${REPO}/architecture/scripts/hcma-monitor.service" \
  /etc/systemd/system/hcma-monitor.service
systemctl daemon-reload
# audit-watcher = DETECTION (out-of-band auditd → monitor signal). Enable it
# (starts at boot) and start it now, like the rest of the host TCB. If auditd has no
# rules loaded, it starts but sees no lines: detection fails open (static
# containment remains in effect).
systemctl enable hcma-audit-watcher.service >/dev/null 2>&1 || true
systemctl start  hcma-audit-watcher.service 2>/dev/null \
  || echo "  ⚠️  audit-watcher did not start; inspect: journalctl -u hcma-audit-watcher -n 40"
echo "  units installed, daemon reloaded, and audit-watcher enabled"

# ---- 7. GPU mode (optional, opt-in) ----
if [ "${HCMA_GPU_MODE:-0}" = "1" ]; then
  paso "[7/7] GPU mode (VFIO passthrough) — evidencia firmada"
  SIGNER="${REPO}/architecture/firecracker/gpu_mode_sign.py"
  if [ ! -f "$SIGNER" ]; then
    echo "  ❌ $SIGNER no encontrado" >&2
    exit 1
  fi
  # firmar corre gpu_passthrough_check.py, firma su JSON y escribe /etc/hcma/gpu_mode.*.
  # Exit 1 si ok=false o si falta la clave. Fail-closed: sin evidencia ok=true no se habilita.
  if ! python3 "$SIGNER" firmar; then
    echo "  ❌ modo GPU NO habilitado: chequeo ok=false o no se pudo firmar." >&2
    te "     (if the key is missing: sudo python3 $SIGNER generate-key, keep the private key safe, and retry)" "     (si falta la clave: sudo python3 $SIGNER generar-clave, custodiá la privada, y reintentá)"
    exit 1
  fi
  python3 "$SIGNER" verificar >/dev/null || { echo "  ❌ evidencia GPU no verifica" >&2; exit 1; }
  echo "  ok: evidencia GPU firmada y verificada en /etc/hcma/gpu_mode.{json,sig,pub}"
fi

# ---- 8. Local LLM forwarder (optional, opt-in) ----
if [ "${HCMA_LOCAL_LLM:-0}" = "1" ]; then
  paso "[8/8] Local LLM vsock forwarder (loopback -> guest, sin red)"
  systemctl enable hcma-llm-vsock-forward.service >/dev/null 2>&1 || true
  systemctl start hcma-llm-vsock-forward.service 2>/dev/null \
    || echo "  ⚠️  forwarder did not start; inspect: journalctl -u hcma-llm-vsock-forward -n 40"
  echo "  ok: forwarder enabled — gateway -> 127.0.0.1:8080 -> vsock:5001 -> shim guest"
  t "  NOTE: the llama-server INSIDE the guest is a prerequisite (Phase 3.5, not yet in the rootfs)." "  NOTA: el llama-server DENTRO del guest es prerrequisito (Fase 3.5, aún no incluido en el rootfs)."
  t "        Without it, the forwarder starts and closes connections (fail-graceful), it does not hang." "        Sin él, el forwarder levanta y cierra conexiones (fail-graceful), no cuelga."
  t "  NOTE: the listen port (default 8080) must match the dashboard's local_llm.port;" "  NOTA: el puerto de escucha (default 8080) debe coincidir con local_llm.port del dashboard;"
  t "        if you change it, adjust HCMA_LLM_FORWARD_LISTEN in a unit drop-in." "        si lo cambiás, ajustá HCMA_LLM_FORWARD_LISTEN en un drop-in de la unidad."
else
  echo "  (HCMA_LOCAL_LLM=1 habilita el forwarder del LLM local; la unidad queda instalada)"
fi

echo ""
echo "================================================================================"
echo " Firecracker deployment complete."
echo ""
echo " CUTOVER (human decision): replace gVisor with Firecracker:"
echo "   1. Configure the monitor in vsock mode (drop-in):"
echo "        sudo mkdir -p /etc/systemd/system/hcma-monitor.service.d"
echo "        printf '[Service]\\nEnvironment=HCMA_VSOCK_UDS=/run/hcma/vsock.sock_5000\\n' |"
echo "          sudo tee /etc/systemd/system/hcma-monitor.service.d/vsock.conf"
echo "   2. sudo systemctl stop hcma-agent-sandbox.service    # stop gVisor"
echo "   3. sudo systemctl restart hcma-monitor.service      # reload with vsock"
echo "   4. sudo systemctl start hcma-firecracker.service    # start the microVM"
echo "      (to enable at boot: sudo systemctl enable hcma-firecracker.service)"
echo ""
echo " Until cutover, the gVisor sandbox + auditd remains the active defense."
echo "================================================================================"
