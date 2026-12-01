#!/bin/sh
# deploy.sh — deploys px-motor (eBPF escape detector) with a signed policy.
# SPDX-License-Identifier: Apache-2.0
#
# Idempotent. It performs:
#   1) build px-motor + policygen from the motor-go dependency (github.com/charaasky/motor-go)
#   2) policy key (separate from vendor.key; root-only) — copy the existing key or generate one
#   3) signed runtime policy (monotonic serial, subject cgroup/UID/exe, anti-rollback)
#   4) installation of the binary, policy, and systemd unit
#
# The SUBJECT is defined by environment variables (identical to generar_policy.py):
#   PXMOTOR_CGROUP (default system.slice/hcma-firecracker.service)
#   PXMOTOR_UID   (default: actual hcma-firecracker UID, resolved with id -u)   PXMOTOR_EXE (default firecracker)   PXMOTOR_ALLOW (default python3)
#   PXMOTOR_MODE  (default kill) PXMOTOR_OUTPUT (default /var/lib/px-motor/alerts.jsonl)
#
# Usage:  sudo sh deploy.sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "Re-ejecutando con sudo (necesito root)..."
  exec sudo sh "$0" "$@"
fi

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
MOTOR_REPO="${MOTOR_REPO:-https://github.com/charaasky/motor-go.git}"
PXMOTOR_SRC="${PXMOTOR_SRC:-/var/lib/px-motor/src}"
INSTALL_BIN="/usr/local/bin/px-motor"
POLICYGEN_BIN="/usr/local/bin/policygen"
STATE_DIR="/var/lib/px-motor"
POLICY_KEY="${PXMOTOR_POLICY_KEY:-${STATE_DIR}/policy.key}"
LEGACY_KEY="/home/charasky/.keys/px-motor/policy.key"

paso() { echo ""; echo "=== $1 ==="; }

# Resolve the __HCMA_REPO__ placeholder to the actual repository path when installing a
# systemd unit (portability: the .service files do not hard-code /home/charasky).
instalar_servicio() {
  sed -e "s|__HCMA_REPO__|${REPO}|g" -e "s|__HCMA_DASH_USER__|${DASH_USER:-}|g" "$1" > "$2"
  chmod 0644 "$2"
  echo "  ok: $2"
}


# ---- 1. build ----
paso "[1/5] Build px-motor + policygen (dependencia: motor-go)"
echo "  dependencia: ${MOTOR_REPO}"

# Required build tools (motor-go compiles eBPF probes and the Go binary).
for tool in git go clang bpftool; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "  ❌ falta '$tool' (requerido para compilar motor-go)." >&2
    echo "     instala: git, Go, clang, bpftool y los kernel headers de tu distro (${DISTRO_ID:-linux})" >&2
    exit 1
  fi
done

# Clone the motor-go dependency if absent (or point PXMOTOR_SRC to a local checkout).
if [ ! -d "${PXMOTOR_SRC}/.git" ]; then
  echo "  clonando ${MOTOR_REPO} → ${PXMOTOR_SRC} ..."
  git clone --depth 1 "${MOTOR_REPO}" "${PXMOTOR_SRC}"
fi

# Build from source: vmlinux.h + .bpf.c probes → .bpf.o, then the Go binary (embeds the .o files).
if [ ! -f "${PXMOTOR_SRC}/vmlinux.h" ]; then
  echo "  generando vmlinux.h (bpftool btf dump) ..."
  bpftool btf dump file /sys/kernel/btf/vmlinux format c > "${PXMOTOR_SRC}/vmlinux.h"
fi
(cd "${PXMOTOR_SRC}" && \
  clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c probe.bpf.c -o probe.bpf.o && \
  clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c net.bpf.c   -o net.bpf.o   && \
  clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c lsm.bpf.c   -o lsm.bpf.o   && \
  CGO_ENABLED=0 go build -o /tmp/px-motor . && \
  CGO_ENABLED=0 go build -o /tmp/policygen ./policygen)
install -m 0755 /tmp/px-motor     "${INSTALL_BIN}"
install -m 0755 /tmp/policygen    "${POLICYGEN_BIN}"
echo "  ok: ${INSTALL_BIN} y ${POLICYGEN_BIN} instalados"

# ---- 2. policy key ----
paso "[2/5] Clave de política (separada de vendor.key)"
install -d -m 0700 "${STATE_DIR}"
if [ -f "${POLICY_KEY}" ]; then
  echo "  ok: clave de política ya existe en ${POLICY_KEY}"
elif [ -f "${LEGACY_KEY}" ]; then
  install -m 0600 "${LEGACY_KEY}" "${POLICY_KEY}"
  echo "  ok: clave copiada desde ${LEGACY_KEY} → ${POLICY_KEY}"
else
  echo "  no hay clave de política: genero un par nuevo y reconstruyo el binario con la pubkey."
  PUB="$("${POLICYGEN_BIN}" -keygen -priv "${POLICY_KEY}" 2>/dev/null | sed -n 's/.*policyPubKey): \([0-9a-f]\{64\}\).*/\1/p')"
  if [ -z "${PUB}" ]; then
    echo "  ❌ no pude generar/parsear la clave de política" >&2
    exit 1
  fi
  # The public key is the hard-coded trust anchor; rotate it in the source and rebuild.
  sed -i "s/^const policyPubKey = \"[0-9a-f]\{64\}\"/const policyPubKey = \"${PUB}\"/" \
    "${PXMOTOR_SRC}/policy.go"
  (cd "${PXMOTOR_SRC}" && CGO_ENABLED=0 go build -o /tmp/px-motor .)
  install -m 0755 /tmp/px-motor "${INSTALL_BIN}"
  echo "  ok: par nuevo generado (pubkey ${PUB}), binario reconstruido"
fi
chmod 600 "${POLICY_KEY}"

# ---- 3. signed policy ----
paso "[3/5] Política runtime firmada (serial monótono + anti-rollback)"
# BUG FIX: resolve the subject UID from the system (do not assume 995). If hcma-firecracker
# received another available UID, the policy's subject pin MUST use it or trigger false ESCAPE_UID alerts.
PXMOTOR_UID="$(id -u hcma-firecracker 2>/dev/null || echo 995)" \
  python3 "${REPO}/architecture/px-motor/generar_policy.py" > "${STATE_DIR}/policy.unsigned.json"
"${POLICYGEN_BIN}" -sign -priv "${POLICY_KEY}" \
  -in  "${STATE_DIR}/policy.unsigned.json" \
  -out "${STATE_DIR}/policy.json"
chmod 0644 "${STATE_DIR}/policy.json"
echo "  ok: política firmada en ${STATE_DIR}/policy.json"
python3 -c "import json; p=json.load(open('${STATE_DIR}/policy.json')); print('     serial=%s cgroup=%s uid=%s exe=%s allow=%s modo=%s' % (p['serial'], p['subject']['cgroup'], p['subject']['uid'], p['subject']['exe'], ','.join(p['subject'].get('allow', [])), p['rules']['mode']))"

# ---- 4. systemd unit ----
paso "[4/5] Unidad systemd hcma-px-motor.service"
instalar_servicio "${REPO}/architecture/px-motor/hcma-px-motor.service" \
  /etc/systemd/system/hcma-px-motor.service
systemctl daemon-reload
systemctl enable hcma-px-motor.service >/dev/null 2>&1 || true
echo "  ok: unidad instalada y habilitada (arranca junto a hcma-firecracker)"

# ---- 4b. alert watcher (BUG FIX: previously nobody read alerts.jsonl → escape was detected
#         but NOT recorded by the monitor and the agent was not cut off) ----
paso "[4b/5] Watcher de alertas hcma-px-watcher.service (alerts.jsonl → monitor)"
instalar_servicio "${REPO}/architecture/px-motor/hcma-px-watcher.service" \
  /etc/systemd/system/hcma-px-watcher.service
systemctl daemon-reload
systemctl enable hcma-px-watcher.service >/dev/null 2>&1 || true
systemctl start  hcma-px-watcher.service 2>/dev/null \
  || echo "  ⚠️  px-watcher no arrancó; mirá: journalctl -u hcma-px-watcher -n 40"
echo "  ok: watcher instalado y habilitado (consume alerts.jsonl → monitor)"

# ---- 5. policy smoke check (dry-run: validates signature/selectors/anti-rollback without eBPF) ----
paso "[5/5] Smoke check de la política (dry-run, sin arrancar eBPF ni fijar el serial)"
# BUG FIX: -policy-check uses a temporary COPY of the serial. If the binary persists state in
# -policy-check, it must not consume or pin policy.serial before the actual service starts.
TMP_STATE="$(mktemp)"
if [ -f "${STATE_DIR}/policy.serial" ]; then
  cp "${STATE_DIR}/policy.serial" "${TMP_STATE}"
else
  echo "0" > "${TMP_STATE}"
fi
if "${INSTALL_BIN}" -policy-check -policy "${STATE_DIR}/policy.json" -policy-state "${TMP_STATE}" >/dev/null 2>&1; then
  echo "  ok: la política verifica (firma + serial + selectores)."
  rm -f "${TMP_STATE}"
else
  echo "  ❌ la política NO verificó (fail-closed). Log:" >&2
  "${INSTALL_BIN}" -policy-check -policy "${STATE_DIR}/policy.json" -policy-state "${TMP_STATE}" 2>&1 | tail -3 >&2
  rm -f "${TMP_STATE}"
  exit 1
fi

echo ""
echo "================================================================================"
echo " px-motor desplegado. Para arrancar ahora (requiere hcma-firecracker corriendo):"
echo "   sudo systemctl start hcma-firecracker.service   # si no está corriendo"
echo "   sudo systemctl start hcma-px-motor.service"
echo " Alertas: tail -f /var/lib/px-motor/alerts.jsonl"
echo "================================================================================"
