#!/bin/sh
# deploy.sh — deploy px-motor (eBPF escape detector) with a signed policy.
# SPDX-License-Identifier: Apache-2.0
#
# Idempotent. Performs:
#   1) build px-motor and policygen from the motor-go (github.com/charaasky/motor-go)
#   2) policy key (separate from vendor.key; root-only) — copy an existing key or generate one
#   3) signed runtime policy (monotonic serial, subject cgroup/UID/exe, anti-rollback)
#   4) install the binary, policy, and systemd unit
#
# El SUJETO se define por variables de entorno (idénticas a generate_policy.py):
#   PXMOTOR_CGROUP (default system.slice/hcma-firecracker.service)
#   PXMOTOR_UID   (default: actual hcma-firecracker UID, resolved with id -u)   PXMOTOR_EXE (default firecracker)   PXMOTOR_ALLOW (default python3)
#   PXMOTOR_MODE  (default kill) PXMOTOR_OUTPUT (default /var/lib/px-motor/alerts.jsonl)
#
# Usage: sudo sh deploy.sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "Re-running with sudo (root is required)..."
  exec sudo sh "$0" "$@"
fi

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
. "${REPO}/architecture/scripts/i18n.sh"
hcmai_parse_lang "$@"
# (auditoría) los binarios Go se compilan en un directorio TEMPORAL propio (mktemp + trap), nunca
# en rutas fijas de /tmp: evita el symlink/TOCTOU durante el install. Se limpia al salir (éxito o error).
BUILD_TMP="$(mktemp -d)"
trap 'rm -rf "${BUILD_TMP}"' EXIT INT TERM
MOTOR_REPO="${MOTOR_REPO:-https://github.com/charaasky/motor-go.git}"
# (hallazgo 22) commit fijado de motor-go: el binario es el ANCLA DE CONFIANZA del detector. Si
# no se fija, se compila HEAD sin verificar (riesgo de cadena de suministro).
# Default = HEAD auditado de main (verificado con git ls-remote); el instalador no debería
# exigir un paso manual. Sobrescribible con MOTOR_COMMIT para auditorías puntuales.
MOTOR_COMMIT="${MOTOR_COMMIT:-cccf37a2ccc4e8e285d11344464cedb326d96ad6}"
PXMOTOR_SRC="${PXMOTOR_SRC:-/var/lib/px-motor/src}"
INSTALL_BIN="/usr/local/bin/px-motor"
POLICYGEN_BIN="/usr/local/bin/policygen"
STATE_DIR="/var/lib/px-motor"
POLICY_KEY="${PXMOTOR_POLICY_KEY:-${STATE_DIR}/policy.key}"
# (migración, issue #120) ruta LEGACY de la policy key de instalaciones viejas (pre-#120 vivía en
# el home del OPERADOR). Derivada del operador (SUDO_USER), NO de un home hardcodeado; solo se lee
# si existe. Instalaciones nuevas usan STATE_DIR. Sobrescribible con HCMA_LEGACY_POLICY_KEY.
LEGACY_OPERATOR_HOME="$(getent passwd "${SUDO_USER:-root}" 2>/dev/null | cut -d: -f6)"
LEGACY_KEY="${HCMA_LEGACY_POLICY_KEY:-${LEGACY_OPERATOR_HOME:-/root}/.keys/px-motor/policy.key}"

# (Fase 1.5) sujeto del detector = el VMM activo (Firecracker por defecto, Cloud Hypervisor en
# modo GPU). px-motor pinea exe/cgroup/uid del VMM; la unidad se bindea a la unidad del VMM.
VMM="${HCMA_VMM:-firecracker}"
case "$VMM" in
  firecracker)
    VMM_UNIT="hcma-firecracker.service"
    PXMOTOR_EXE="${PXMOTOR_EXE:-firecracker}"
    PXMOTOR_CGROUP="${PXMOTOR_CGROUP:-system.slice/hcma-firecracker.service}"
    ;;
  cloud-hypervisor)
    VMM_UNIT="hcma-cloud-hypervisor.service"
    PXMOTOR_EXE="${PXMOTOR_EXE:-cloud-hypervisor}"
    PXMOTOR_CGROUP="${PXMOTOR_CGROUP:-system.slice/hcma-cloud-hypervisor.service}"
    ;;
  *)
    te "  ❌ invalid HCMA_VMM: ${VMM} (expected: firecracker | cloud-hypervisor)" "  ❌ HCMA_VMM inválido: ${VMM} (esperado: firecracker | cloud-hypervisor)"
    exit 1
    ;;
esac

step() { echo ""; echo "=== $1 ==="; }

# Resolve __HCMA_REPO__ to the actual repository path when installing a systemd unit.
install_service() {
  sed -e "s|__HCMA_REPO__|${REPO}|g" -e "s|__HCMA_DASH_USER__|${DASH_USER:-}|g" "$1" > "$2"
  chmod 0644 "$2"
  echo "  ok: $2"
}


# ---- 1. build ----
step "[1/5] Build px-motor and policygen (dependency: motor-go)"
echo "  dependency: ${MOTOR_REPO}"

# Required build tools (motor-go builds eBPF probes and a Go binary).
for tool in git go clang bpftool; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "  ❌ '$tool' is missing (required to build motor-go)." >&2
    echo "     install git, Go, clang, bpftool, and kernel headers for your distribution (${DISTRO_ID:-linux})" >&2
    exit 1
  fi
done

# Clone motor-go if absent, or point PXMOTOR_SRC at a local checkout.
if [ ! -d "${PXMOTOR_SRC}/.git" ]; then
  echo "  cloning ${MOTOR_REPO} → ${PXMOTOR_SRC} ..."
  git clone --depth 1 "${MOTOR_REPO}" "${PXMOTOR_SRC}"
fi

# (finding 22) Verify the trust-anchor commit against the expected value.
if [ -n "${MOTOR_COMMIT}" ]; then
  actual="$(git -C "${PXMOTOR_SRC}" rev-parse HEAD)"
  if [ "${actual}" != "${MOTOR_COMMIT}" ]; then
    # Un checkout local stale (clonado antes y nunca refrescado) no debe bloquear el deploy:
    # lo sincronizamos al commit auditado. Si el fetch del SHA puntual falla, reintentamos por main.
    echo "  checkout local en ${actual}, se espera ${MOTOR_COMMIT}; refrescando (fetch + checkout)..."
    git -C "${PXMOTOR_SRC}" fetch --depth 1 origin "${MOTOR_COMMIT}" \
      || git -C "${PXMOTOR_SRC}" fetch --depth 1 origin main
    git -C "${PXMOTOR_SRC}" checkout --detach "${MOTOR_COMMIT}" \
      || { te "  ❌ could not pin motor-go at ${MOTOR_COMMIT}." "  ❌ no se pudo fijar motor-go en ${MOTOR_COMMIT}."; \
           te "     Force a re-clone: sudo rm -rf ${PXMOTOR_SRC}" "     Forzá un re-clone: sudo rm -rf ${PXMOTOR_SRC}"; exit 1; }
    actual="$(git -C "${PXMOTOR_SRC}" rev-parse HEAD)"
    if [ "${actual}" != "${MOTOR_COMMIT}" ]; then
      te "  ❌ motor-go is at ${actual}, expected ${MOTOR_COMMIT}." "  ❌ motor-go quedó en ${actual}, se esperaba ${MOTOR_COMMIT}."
      te "     Force a re-clone: sudo rm -rf ${PXMOTOR_SRC}" "     Forzá un re-clone: sudo rm -rf ${PXMOTOR_SRC}"
      exit 1
    fi
  fi
  echo "  ok: motor-go verified at ${MOTOR_COMMIT}"
else
  if [ "${HCMA_ALLOW_UNPINNED_MOTOR:-}" = "1" ]; then
    echo "  ⚠️  MOTOR_COMMIT is unset: building unverified HEAD (development only, HCMA_ALLOW_UNPINNED_MOTOR=1)." >&2
  else
    echo "  ❌ MOTOR_COMMIT is unset: the detector is a trust anchor and unaudited HEAD must not be built." >&2
    echo "     Set MOTOR_COMMIT to the audited motor-go commit (or HCMA_ALLOW_UNPINNED_MOTOR=1 only in development)." >&2
    exit 1
  fi
fi

# (finding 22) Verify pinned Go dependencies (go.sum) before building.
if [ -f "${PXMOTOR_SRC}/go.mod" ]; then
  (cd "${PXMOTOR_SRC}" && go mod verify)
fi

# Compilar desde fuente: vmlinux.h + sondas bpf/*.bpf.c → bpf/*.bpf.o, luego el binario Go
# (embebe los .o vía go:embed). NOTA: desde el commit cccf37a los fuentes BPF viven en bpf/
# (no en la raíz); mantener esta ruta en sincronía con el Makefile de motor-go.
if [ ! -f "${PXMOTOR_SRC}/bpf/vmlinux.h" ]; then
  echo "  generando vmlinux.h (bpftool btf dump) ..."
  bpftool btf dump file /sys/kernel/btf/vmlinux format c > "${PXMOTOR_SRC}/bpf/vmlinux.h"
fi
(cd "${PXMOTOR_SRC}" && \
  clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c bpf/probe.bpf.c -o bpf/probe.bpf.o && \
  clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c bpf/net.bpf.c   -o bpf/net.bpf.o   && \
  clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c bpf/lsm.bpf.c   -o bpf/lsm.bpf.o   && \
  CGO_ENABLED=0 go build -o "${BUILD_TMP}/px-motor" . && \
  CGO_ENABLED=0 go build -o "${BUILD_TMP}/policygen" ./policygen)
# policygen se instala SIEMPRE (herramienta de firma, no lleva ancla).
install -m 0755 "${BUILD_TMP}/policygen"    "${POLICYGEN_BIN}"
echo "  ok: ${POLICYGEN_BIN} installed"
# (idempotencia, #220) px-motor se instala acá SOLO si aún no existe (host limpio con clave ya
# provista/migrada cuyo público coincide con el upstream). En un re-deploy con clave rotada el binario
# ya existe y se conserva (no se pisa con la pública upstream). La re-instalación con la pública de la
# clave propia ocurre en [2/5] al generar una clave nueva.
if [ ! -x "${INSTALL_BIN}" ]; then
  install -m 0755 "${BUILD_TMP}/px-motor" "${INSTALL_BIN}"
  echo "  ok: ${INSTALL_BIN} installed (no existía)"
else
  echo "  ok: ${INSTALL_BIN} ya existe; se conserva (no se pisa con la pública upstream)"
fi

# ---- 2. policy key ----
step "[2/5] Policy key (separate from vendor.key)"
install -d -m 0700 "${STATE_DIR}"
# (idempotencia, #220) px-motor SOLO se (re)instala cuando se genera una clave NUEVA: el binario lleva
# la pública compilada como ancla de confianza. Si la clave ya existe, NO se pisa el binario con la
# pública upstream (rompería -policy-check en [5/5]); se conserva el binario ya instalado.
if [ -f "${POLICY_KEY}" ]; then
  echo "  ok: policy key already exists at ${POLICY_KEY}"
  echo "     (px-motor NO re-instalado: se conserva el binario con la pública de esta clave)"
elif [ -f "${LEGACY_KEY}" ]; then
  install -m 0600 "${LEGACY_KEY}" "${POLICY_KEY}"
  echo "  ok: key copied from ${LEGACY_KEY} → ${POLICY_KEY}"
  echo "     (px-motor NO re-instalado: se conserva el binario con la pública de esta clave)"
else
  echo "  no policy key found: generating a new key pair and rebuilding the binary with its public key."
  PUB="$("${POLICYGEN_BIN}" -keygen -priv "${POLICY_KEY}" 2>/dev/null | sed -n 's/.*policyPubKey): \([0-9a-f]\{64\}\).*/\1/p')"
  if [ -z "${PUB}" ]; then
    echo "  ❌ failed to generate or parse the policy key" >&2
    exit 1
  fi
  # The public key is the compiled-in trust anchor. (auditoría) NO hacer `sed -i` sobre el checkout
  # pineado de motor-go (ensucia el repo local y rompe re-deploys): se aplica la clave pública
  # compilada sobre una COPIA temporal del árbol, y se compila desde esa copia.
  cp -a "${PXMOTOR_SRC}/." "${BUILD_TMP}/motor-src/"
  sed -i "s/^const policyPubKey = \"[0-9a-f]\{64\}\"/const policyPubKey = \"${PUB}\"/" \
    "${BUILD_TMP}/motor-src/policy.go"
  (cd "${BUILD_TMP}/motor-src" && CGO_ENABLED=0 go build -o "${BUILD_TMP}/px-motor" .)
  install -m 0755 "${BUILD_TMP}/px-motor" "${INSTALL_BIN}"
  echo "  ok: new key pair generated (public key ${PUB}); binary rebuilt"
fi
chmod 600 "${POLICY_KEY}"

# ---- 3. signed policy ----
step "[3/5] Signed runtime policy (monotonic serial and anti-rollback)"
# Resolve the subject UID from the system: if hcma-firecracker has another UID, policy pinning
# must use it to avoid false ESCAPE_UID alerts. (auditoría) fail-closed: nunca asumir 995.
if [ -n "${PXMOTOR_UID:-}" ]; then
  _pxmotor_uid="${PXMOTOR_UID}"
elif id -u hcma-firecracker >/dev/null 2>&1; then
  _pxmotor_uid="$(id -u hcma-firecracker)"
else
  te "  ❌ hcma-firecracker user not found and PXMOTOR_UID unset; cannot pin the subject UID (fail-closed)." \
     "  ❌ no existe el usuario hcma-firecracker y PXMOTOR_UID no está definido; no se puede pinear el UID del sujeto (fail-closed)."
  exit 1
fi
PXMOTOR_UID="${_pxmotor_uid}" \
PXMOTOR_EXE="$PXMOTOR_EXE" \
PXMOTOR_CGROUP="$PXMOTOR_CGROUP" \
  python3 "${REPO}/architecture/px-motor/generate_policy.py" > "${STATE_DIR}/policy.unsigned.json"
"${POLICYGEN_BIN}" -sign -priv "${POLICY_KEY}" \
  -in  "${STATE_DIR}/policy.unsigned.json" \
  -out "${STATE_DIR}/policy.json"
chmod 0644 "${STATE_DIR}/policy.json"
echo "  ok: signed policy at ${STATE_DIR}/policy.json"
python3 -c "import json; p=json.load(open('${STATE_DIR}/policy.json')); print('     serial=%s cgroup=%s uid=%s exe=%s allow=%s mode=%s' % (p['serial'], p['subject']['cgroup'], p['subject']['uid'], p['subject']['exe'], ','.join(p['subject'].get('allow', [])), p['rules']['mode']))"

# ---- 4. systemd unit ----
step "[4/5] Systemd unit hcma-px-motor.service"
install_service "${REPO}/architecture/px-motor/hcma-px-motor.service" \
  /etc/systemd/system/hcma-px-motor.service
systemctl daemon-reload
systemctl enable hcma-px-motor.service >/dev/null 2>&1 || true
echo "  ok: unit installed and enabled (starts alongside ${VMM_UNIT})"
# (Fase 1.5) re-apuntar BindsTo/Requires/After/WantedBy a la unidad del VMM activo. El drop-in
# resetea la lista de la base (hcma-firecracker) y la reemplaza por la unidad real.
mkdir -p /etc/systemd/system/hcma-px-motor.service.d
cat > /etc/systemd/system/hcma-px-motor.service.d/10-vmm.conf <<EOF
[Unit]
BindsTo=
Requires=
After=
BindsTo=${VMM_UNIT}
Requires=${VMM_UNIT}
After=${VMM_UNIT}

[Install]
WantedBy=
WantedBy=multi-user.target ${VMM_UNIT}
EOF
systemctl daemon-reload
echo "  ok: drop-in 10-vmm.conf apunta px-motor a ${VMM_UNIT}"

# ---- 4b. alert watcher (records alerts in the monitor and blocks the agent) ----
step "[4b/5] Alert watcher hcma-px-watcher.service (alerts.jsonl → monitor)"
install_service "${REPO}/architecture/px-motor/hcma-px-watcher.service" \
  /etc/systemd/system/hcma-px-watcher.service
systemctl daemon-reload
systemctl enable hcma-px-watcher.service >/dev/null 2>&1 || true
systemctl start  hcma-px-watcher.service 2>/dev/null \
  || echo "  ⚠️  px-watcher failed to start; inspect: journalctl -u hcma-px-watcher -n 40"
echo "  ok: watcher installed and enabled (forwards alerts.jsonl to monitor)"

# ---- 5. policy smoke check (dry run: validate signature, selectors and anti-rollback without eBPF) ----
step "[5/5] Policy smoke check (dry run, without starting eBPF or fixing the serial)"
# Use a temporary copy of the serial so -policy-check cannot consume or set policy.serial
# before the real service starts.
TMP_STATE="$(mktemp)"
if [ -f "${STATE_DIR}/policy.serial" ]; then
  cp "${STATE_DIR}/policy.serial" "${TMP_STATE}"
else
  echo "0" > "${TMP_STATE}"
fi
if "${INSTALL_BIN}" -policy-check -policy "${STATE_DIR}/policy.json" -policy-state "${TMP_STATE}" >/dev/null 2>&1; then
  echo "  ok: policy verified (signature, serial, and selectors)."
  rm -f "${TMP_STATE}"
else
  echo "  ❌ policy verification FAILED (fail-closed). Log:" >&2
  "${INSTALL_BIN}" -policy-check -policy "${STATE_DIR}/policy.json" -policy-state "${TMP_STATE}" 2>&1 | tail -3 >&2
  rm -f "${TMP_STATE}"
  exit 1
fi

echo ""
echo "================================================================================"
echo " px-motor deployed. To start now, ${VMM_UNIT} must be running:"
echo "   sudo systemctl start ${VMM_UNIT}   # if not already running"
echo "   sudo systemctl start hcma-px-motor.service"
echo " Alerts: tail -f /var/lib/px-motor/alerts.jsonl"
echo "================================================================================"
