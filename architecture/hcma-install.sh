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

REPO="$(cd "$(dirname "$0")/.." && pwd)"
. "${REPO}/architecture/scripts/i18n.sh"
hcmai_parse_lang "$@"

if [ "$(id -u)" -ne 0 ]; then
  t "Re-running with sudo (root access required)..." \
    "Reejecutando con sudo (se requiere acceso root)..."
  exec sudo HCMA_SIGNATURE_SCHEME="${HCMA_SIGNATURE_SCHEME:-mldsa44}" \
       HCMA_SEMANTIC_NOHIT="${HCMA_SEMANTIC_NOHIT:-off}" \
       HCMA_LANG="${HCMA_LANG}" \
       sh "$0" "$@"
fi

# Signature scheme (issue #102): Ed25519 (legacy) or ML-DSA (mldsa44/65/87). Default mldsa44
# (post-quantum, FIPS 204 / NIST L2); a deploy regenerates keys/pin when the scheme changes.
export HCMA_SIGNATURE_SCHEME="${HCMA_SIGNATURE_SCHEME:-mldsa44}"

DASH_USER="${HCMA_DASH_USER:-${SUDO_USER:-$(logname 2>/dev/null || true)}}"
if [ -z "${DASH_USER}" ] || [ "${DASH_USER}" = "root" ]; then
  te "ERROR: DASH_USER is unset or 'root'; the dashboard/services must NEVER run as root." \
     "ERROR: DASH_USER no definido o es 'root'; el dashboard/servicios NUNCA deben correr como root."
  te "       Set HCMA_DASH_USER=<unprivileged-user> (or run via sudo so SUDO_USER is set)." \
     "       Seteá HCMA_DASH_USER=<usuario-sin-privilegios> (o corré con sudo para que SUDO_USER quede seteado)."
  exit 1
fi

# ── Research mode (issue #83) ─────────────────────────────────────────────────
# HCMA_MODE=research (or --research) keeps ALL data invariants (I1–I13, hash-chain, provenance,
# quorum) but drops the hardware containment (Firecracker + eBPF px-motor + default-deny egress).
# It is the way to run/audit HCMA on a machine without KVM/nft. NOT for production / high risk.
if [ "${HCMA_MODE:-}" = "research" ] || [ "${1:-}" = "--research" ]; then
  HCMA_MODE="research"
  export HCMA_MODE
  export HCMA_SKIP_FIRECRACKER=1
  export HCMA_SKIP_PX_MOTOR=1
  export HCMA_SKIP_EGRESS=1
  echo "================================================================"
  t " RUNNING IN RESEARCH MODE — NO HARDWARE ISOLATION" \
    " EJECUTANDO EN MODO RESEARCH — SIN AISLAMIENTO DE HARDWARE"
  t " Firecracker + px-motor (eBPF) + default-deny egress are SKIPPED." \
    " Firecracker + px-motor (eBPF) + egreso default-deny se OMITEN."
  t " Data invariants (I1-I13), hash-chain, provenance and quorum are intact." \
    " Los invariantes de datos (I1-I13), hash-chain, procedencia y quórum quedan intactos."
  t " Do NOT use research mode for production / high-risk deployment." \
    " NO uses research mode para producción / despliegues de alto riesgo."
  echo "================================================================"
fi

# ── Semantic NO_HIT (optional, issue #179) ─────────────────────────────────────
# HCMA_SEMANTIC_NOHIT=sparse|hybrid habilita el relleno semántico advisory del hueco
# NO_HIT del gateway. `sparse` (FTS5 bm25) es in-process, sin dependencias; `hybrid`
# además arranca el servicio dense (hcma-dense.service, MiniLM en .venv-semantic) y
# degrada a `sparse` si no está disponible. Apagado por defecto: la configuración
# base (y los papers) no cambia.
SEMANTIC_MODE="${HCMA_SEMANTIC_NOHIT:-off}"
case "${SEMANTIC_MODE}" in
  sparse|hybrid|off) : ;;
  *)
    te "  warning: HCMA_SEMANTIC_NOHIT='${SEMANTIC_MODE}' not recognized (sparse|hybrid|off); leaving off" "  aviso: HCMA_SEMANTIC_NOHIT='${SEMANTIC_MODE}' no reconocido (sparse|hybrid|off); se deja off"
    SEMANTIC_MODE="off"
    ;;
esac

# Detect the distribution (apt/dnf/pacman/zypper/apk) and map its packages.
. "${REPO}/architecture/scripts/distro.sh"
MONITOR_DROPIN="/etc/systemd/system/hcma-monitor.service.d/vsock.conf"

step() { echo ""; echo "================================================================"; t " $1" " $2"; echo "================================================================"; }

step "[1/6] Preflight: system dependencies" "[1/6] Preflight: dependencias del sistema"

# ── Runtime tools (required by the services) ──
MISSING_PACKAGES=""
check_dep() {
  if command -v "$1" >/dev/null 2>&1; then
    echo "  ok: $1"
  else
    echo "  missing: $1  (package: $2)"
    MISSING_PACKAGES="${MISSING_PACKAGES} $2"
  fi
}
check_dep python3   "${PYTHON_PKG}"
check_dep git       git
check_dep ss        "${SS_PKG}"
check_dep useradd   "${SHADOW_PKG}"
check_dep groupadd  "${SHADOW_PKG}"
check_dep usermod   "${SHADOW_PKG}"
check_dep curl      curl
check_dep systemctl systemd
check_dep pip3      python3-pip
check_dep bwrap     bubblewrap

# ── Firecracker (kernel/rootfs) + px-motor (eBPF) + egress (nftables) ──
# research mode skips these three layers: sus dependencias NO se exigen ni se instalan.
if [ "${HCMA_MODE:-}" != "research" ]; then
  check_dep go        "${GO_PKG}"
  check_dep clang     clang
  check_dep bpftool   "${BPFTOOL_PKG}"
  check_dep nft       "${NFT_PKG}"

  # Kernel BTF: px-motor generates vmlinux.h from /sys/kernel/btf/vmlinux
  if [ -f /sys/kernel/btf/vmlinux ]; then
    echo "  ok: kernel BTF (/sys/kernel/btf/vmlinux)"
  else
    echo "  warning: no BTF (/sys/kernel/btf/vmlinux) — px-motor cannot generate vmlinux.h"
    echo "         (kernel has CONFIG_DEBUG_INFO_BTF=n; see TROUBLESHOOTING.md)"
  fi

  # Guest kernel build (vmlinux)
  if [ -f /usr/include/libelf.h ] || [ -f /usr/include/libelf/libelf.h ]; then
    echo "  ok: libelf (headers)"
  else
    echo "  missing: libelf headers (package: ${LIBELF_PKG:-libelf-dev})"
    MISSING_PACKAGES="${MISSING_PACKAGES} ${LIBELF_PKG:-libelf-dev}"
  fi
  BUILD_FALTANTE=0
  for t in gcc make bc bison flex tar xz; do
    if command -v "$t" >/dev/null 2>&1; then
      echo "  ok: $t (build vmlinux)"
    else
      echo "  missing: $t (build vmlinux; package in: ${BUILD_PKGS:-gcc make bc bison flex libelf-dev xz-utils})"
      BUILD_FALTANTE=1
    fi
  done
  if [ "${BUILD_FALTANTE}" -eq 1 ]; then
    MISSING_PACKAGES="${MISSING_PACKAGES} ${BUILD_PKGS:-gcc make bc bison flex libelf-dev xz-utils}"
  fi

  # ext4 rootfs build (mmdebstrap: apt-based distributions only)
  case "${PKG_INSTALL:-}" in
    apt-get*)
      ROOTFS_FALTANTE=0
      for t in mmdebstrap mkfs.ext4; do
        if command -v "$t" >/dev/null 2>&1; then
          echo "  ok: $t (build rootfs)"
        else
          echo "  missing: $t (build rootfs; package in: ${ROOTFS_PKGS:-mmdebstrap e2fsprogs})"
          ROOTFS_FALTANTE=1
        fi
      done
      if [ "${ROOTFS_FALTANTE}" -eq 1 ]; then
        MISSING_PACKAGES="${MISSING_PACKAGES} ${ROOTFS_PKGS:-mmdebstrap e2fsprogs}"
      fi
      ;;
    *)
      echo "  warning: rootfs build requires an apt-based distribution (mmdebstrap). Use a prebuilt rootfs on ${DISTRO_ID}."
      ;;
  esac
fi

# ── KVM / virtio-vsock (Firecracker) ──
if [ -e /dev/kvm ]; then
  echo "  ok: /dev/kvm (KVM)"
else
  echo "  ⚠️  /dev/kvm missing — Firecracker cannot start the microVM (enable VT-x/AMD-V or nested virtualization)"
fi
if [ -e /dev/vhost-vsock ]; then
  echo "  ok: /dev/vhost-vsock (virtio-vsock)"
else
  echo "  ⚠️  /dev/vhost-vsock missing — agent↔monitor vsock transport will not work"
fi
if grep -qE '(^|[[:space:]])(vmx|svm)([[:space:]]|$)' /proc/cpuinfo; then
  echo "  ok: hardware virtualization (vmx/svm) available"
else
  echo "  ⚠️  vmx/svm missing from /proc/cpuinfo — KVM will not work"
fi

# ── Install missing dependencies ──
if [ -n "${MISSING_PACKAGES}" ]; then
  if [ "${distro_ok}" -ne 0 ]; then
    echo "  Dependencies are not installed automatically on unsupported distributions (${DISTRO_ID}). Install them manually."
  else
    echo "  Installing missing dependencies:${MISSING_PACKAGES} ${HEADERS_PKG}"
    ${PKG_UPDATE} || true
    # shellcheck disable=SC2086
    ${PKG_INSTALL} ${MISSING_PACKAGES} ${HEADERS_PKG}
  fi
fi

# ── Python deps (pineadas + hash-verificadas): cryptography>=45 (ML-DSA), pymupdf, etc. ──
# Ubuntu 24.04 marca el Python del sistema como externally-managed (PEP 668): usar
# --break-system-packages. Sin esto, el esquema activo mldsa44 falla con cryptography<45.
if [ -f "${REPO}/requirements.lock" ]; then
  echo "  installing pinned Python requirements (requirements.lock)"
  python3 -m pip install --break-system-packages --ignore-installed --require-hashes -r "${REPO}/requirements.lock"
else
  echo "  ⚠️  requirements.lock missing — el esquema activo (${HCMA_SIGNATURE_SCHEME}) puede fallar sin cryptography>=45"
fi
# Verificar que el esquema activo importe (fail-closed ANTES de [2/6]): ML-DSA exige cryptography>=45.
if ! PYTHONPATH="${REPO}" python3 -c "from hcma._core import signature_scheme as _SS; _SS.get()"; then
  echo "  ❌ el esquema activo '${HCMA_SIGNATURE_SCHEME}' no carga (¿cryptography>=45 para ML-DSA?)." >&2
  exit 1
fi
echo "  ok: esquema activo '${HCMA_SIGNATURE_SCHEME}' importa"

# ── microVM artifacts (vmlinux + rootfs.ext4) ──
FC_DIR="${REPO}/architecture/firecracker"
if [ -f "${FC_DIR}/vmlinux" ] && [ -f "${FC_DIR}/rootfs.ext4" ]; then
  echo "  ok: vmlinux + rootfs.ext4 present in the repository (will be deployed)"
elif [ -f /var/lib/hcma-firecracker/vmlinux ] && [ -f /var/lib/hcma-firecracker/rootfs.ext4 ]; then
  echo "  ok: vmlinux + rootfs.ext4 already deployed in /var/lib/hcma-firecracker"
else
  echo "  ⚠️  vmlinux and/or rootfs.ext4 are missing — Firecracker cannot boot without them."
  echo "     Build them (the kernel takes approximately 10–15 minutes):"
  echo "       cd ${FC_DIR} && sudo sh build_vmlinux.sh && sudo sh build_rootfs_firecracker.sh"
  echo "     Or supply prebuilt artifacts:"
  echo "       sudo HCMA_VMLINUX=/path/to/vmlinux HCMA_ROOTFS=/path/to/rootfs.ext4 sh ${REPO}/architecture/hcma-install.sh"
fi

step "[2/6] HCMA core (monitor / proxy / dashboard / signing)" "[2/6] Núcleo HCMA (monitor / proxy / dashboard / firmado)"
# hcma-setup.sh prints the dashboard access info at its end; as the outer installer we print the
# full ACCESS block at the very end, so suppress setup's copy to avoid printing the URL twice.
export HCMA_ACCESS_SUPPRESS=1
bash "${REPO}/architecture/setup/hcma-setup.sh"
if [ "${HCMA_MODE:-}" = "research" ]; then
  # Propagar research mode al dashboard (EnvironmentFile=/etc/hcma/dash.env).
  if grep -q "^HCMA_MODE=" /etc/hcma/dash.env 2>/dev/null; then
    sed -i "s/^HCMA_MODE=.*/HCMA_MODE=research/" /etc/hcma/dash.env
  else
    echo "HCMA_MODE=research" >> /etc/hcma/dash.env
  fi
  t "  ok: HCMA_MODE=research in /etc/hcma/dash.env (dashboard will show RESEARCH MODE)" "  ok: HCMA_MODE=research en /etc/hcma/dash.env (el dashboard marcará RESEARCH MODE)"
fi

# ── Semantic NO_HIT (optional): propagate mode + install the dense unit (hybrid only). ──
if [ "${SEMANTIC_MODE}" = "sparse" ] || [ "${SEMANTIC_MODE}" = "hybrid" ]; then
  # Mismo patrón que HCMA_MODE: propagar al dashboard (EnvironmentFile=/etc/hcma/dash.env).
  if grep -q "^HCMA_SEMANTIC_NOHIT=" /etc/hcma/dash.env 2>/dev/null; then
    sed -i "s/^HCMA_SEMANTIC_NOHIT=.*/HCMA_SEMANTIC_NOHIT=${SEMANTIC_MODE}/" /etc/hcma/dash.env
  else
    echo "HCMA_SEMANTIC_NOHIT=${SEMANTIC_MODE}" >> /etc/hcma/dash.env
  fi
  echo "  ok: HCMA_SEMANTIC_NOHIT=${SEMANTIC_MODE} en /etc/hcma/dash.env"

  if [ "${SEMANTIC_MODE}" = "hybrid" ]; then
    # UID dedicado hcma-dense (revisión #4): proceso aparte que lee el store read-only (grupo
    # hcma-audit) y expone un Unix socket con SO_PEERCRED == UID del dashboard. No corre como el
    # dashboard: un proceso local arbitrario no puede elegir el `usuario` y saltar el scope SQL.
    if id hcma-dense >/dev/null 2>&1; then
      echo "  ok: hcma-dense ya existe (uid $(id -u hcma-dense))"
    else
      useradd --system --user-group --create-home --home /var/lib/hcma-dense \
        --shell /usr/sbin/nologin hcma-dense
      echo "  ok: hcma-dense creado (uid $(id -u hcma-dense))"
    fi
    sed -e "s|__HCMA_REPO__|${REPO}|g" -e "s|__HCMA_DASH_USER__|${DASH_USER}|g" \
        "${REPO}/architecture/scripts/hcma-dense.service" \
        > /etc/systemd/system/hcma-dense.service
    chmod 0644 /etc/systemd/system/hcma-dense.service
    echo "  ok: /etc/systemd/system/hcma-dense.service instalado (arranca en el paso [5/6])"

    # (revisión #1) verificar el modelo contra el manifiesto pineado (fail-closed). El cache puede
    # cambiar después de instalar; el servicio también re-verifica en cada arranque.
    if [ "${HCMA_DENSE_SKIP_MODEL_VERIFY:-0}" = "1" ]; then
      t "  ⚠️  HCMA_DENSE_SKIP_MODEL_VERIFY=1: model NOT verified (dev only)." "  ⚠️  HCMA_DENSE_SKIP_MODEL_VERIFY=1: NO se verifica el modelo (dev only)."
    else
      DENSE_MANIFEST="${HCMA_DENSE_MODEL_MANIFEST:-${REPO}/architecture/scripts/hcma-dense-model.manifest.json}"
      if [ ! -f "${DENSE_MANIFEST}" ]; then
        te "  ❌ model manifest not found (${DENSE_MANIFEST}): fail-closed." "  ❌ manifiesto de modelo no encontrado (${DENSE_MANIFEST}): fail-closed."
        te "     Generate with: python3 ${REPO}/architecture/scripts/generate_dense_model_manifest.py \\" "     Generá con: python3 ${REPO}/architecture/scripts/generate_dense_model_manifest.py \\"
        echo "       --cache /var/lib/hcma-dense-model --out ${DENSE_MANIFEST}" >&2
        te "     or set HCMA_DENSE_SKIP_MODEL_VERIFY=1 ONLY in dev." "     o seteá HCMA_DENSE_SKIP_MODEL_VERIFY=1 SOLO en dev."
        exit 1
      fi
      if ! python3 "${REPO}/architecture/scripts/dense_model_verify.py" \
            --cache /var/lib/hcma-dense-model \
            --manifest "${DENSE_MANIFEST}" \
            --model paraphrase-multilingual-MiniLM-L12-v2; then
        te "  ❌ model verification failed: fail-closed (hybrid not enabled)." "  ❌ verificación del modelo falló: fail-closed (no se habilita hybrid)."
        exit 1
      fi
      echo "  ok: modelo verificado contra el manifiesto"
    fi

    if [ ! -x "${REPO}/.venv-semantic/bin/python" ] || [ ! -f "${REPO}/architecture/scripts/dense_retrieval_service.py" ]; then
      te "  ⚠️  .venv-semantic (torch + sentence-transformers) not found: hybrid will degrade to sparse." "  ⚠️  .venv-semantic (torch + sentence-transformers) no encontrado: hybrid degradará a sparse."
      echo "     create: python3 -m venv .venv-semantic && .venv-semantic/bin/pip install torch --index-url https://download.pytorch.org/whl/cpu && .venv-semantic/bin/pip install sentence-transformers" >&2
    fi
    # El modelo MiniLM debe estar precacheado en /var/lib/hcma-dense-model (root-owned, sin red).
    if [ ! -d /var/lib/hcma-dense-model/hub/models--sentence-transformers--paraphrase-multilingual-MiniLM-L12-v2 ]; then
      te "  ⚠️  MiniLM model not found in /var/lib/hcma-dense-model (no network in the service):" "  ⚠️  modelo MiniLM no encontrado en /var/lib/hcma-dense-model (sin red en el servicio):"
      echo "     sudo install -d -m 0755 /var/lib/hcma-dense-model && sudo HF_HOME=/var/lib/hcma-dense-model ${REPO}/.venv-semantic/bin/python -c \"from sentence_transformers import SentenceTransformer; SentenceTransformer('paraphrase-multilingual-MiniLM-L12-v2')\" && sudo chmod -R a+rX /var/lib/hcma-dense-model" >&2
    fi
  fi
fi

step "[3/6] Firecracker (hardware boundary)" "[3/6] Firecracker (frontera de hardware)"
# If the repository includes prebuilt artifacts, pass them to deploy so that
# "clone → install → run" does not require a manual build. deploy.sh preserves
# them if they already exist in /var/lib/hcma-firecracker.
if [ -f "${FC_DIR}/vmlinux" ]; then export HCMA_VMLINUX="${FC_DIR}/vmlinux"; fi
if [ -f "${FC_DIR}/rootfs.ext4" ]; then export HCMA_ROOTFS="${FC_DIR}/rootfs.ext4"; fi
if [ "${HCMA_SKIP_FIRECRACKER:-0}" = "1" ]; then
  echo "  ⚠️  Firecracker SKIPPED (HCMA_SKIP_FIRECRACKER=1 — dev mode without the hardware boundary)."
else
  sh "${REPO}/architecture/firecracker/deploy.sh" || {
    echo "  ❌ Firecracker (hardware boundary) failed to deploy: fail-closed install." >&2
    echo "     Fix the error above, or set HCMA_SKIP_FIRECRACKER=1 ONLY in dev (no KVM)." >&2
    exit 1
  }
fi

if [ "${HCMA_SKIP_PX_MOTOR:-0}" = "1" ]; then
  t "  ⚠️  px-motor (eBPF detector) SKIPPED (dev mode, HCMA_SKIP_PX_MOTOR=1): no third containment layer." "  ⚠️  px-motor (eBPF detector) OMITIDO (dev mode, HCMA_SKIP_PX_MOTOR=1): sin tercera capa de contención."
else
  step "[4/6] px-motor (eBPF escape detection, signed policy)" "[4/6] px-motor (detección de escape eBPF, política firmada)"
  sh "${REPO}/architecture/px-motor/deploy.sh" || { echo "  ❌ px-motor (eBPF detector) failed to deploy: fail-closed install." >&2; echo "     Set MOTOR_COMMIT to an audited commit, or HCMA_ALLOW_UNPINNED_MOTOR=1 ONLY in dev." >&2; exit 1; }
fi
sh "${REPO}/architecture/llm-egress/deploy.sh" || echo "  ⚠️  hcma-llm-egress deployment failed: the LLM gateway will fail closed (503) until it is deployed."

step "[5/6] gVisor → Firecracker cutover and startup" "[5/6] Corte gVisor → Firecracker y arranque"
# 4a. Monitor in vsock mode. Firecracker forwards guest->host to <uds_path>_<port>; the agent
#     connects to CID=2 port 5000, so the monitor listens on the PER-PORT path (not the base).
install -d -m 0755 /etc/systemd/system/hcma-monitor.service.d
printf '[Service]\nEnvironment=HCMA_VSOCK_UDS=/run/hcma/vsock.sock_5000\n' > "${MONITOR_DROPIN}"
echo "  ok: monitor in vsock mode (${MONITOR_DROPIN})"

systemctl daemon-reload

# 4b. Stop gVisor only if it is still running (idempotent).
if systemctl is-active --quiet hcma-agent-sandbox.service 2>/dev/null; then
  systemctl stop hcma-agent-sandbox.service
  echo "  ok: gVisor (hcma-agent-sandbox) stopped"
else
  echo "  ok: gVisor is not running (or was not installed)"
fi

# 4c. Reload the monitor to pick up vsock (fail-closed: if the monitor stops, Firecracker stops).
systemctl restart hcma-monitor.service
echo "  ok: monitor restarted (vsock active)"

# 4d. Start and enable the microVM and the detector (FAIL-CLOSED: a missing security boundary
#     must not leave the install reporting success). HCMA_SKIP_FIRECRACKER=1 is the dev-only opt-out.
if [ "${HCMA_SKIP_FIRECRACKER:-0}" != "1" ]; then
  systemctl enable hcma-firecracker.service || { echo "  ❌ failed to enable hcma-firecracker.service" >&2; exit 1; }
  systemctl start  hcma-firecracker.service || {
    echo "  ❌ Firecracker failed to start (is the binary installed?). Inspect: journalctl -u hcma-firecracker -n 40" >&2
    exit 1
  }
  echo "  ok: Firecracker started"
fi

if [ "${HCMA_SKIP_PX_MOTOR:-0}" != "1" ]; then
  systemctl start hcma-px-motor.service || {
    echo "  ❌ px-motor failed to start; inspect: journalctl -u hcma-px-motor -n 40" >&2
    exit 1
  }
  echo "  ok: px-motor started"
fi

# 4e. Dashboard + proxy (the dashboard serves the link and console). Use `restart` so a
#     reinstall loads the new code (`start` would be a no-op if they are already running).
systemctl restart hcma-dashboard.service hcma-proxy.service hcma-signer.service
echo "  ok: dashboard + proxy + signer started (reloaded)"

# 4f. Semantic NO_HIT dense service (hybrid only; advisory, fail-graceful → degrada a sparse).
#     La unidad se instaló en el paso [2/6]; el daemon-reload ya corrió arriba.
if [ "${SEMANTIC_MODE}" = "hybrid" ] && [ -f /etc/systemd/system/hcma-dense.service ]; then
  if systemctl enable --now hcma-dense.service 2>/dev/null; then
    echo "  ok: hcma-dense.service started (hybrid semantic NO_HIT)"
  else
    te "  ⚠️  hcma-dense.service failed to start — hybrid will degrade to sparse. Inspect: journalctl -u hcma-dense -n 40" "  ⚠️  hcma-dense.service no arrancó — hybrid degradará a sparse. Inspect: journalctl -u hcma-dense -n 40"
  fi
fi

step "[6/6] Health verification" "[6/6] Verificación de salud"
echo "  services:"
FAILED_SVCS=""
for svc in hcma-monitor hcma-proxy hcma-dashboard hcma-firecracker hcma-px-motor; do
  st="$(systemctl is-active "$svc.service" 2>/dev/null || echo inactivo)"
  printf '    %-22s %s\n' "$svc" "$st"
  if [ "$svc" = "hcma-firecracker" ] && [ "${HCMA_SKIP_FIRECRACKER:-0}" = "1" ]; then
    continue  # dev mode: firecracker omitted on purpose
  fi
  if [ "$svc" = "hcma-px-motor" ] && [ "${HCMA_SKIP_PX_MOTOR:-0}" = "1" ]; then
    continue  # dev mode: eBPF detector omitted on purpose
  fi
  if [ "$st" != "active" ]; then
    FAILED_SVCS="${FAILED_SVCS} ${svc}"
  fi
done

# Dashboard link: self-signed HTTPS, localhost-only by default (governance plane). Remote
# access goes through a VPN: set HCMA_DASH_HOST=<vpn-ip> in /etc/hcma/dash.env. Do NOT
# expose it by LAN IP.
DASH_HOST="localhost"
if [ -f /etc/hcma/dash.env ]; then
  . /etc/hcma/dash.env
fi
[ -n "${HCMA_DASH_HOST:-}" ] && DASH_HOST="${HCMA_DASH_HOST}"
DASH_PORT="${HCMA_DASH_PORT:-8787}"

# Initial admin credential (shown only once; the first login forces a change).
# Runs as $DASH_USER (the dashboard user chosen at install) to preserve ownership of auth.db.
# (#228) el estado mutable vive en /var/lib/hcma-dashboard/ (creado por hcma-setup.sh): pasar las
# mismas env que hcma-dashboard.service, o setup_admin.py escribiría auth.db en el repo (sin
# permiso de $DASH_USER) y el `2>/dev/null || true` ocultaría el fallo dejando credenciales vacías.
DASH_DIR="${REPO}/architecture/dashboard"
DASH_STATE_DIR="/var/lib/hcma-dashboard"
ADMIN_LINE="$(sudo -u "$DASH_USER" env \
  HCMA_DASH_STATE_DIR="${DASH_STATE_DIR}" \
  HCMA_DASH_AUTH_DB="${DASH_STATE_DIR}/auth.db" \
  python3 "${DASH_DIR}/setup_admin.py" 2>/dev/null || true)"
ADMIN_USER="$(printf '%s' "$ADMIN_LINE" | awk '{print $1}')"
ADMIN_PW="$(printf '%s' "$ADMIN_LINE" | awk '{print $2}')"

echo ""
echo "================================================================"
t " Installation complete." " Instalación completa."
echo ""
t "   Dashboard (self-signed HTTPS — accept the certificate warning):" "   Dashboard (HTTPS autofirmado — aceptá el aviso de certificado):"
echo "     https://${DASH_HOST}:${DASH_PORT}/"
t "     (localhost-only by default; remote access via VPN — set HCMA_DASH_HOST)" "     (solo localhost por defecto; acceso remoto por VPN — seteá HCMA_DASH_HOST)"
echo ""
if [ "${ADMIN_PW}" = "__YA_CONFIGURADA__" ]; then
  t "   Admin credentials:  ${ADMIN_USER}  (password already configured; not rotated during reinstall)" "   Credenciales admin:  ${ADMIN_USER}  (contraseña ya configurada; no se rota durante el reinstall)"
else
  t "   Admin credentials (change at first login — shown only once):" "   Credenciales admin (cambiá en el primer ingreso — se muestran una sola vez):"
  t "     username:     ${ADMIN_USER}" "     usuario:      ${ADMIN_USER}"
  t "     password:  ${ADMIN_PW}" "     contraseña:  ${ADMIN_PW}"
fi
echo ""
echo "   API (unauthenticated, with -k): curl -sk https://localhost:${DASH_PORT}/api/components"
echo ""
t "   Gateway LLM (OpenAI-compatible — Zed / VSCode / chat):" "   Gateway LLM (compatible OpenAI — Zed / VSCode / chat):"
echo "     endpoint:      https://${DASH_HOST}:${DASH_PORT}/v1"
t "     gateway key:   in the dashboard → LLM tab → copy button" "     gateway key:   en el dashboard → pestaña LLM → botón copiar"
echo ""
echo "   Alerts:    tail -f /var/lib/px-motor/alerts.jsonl"
echo "   Health:      sudo sh ${REPO}/architecture/setup/hcma-health-check.sh"
echo ""
t " The state cutover ceremony (checkpoint + monitor store) remains manual:" " La ceremonia de corte de estado (checkpoint + store del monitor) sigue siendo manual:"
echo " see ${REPO}/architecture/setup/README.md"
echo ""
t " Requirements and solutions to known issues:" " Requisitos y soluciones a problemas conocidos:"
echo "   ${REPO}/architecture/TROUBLESHOOTING.md"
echo "================================================================"

# ── Fail-closed summary (P1) ─────────────────────────────────────────────────
# A half-failed install must NOT report success. Critical services: monitor, proxy, dashboard,
# firecracker (hardware boundary), px-motor (eBPF detector). HCMA_SKIP_FIRECRACKER=1 relaxes the
# firecracker check (dev mode). The health check itself exits non-zero on any failure.
if [ -n "${FAILED_SVCS}" ]; then
  echo "" >&2
  te "❌ INSTALL INCOMPLETE — inactive services:${FAILED_SVCS}" "❌ INSTALACIÓN INCOMPLETA — servicios no activos:${FAILED_SVCS}"
  te "   Inspect: journalctl -u <service> -n 40   ·   sudo sh ${REPO}/architecture/setup/hcma-health-check.sh" "   Inspeccioná: journalctl -u <servicio> -n 40   ·   sudo sh ${REPO}/architecture/setup/hcma-health-check.sh"
  exit 1
fi
echo ""
hc=0
sh "${REPO}/architecture/setup/hcma-health-check.sh" || hc=$?

echo ""
echo "================================================================================"
t "  ACCESS" "  ACCESO"
echo "    Dashboard:   https://${DASH_HOST}:${DASH_PORT}/  (localhost/VPN-only)"
echo "    Gateway LLM: https://${DASH_HOST}:${DASH_PORT}/v1"
if [ -n "${ADMIN_USER}" ]; then
  if [ "${ADMIN_PW}" = "__YA_CONFIGURADA__" ]; then
    t "    Admin:        ${ADMIN_USER}  (password already configured; not rotated on reinstall)" "    Admin:        ${ADMIN_USER}  (contraseña ya configurada; no rota en reinstall)"
    t "                  forgot the password? -> sudo -u ${DASH_USER} python3 ${DASH_DIR}/setup_admin.py --force" "                  olvidaste la contraseña? -> sudo -u ${DASH_USER} python3 ${DASH_DIR}/setup_admin.py --force"
  else
    t "    Admin:        ${ADMIN_USER} / ${ADMIN_PW}  (first login: change the password)" "    Admin:        ${ADMIN_USER} / ${ADMIN_PW}  (primer ingreso: cambiar contraseña)"
  fi
fi
echo "================================================================================"
exit "$hc"
