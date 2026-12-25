#!/bin/bash
# hcma-setup.sh — HCMA architecture setup orchestrator (idempotent).
# SPDX-License-Identifier: Apache-2.0
#
# Sets up the architecture reproducibly, end to end:
#   1) UID boundary (preferred: hcma-agent 101 / hcma-signer 102 / hcma-monitor 999 /
#      hcma-proxy 997 + hcma-red group 1001). If a UID is occupied another is AUTO-ASSIGNED and the
#      actual ID is recorded in /etc/hcma/uids.env; the firewall and proxy resolve it with id -u.
#   2) signing keys (active scheme) + trust anchor (root-owned pin)
#   3) deploy monitor and proxy modules to their home directories
#   4) systemd units (monitor, proxy, dashboard)
#   5) network egress (nftables default-deny ONLY for the proxy UID)
#   6) frozen manifest + verification
#
# The state CUTOVER ceremony (signed checkpoint + store cutover to the monitor) is a separate
# human step — see README.md. This script CHECKS it but does not execute it destructively.
#
# Usage:  sudo bash hcma-setup.sh
set -euo pipefail

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
. "${REPO}/architecture/scripts/i18n.sh"
hcmai_parse_lang "$@"

if [ "$(id -u)" -ne 0 ]; then
  t "Re-running with sudo (root is required)..." "Reejecutando con sudo (se requiere root)..."
  exec sudo HCMA_LANG="${HCMA_LANG}" sh "$0" "$@"
fi

DASH_USER="${HCMA_DASH_USER:-hcma-dash}"
if [ -z "${DASH_USER}" ] || [ "${DASH_USER}" = "root" ]; then
  te "ERROR: DASH_USER is unset or 'root'; the dashboard/services must NEVER run as root." \
     "ERROR: DASH_USER no definido o es 'root'; el dashboard/servicios NUNCA deben correr como root."
  te "       Default is 'hcma-dash' (dedicated UID, #186); override with HCMA_DASH_USER for dev." \
     "       El default es 'hcma-dash' (UID dedicado, #186); override con HCMA_DASH_USER para dev."
  exit 1
fi
SCRIPTS="${REPO}/architecture/scripts"
DEPS="${REPO}/.deps"
SIGNER_HOME="/var/lib/hcma-signer"

paso() { echo ""; t "=== $1 ===" "=== $2 ==="; }

# Resolve the __HCMA_REPO__ placeholder to the actual repository path when installing a
# systemd unit (portability: .service files do not hard-code the operator's home).
instalar_servicio() {
  sed -e "s|__HCMA_REPO__|${REPO}|g" -e "s|__HCMA_DASH_USER__|${DASH_USER:-}|g" "$1" > "$2"
  chmod 0644 "$2"
  echo "  ok: $2"
}


crear_usuario() {
  u="$1"; uid="$2"; home="$3"
  if id "$u" >/dev/null 2>&1; then
    echo "  ok: $u already exists (uid $(id -u "$u"))"
  elif getent passwd "$uid" >/dev/null 2>&1; then
    # UID already occupied by another system user (e.g. systemd on Ubuntu): auto-assign.
    useradd --system --user-group --create-home --home "$home" \
      --shell /usr/sbin/nologin "$u"
    echo "  created: $u (uid $(id -u "$u"); $uid was occupied)"
  else
    useradd --system --user-group --uid "$uid" --create-home --home "$home" \
      --shell /usr/sbin/nologin "$u"
    echo "  created: $u (uid $uid)"
  fi
}

paso "[1/6] UID boundary" "[1/6] Frontera de UID"
crear_usuario hcma-agent   101 /var/lib/hcma-agent
crear_usuario hcma-signer  102 /var/lib/hcma-signer
crear_usuario hcma-monitor 999 /var/lib/hcma-monitor
crear_usuario hcma-proxy   997 /var/lib/hcma-proxy
crear_usuario hcma-dash    998 /var/lib/hcma-dash
if getent group hcma-red >/dev/null 2>&1; then
  echo "  ok: hcma-red group already exists (gid $(getent group hcma-red | cut -d: -f3))"
else
  groupadd --system --gid 1001 hcma-red
  echo "  created: hcma-red group (gid 1001)"
fi

# hcma-vsock is used by the monitor (SupplementaryGroups) in vsock mode. Create it here (not
# only in firecracker/deploy.sh) so the monitor can start even if Firecracker is not
# yet installed.
if getent group hcma-vsock >/dev/null 2>&1; then
  echo "  ok: hcma-vsock group already exists"
else
  groupadd --system hcma-vsock
  echo "  created: hcma-vsock group"
fi
for u in hcma-proxy hcma-monitor; do
  if ! id -nG "$u" 2>/dev/null | tr ' ' '\n' | grep -qx hcma-red; then
    usermod -a -G hcma-red "$u"
    echo "  $u added to the hcma-red group"
  fi
done
chmod 0700 /var/lib/hcma-monitor

# Record actual UIDs (in case of collisions and auto-assignment) so the
# firewall and proxy use the correct UID rather than a hard-coded number.
AGENT_UID="$(id -u hcma-agent)"
SIGNER_UID="$(id -u hcma-signer)"
MONITOR_UID="$(id -u hcma-monitor)"
PROXY_UID="$(id -u hcma-proxy)"
DASH_UID="$(id -u "$DASH_USER")"
install -d -m 0755 /etc/hcma
cat > /etc/hcma/uids.env <<EOF
HCMA_AGENT_UID=${AGENT_UID}
HCMA_SIGNER_UID=${SIGNER_UID}
HCMA_MONITOR_UID=${MONITOR_UID}
HCMA_PROXY_UID=${PROXY_UID}
HCMA_DASH_UID=${DASH_UID}
EOF
echo "  uids: agent=${AGENT_UID} signer=${SIGNER_UID} monitor=${MONITOR_UID} proxy=${PROXY_UID} dash=${DASH_UID}"

paso "[2/6] Signing keys + trust anchor (pin) — scheme: ${HCMA_SIGNATURE_SCHEME:-mldsa44}" "[2/6] Claves de firma + ancla de confianza (pin) — esquema: ${HCMA_SIGNATURE_SCHEME:-mldsa44}"
export HCMA_SIGNATURE_SCHEME="${HCMA_SIGNATURE_SCHEME:-mldsa44}"
KEY="${SIGNER_HOME}/humano_ed25519.key"
SCHEME_FILE="${SIGNER_HOME}/.signature_scheme"
KEY_REGENERATED=0
if [ -f "${KEY}" ] && [ -f "${SCHEME_FILE}" ] \
   && [ "$(cat "${SCHEME_FILE}")" = "${HCMA_SIGNATURE_SCHEME}" ]; then
  echo "  ok: keys already exist in ${SIGNER_HOME} (scheme ${HCMA_SIGNATURE_SCHEME})"
else
  # Nueva instalación o migración de esquema (p.ej. ed25519 -> mldsa44): se regenera el par. Las
  # firmas bajo el esquema anterior dejan de validar (docs/PQC-MIGRATION.md). El pin se actualiza
  # más abajo (KEY_REGENERATED=1) en vez de fallar como reemplazo del ancla de confianza.
  rm -f "${KEY}" "${SIGNER_HOME}/humano_ed25519.pub"
  HCMA_SIGNER_USER=hcma-signer HCMA_SIGNATURE_SCHEME="${HCMA_SIGNATURE_SCHEME}" PYTHONPATH="${DEPS}" \
    python3 "${SCRIPTS}/human_signature_cli.py" generate-keys
  printf '%s\n' "${HCMA_SIGNATURE_SCHEME}" > "${SCHEME_FILE}"
  KEY_REGENERATED=1
  echo "  keys generated (scheme ${HCMA_SIGNATURE_SCHEME})"
fi
chown -R hcma-signer:hcma-signer "${SIGNER_HOME}"
chmod 600 "${SIGNER_HOME}/humano_ed25519.key"
chmod 644 "${SIGNER_HOME}/humano_ed25519.pub"
PUB="${SIGNER_HOME}/humano_ed25519.pub"
PIN_FILE="/etc/hcma/publica.pin"
# Canonical pin: SHA-256 of the BINARY bytes of the public key (NOT the ASCII hex), for whatever
# scheme is active (Ed25519 = 32 bytes, ML-DSA = 1.3–2.6 KB). `bytes.fromhex` fails closed on
# invalid hex. The legacy pin (SHA-256 of hex) is used ONLY to migrate old installs.
# (#183) Validar el formato de la clave pública ANTES de calcular el pin: evita el pin silencioso
# sobre cadena vacía (sha256("")) y la aceptación de claves malformadas o de longitud incorrecta.
PIN_RAW="$(
  HCMA_SIGNATURE_SCHEME="${HCMA_SIGNATURE_SCHEME}" python3 - "${PUB}" <<'PY'
import sys, os, hashlib, re
scheme = os.environ.get("HCMA_SIGNATURE_SCHEME", "mldsa44")
expected = {"ed25519": 32, "mldsa44": 1312, "mldsa65": 1952, "mldsa87": 2592}.get(scheme)
def fail(msg):
    print(msg, file=sys.stderr); sys.exit(1)
if expected is None:
    fail("ERROR: unknown signature scheme: %r" % scheme)
with open(sys.argv[1]) as f:
    raw = f.read().strip()
if not raw:
    fail("ERROR: public key is empty (would produce a sha256('') pin)")
if not re.fullmatch(r"[0-9a-fA-F]+", raw):
    fail("ERROR: public key is not valid hex")
if len(raw) % 2 != 0:
    fail("ERROR: public key has odd-length hex")
nbytes = len(raw) // 2
if nbytes != expected:
    fail("ERROR: public key length %d bytes != expected %d (%s)" % (nbytes, expected, scheme))
print(hashlib.sha256(bytes.fromhex(raw)).hexdigest())
PY
)" || { echo "ERROR: invalid public key in ${PUB}" >&2; exit 1; }
PIN_LEGACY="$(tr -d '\n' < "${PUB}" | sha256sum | cut -d' ' -f1)"
install -d -m 0755 /etc/hcma
if [ -f "${PIN_FILE}" ]; then
  ACTUAL="$(tr -d '[:space:]' < "${PIN_FILE}")"
  if [ "${ACTUAL}" = "${PIN_RAW}" ]; then
    :
  elif [ "${ACTUAL}" = "${PIN_LEGACY}" ]; then
    echo "  migrating legacy pin (SHA-256 of hex) -> canonical pin (SHA-256 of binary)"
  elif [ "${KEY_REGENERATED}" = "1" ]; then
    echo "  updating pin: key regenerated (scheme ${HCMA_SIGNATURE_SCHEME})"
  else
    echo "ERROR: the installed pin does NOT match the current public key (was the trust anchor replaced?). Review manually." >&2
    exit 1
  fi
fi
if [ -f "${PIN_FILE}" ] && [ "$(tr -d '[:space:]' < "${PIN_FILE}")" = "${PIN_RAW}" ]; then
  :
else
  TMP="$(mktemp /etc/hcma/.publica.pin.XXXXXX)"
  printf '%s\n' "${PIN_RAW}" > "${TMP}"
  chown root:root "${TMP}"
  chmod 0644 "${TMP}"
  mv -f "${TMP}" "${PIN_FILE}"
fi
echo "  pin set: ${PIN_RAW}"

paso "[3/6] Deployment + execution ledgers + audit group (read-only)" "[3/6] Despliegue + ledgers de ejecución + grupo de auditoría (solo lectura)"
# The deployers below print the dashboard access info when run standalone. Here they are nested,
# so we suppress them and print the access info ONCE at the end. If a parent (hcma-install.sh)
# already suppressed it, we stay quiet too (it prints its own full ACCESS block).
_ACCESS_PARENT_SUPPRESSED="${HCMA_ACCESS_SUPPRESS:-}"
export HCMA_ACCESS_SUPPRESS=1
sh "${SCRIPTS}/deploy_monitor_lib.sh"
sh "${SCRIPTS}/deploy_proxy_lib.sh"
# hcma-audit group (gid 1002): read-only for the dashboard user. The agent (101) is NOT a member.
# It can only READ the ledgers (append-only); writing remains restricted to the owner UID.
if getent group hcma-audit >/dev/null 2>&1; then
  echo "  ok: hcma-audit group already exists"
else
  groupadd --system --gid 1002 hcma-audit
  echo "  created: hcma-audit group (gid 1002)"
fi
usermod -a -G hcma-audit "$DASH_USER" 2>/dev/null || echo "  WARNING: could not add $DASH_USER to hcma-audit"
# (issue #220) hcma-gov: grupo de ESCRITURA de gobernanza (gobernanza.sock 0660 + SO_PEERCRED),
# SEPARADO de hcma-audit (solo lectura). Un lector de auditoría no debe poder gobernar.
if getent group hcma-gov >/dev/null 2>&1; then
  echo "  ok: hcma-gov group already exists"
else
  groupadd --system hcma-gov
  echo "  created: hcma-gov group"
fi
usermod -a -G hcma-gov "$DASH_USER" 2>/dev/null || echo "  WARNING: could not add $DASH_USER to hcma-gov"
# (trampa clásica de Linux) el monitor es quien hace `os.chown(sock, -1, gid_hcma-gov)`; para que
# ese chown de GRUPO no falle con PermissionError (y degrade el socket a 0600), el monitor debe ser
# MIEMBRO de hcma-gov. Se agrega acá (además de SupplementaryGroups en la unidad) como cinturón+tiros.
usermod -a -G hcma-gov hcma-monitor 2>/dev/null || echo "  WARNING: could not add hcma-monitor to hcma-gov"
# Proxy execution ledger: writes ONLY by hcma-proxy (997); readable by the audit group.
# The proxy creates the file with mode 0644 (umask), so the group can already read it.
install -d -m 0750 -o hcma-proxy -g hcma-audit /var/lib/hcma-proxy/ledger
# Monitor runtime state on a clean installation: without store/, the epoch counter
# and nonces.log, the monitor cannot start. The CUTOVER ceremony (signed checkpoint +
# actual store cutover) remains manual; this only leaves a minimal
# bootable state and is idempotent (does not overwrite existing state).
# (#228) setgid 2750: los nuevos -wal/-shm nacen bajo el grupo hcma-audit (visibilidad de auditoría).
install -d -m 2750 -o hcma-monitor -g hcma-audit /var/lib/hcma-monitor/store
# (#183) escritura ATÓMICA del epoch (mktemp en el mismo filesystem + chown/chmod + mv), en vez
# de `install /dev/stdin` (no atómico: podía dejar un archivo truncado ante interrupción).
if [ ! -f /var/lib/hcma-monitor/epoca ]; then
  TMP_EPOCA="$(mktemp /var/lib/hcma-monitor/.epoca.XXXXXX)"
  printf '0\n' > "${TMP_EPOCA}"
  chown hcma-monitor:hcma-monitor "${TMP_EPOCA}"
  chmod 0640 "${TMP_EPOCA}"
  mv -f "${TMP_EPOCA}" /var/lib/hcma-monitor/epoca
fi
[ -f /var/lib/hcma-monitor/nonces.log ] || install -m 0640 -o hcma-monitor -g hcma-audit /dev/null /var/lib/hcma-monitor/nonces.log
# nonces.log (authorizations) lives in the monitor home: grant traverse+read ONLY to the
# audit group. The store (memoria.db 0600) and lib/ (0600) remain inaccessible to the group.
chmod 0710 /var/lib/hcma-monitor
chgrp hcma-audit /var/lib/hcma-monitor
if [ -f /var/lib/hcma-monitor/nonces.log ]; then
  chmod 0640 /var/lib/hcma-monitor/nonces.log
  chgrp hcma-audit /var/lib/hcma-monitor/nonces.log
fi
echo "  hcma-audit group configured (ledger read access, restricted writes)"

# (checklist §4) clave HMAC del denylist de re-aprendizaje. Fuera del store (un rollback no la
# revierte) y ESTABLE entre procesos. Idempotente: solo se genera si falta (no rota la clave de un
# deploy previo). Sin esta clave y CON tombstones, el monitor falla cerrado al abrir el store.
install -d -m 0755 -o root -g root /etc/hcma
if [ ! -f /etc/hcma/denylist.key ]; then
  # umask 077: el archivo nace 0600 (sin la ventana 0644 previa al chmod; hallazgo auditoría).
  (umask 077 && python3 -c 'import secrets; print(secrets.token_hex(32))' > /etc/hcma/denylist.key)
  chown hcma-monitor:hcma-monitor /etc/hcma/denylist.key
  chmod 0600 /etc/hcma/denylist.key
  t "  denylist key generated: /etc/hcma/denylist.key (0600 hcma-monitor)" "  denylist key generada: /etc/hcma/denylist.key (0600 hcma-monitor)"
else
  t "  ok: denylist key already exists (/etc/hcma/denylist.key)" "  ok: denylist key ya existe (/etc/hcma/denylist.key)"
fi
# Drop-in del monitor: lee la clave vía HCMA_DENYLIST_KEY_FILE. Vive en un drop-in (no en el
# .service) para sobrevivir a reinstalls que reescriben hcma-monitor.service.
install -d -m 0755 /etc/systemd/system/hcma-monitor.service.d
printf '[Service]\nEnvironment=HCMA_DENYLIST_KEY_FILE=/etc/hcma/denylist.key\n' \
  > /etc/systemd/system/hcma-monitor.service.d/denylist.conf
t "  monitor reads denylist.key (drop-in denylist.conf)" "  monitor lee denylist.key (drop-in denylist.conf)"

paso "[4/6] systemd units" "[4/6] Unidades systemd"
# Choose a free dashboard port (default 8787; use the next port if occupied).
DASH_PORT="${HCMA_DASH_PORT:-8787}"
while ss -ltn 2>/dev/null | awk '{print $4}' | grep -qE ":${DASH_PORT}$"; do
  echo "  port ${DASH_PORT} is occupied; trying the next port..."
  DASH_PORT=$((DASH_PORT + 1))
done
install -d -m 0755 /etc/hcma
# (#228) NO sobrescribir dash.env completo (borraba HCMA_DASH_HOST y HCMA_LLM_EGRESS_MODE en
# re-deploys idempotentes). Solo fijar/actualizar HCMA_DASH_PORT, preservando el resto.
DASH_ENV="/etc/hcma/dash.env"
if [ -f "${DASH_ENV}" ] && grep -q '^HCMA_DASH_PORT=' "${DASH_ENV}"; then
  sed -i "s/^HCMA_DASH_PORT=.*/HCMA_DASH_PORT=${DASH_PORT}/" "${DASH_ENV}"
else
  printf 'HCMA_DASH_PORT=%s\n' "${DASH_PORT}" >> "${DASH_ENV}"
fi
chmod 0644 "${DASH_ENV}"
echo "  dashboard will use port ${DASH_PORT}"
install -m 0644 "${SCRIPTS}/hcma-monitor.service"  /etc/systemd/system/hcma-monitor.service
install -m 0644 "${SCRIPTS}/hcma-proxy.service"    /etc/systemd/system/hcma-proxy.service
instalar_servicio "${REPO}/architecture/dashboard/hcma-dashboard.service" \
  /etc/systemd/system/hcma-dashboard.service
# (#192) el signer de votos de validadores corre FUERA del dashboard (UID hcma-signer). Instala su
# unidad y migra la master key de las privadas de validadores desde el home del dashboard al del
# signer (idempotente: no regenera la key, solo la reubica si el signer aún no la tiene).
instalar_servicio "${SCRIPTS}/hcma-signer.service" \
  /etc/systemd/system/hcma-signer.service
SIGNER_VKEY="${SIGNER_HOME}/hcma_validators.key"
if [ ! -f "${SIGNER_VKEY}" ]; then
  DASH_HOME_DIR="$(getent passwd "${DASH_USER}" 2>/dev/null | cut -d: -f6)"
  OLD_VKEY="${DASH_HOME_DIR}/.keys/hcma_validators.key"
  if [ -f "${OLD_VKEY}" ]; then
    install -m 0600 -o hcma-signer -g hcma-signer "${OLD_VKEY}" "${SIGNER_VKEY}"
    echo "  master key migrada: ${OLD_VKEY} -> ${SIGNER_VKEY}"
  fi
fi
chown hcma-signer:hcma-signer "${SIGNER_HOME}" 2>/dev/null || true
# (#228) el estado mutable del dashboard (telemetry.db, auth.db, certs, llm_config.json) vive en
# /var/lib/hcma-dashboard/ (propiedad del dashboard). El CÓDIGO en el repo queda con su dueño
# original (root/operador, NO el dashboard): el proceso web no puede modificar su propio código.
install -d -m 0750 -o "$DASH_USER" -g "$DASH_USER" /var/lib/hcma-dashboard
systemctl daemon-reload
systemctl enable hcma-monitor.service hcma-proxy.service hcma-dashboard.service hcma-signer.service
echo "  units enabled (monitor, proxy, dashboard, signer)"

# Root helper (closed allowlist) + dashboard sudoers generated from the chosen DASH_USER
# (no hardcoded author user). `visudo -c` validates the whole config fail-closed before leaving
# the file in place.
install -m 0755 -o root -g root "${REPO}/architecture/deploy/hcma-ctl" /usr/local/sbin/hcma-ctl
sed -e "s|__HCMA_DASH_USER__|${DASH_USER}|g" \
  "${REPO}/architecture/deploy/sudoers.hcma-dashboard" > /etc/sudoers.d/hcma-dashboard
chmod 0440 /etc/sudoers.d/hcma-dashboard
# H4 (#129): sudoers del MONITOR — el único camino para detener servicios de detección tras quórum.
# `hcma-monitor` es un usuario de SISTEMA (creado más arriba), no se elige: no lleva placeholder.
install -m 0440 -o root -g root "${REPO}/architecture/deploy/sudoers.hcma-monitor" /etc/sudoers.d/hcma-monitor
if ! visudo -c >/dev/null 2>&1; then
  rm -f /etc/sudoers.d/hcma-dashboard /etc/sudoers.d/hcma-monitor
  te "ERROR: invalid sudoers; review sudoers.hcma-dashboard / sudoers.hcma-monitor (not installed)" "ERROR: sudoers inválido; revisá sudoers.hcma-dashboard / sudoers.hcma-monitor (no se instaló)"
  exit 1
fi
t "  sudoers installed: /etc/sudoers.d/hcma-dashboard (user ${DASH_USER}) + /etc/sudoers.d/hcma-monitor" "  sudoers instalado: /etc/sudoers.d/hcma-dashboard (usuario ${DASH_USER}) + /etc/sudoers.d/hcma-monitor"

paso "[5/6] Network egress (nftables default-deny for proxy + local-only UIDs, resolved with id -u)" "[5/6] Egreso de red (nftables default-deny para proxy + UIDs solo-locales, resueltos con id -u)"
# Single root-owned generator + firewall scripts (fail-closed: no writable fallback path).
install -m 0644 -o root -g root "${SCRIPTS}/ip_global_v4.py" /etc/hcma/ip_global_v4.py
install -m 0755 -o root -g root "${SCRIPTS}/firewall_hcma_proxy.sh" /etc/hcma/firewall_hcma_proxy.sh
install -m 0755 -o root -g root "${SCRIPTS}/firewall_local_deny.sh" /etc/hcma/firewall_local_deny.sh
if [ "${HCMA_MODE:-}" = "research" ] || [ "${HCMA_SKIP_EGRESS:-0}" = "1" ]; then
  t "  ⚠️  egress nftables SKIPPED (HCMA_MODE=research / HCMA_SKIP_EGRESS=1): no default-deny egress." "  ⚠️  egress nftables OMITIDO (HCMA_MODE=research / HCMA_SKIP_EGRESS=1): sin default-deny de egreso."
else
  # Pre-deploy gate: validar el ruleset con nft -c ANTES de aplicar (falla temprano ante un error de
  # sintaxis, en vez de arrancar el proxy sin la tercera capa).
  sh "${SCRIPTS}/firewall_hcma_proxy.sh" check
  sh "${SCRIPTS}/firewall_hcma_proxy.sh" apply
  # (issue #29) signer + monitor son SOLO locales (firman/almacenan): default-deny egreso.
  sh "${SCRIPTS}/firewall_local_deny.sh" check
  sh "${SCRIPTS}/firewall_local_deny.sh" apply
fi

paso "[6/6] Frozen manifest + verification" "[6/6] Manifiesto congelado + verificación"
python3 "${SCRIPTS}/system_manifest.py"
# The FULL health check (store, "dashboard responds") runs after
# starting services (hcma-install.sh step 5 / hcma-vm-provision.sh). Here the services have not
# started yet and Firecracker has replaced runsc/gVisor, so it is normal to see
# red checks: they must NOT abort setup.
sh "${REPO}/architecture/setup/hcma-health-check.sh" || t "  (informational check: failures are expected before services start)" "  (chequeo informativo: se esperan fallos antes de arrancar los servicios)"

echo ""
echo "================================================================"
t " Setup complete. If verification reported a failure, review the corresponding step." " Setup completo. Si la verificación reportó un fallo, revisá el paso correspondiente."
t " The state CUTOVER ceremony (checkpoint + store to monitor) is manual: see README.md." " La ceremonia de CUTOVER de estado (checkpoint + store al monitor) es manual: ver README.md."
echo "================================================================"
if [ -z "${_ACCESS_PARENT_SUPPRESSED}" ]; then
  sh "${SCRIPTS}/dashboard_access.sh"
fi
