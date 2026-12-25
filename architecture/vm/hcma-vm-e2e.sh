#!/usr/bin/env bash
# hcma-vm-e2e.sh — checks E2E (A–E) dentro de la VM limpia, tras hcma-install.sh.
#
# Se ejecuta DESDE hcma-vm-provision.sh (no desde hcma-vm-test.sh, que tiene un test literal del
# scp/ssh). Corre como root dentro de la VM. No es la instalación: valida en ejecución real el
# bloque de hardening acumulado (#186 UID hcma-dash, #188 ancla_firmada, #189 ttyS0, #192 signer,
# #190 calculator/chrome, bwrap de skill_lib/calculator, firewall skuid IPv4/IPv6).
#
# ORDEN IMPORTANTE (revisión #187): el check de ancla_firmada degrada a ancla_sin_firma si el store
# recibe escrituras DESPUÉS de firmar el head (seq_total > firma_seq). Por eso:
#   (1) se comprueba el FAIL pre-firma, (2) corren los checks que escriben, (3) se firma el ancla,
#   (4) se re-chequea que pase. No se escribe nada después de firmar.
set -u

REPO="${HCMA_REPO:-/opt/hcma}"
SCRIPTS="$REPO/architecture/scripts"
MON_STORE="/var/lib/hcma-monitor/store/memoria.db"
MON_ANCLA="/var/lib/hcma-monitor/ancla.log"

PASS=0
FAIL=0
ok()   { echo "  ✅ $1"; PASS=$((PASS + 1)); }
bad()  { echo "  ❌ $1${2:+ — $2}"; FAIL=$((FAIL + 1)); }
chk()  { if [ "$1" -eq 0 ]; then ok "$2"; else bad "$2" "${3:-}"; fi; }

# Esperar a que el signer cree su socket (race de arranque tras systemctl start).
_signaler_wait() {
  local i=0
  while [ "$i" -lt 10 ] && [ ! -S /run/hcma-signer/sign.sock ]; do
    sleep 1
    i=$((i + 1))
  done
}
_signaler_wait

echo ""
echo "=== A. identidad / frontera de confianza ==="
id hcma-dash  >/dev/null 2>&1; chk $? "hcma-dash existe"
id hcma-signer >/dev/null 2>&1; chk $? "hcma-signer existe"
id -nG hcma-dash 2>/dev/null | tr ' ' '\n' | grep -qx hcma-audit
chk $? "hcma-dash en grupo hcma-audit"
grep -q "IPAddressDeny=any" /etc/systemd/system/hcma-dashboard.service
chk $? "dashboard IPAddressDeny=any"
grep -q "IPAddressAllow=localhost" /etc/systemd/system/hcma-dashboard.service
chk $? "dashboard IPAddressAllow=localhost"
grep -q "SupplementaryGroups=.*hcma-audit" /etc/systemd/system/hcma-dashboard.service
chk $? "dashboard SupplementaryGroups incluye hcma-audit"
grep -q "^Group=hcma-audit" /etc/systemd/system/hcma-signer.service
chk $? "signer Group=hcma-audit (socket 0660 accesible al dashboard)"
[ -S /run/hcma-signer/sign.sock ]; chk $? "signer socket presente (/run/hcma-signer/sign.sock)"
# el dashboard NO debe descifrar: auth.py no debe importar AESGCM/_decrypt_priv.
grep -q "_decrypt_priv\|AESGCM" "$REPO/architecture/dashboard/auth.py" && \
  bad "auth.py aún descifra (regresión #192)" || ok "auth.py no descifra (firma vía signer)"

echo ""
echo "=== C. contención / aislamiento ==="
command -v bwrap >/dev/null 2>&1; chk $? "bwrap instalado"
grep -q "run_sandboxed" "$SCRIPTS/calculator.py"; chk $? "calculator usa run_sandboxed (bwrap)"
grep -q "run_sandboxed" "$SCRIPTS/skill_lib.py";   chk $? "skill_lib usa run_sandboxed (bwrap)"
grep -q "LogNamespace=hcma-firecracker" /etc/systemd/system/hcma-firecracker.service
chk $? "ttyS0 acotado (LogNamespace=hcma-firecracker)"
if command -v nft >/dev/null 2>&1; then
  nft list table inet hcma_local_deny 2>/dev/null | grep -q 'skuid'
  chk $? "nft skuid presente (loopback-only)"
  nft list table inet hcma_local_deny 2>/dev/null | grep -q 'oifname "lo"'
  chk $? "nft loopback IPv4+IPv6 (oifname lo)"
else
  bad "nft no instalado (regla skuid sin validar)"
fi

echo ""
echo "=== B. ciclo firma → current_authorization → nonce → replay → época ==="
# El ciclo completo (módulos reales: action_governance + epoch + asymmetric_signature). Estos tests
# son in-process con clave efímera + store en memoria: validan la LÓGICA del ciclo. El camino
# "contra el monitor real vía socket de gobernanza" es un refinamiento a iterar en el VM.
cd "$REPO" || exit 1
# require_uid_boundary() falla como root (root lee la privada del signer): correr el ciclo como no-root.
sudo -u ubuntu python3 architecture/scripts/test_epoch_binding.py >/dev/null 2>&1
chk $? "ciclo: época binding + replay + invalidation (test_epoch_binding)"
sudo -u ubuntu python3 architecture/scripts/test_action_governance.py >/dev/null 2>&1
chk $? "ciclo: firma → current_authorization → nonce (test_action_governance)"

echo ""
echo "=== D. ancla_firmada (#188): fail-closed pre-firma, OK post-firma ==="
# (1) PRE-FIRMA: sin ancla firmada, la garantía NO debe ser ancla_firmada (fail-closed #188).
GARANTIA="$(HCMA_ANCLA_PATH="$MON_ANCLA" python3 "$SCRIPTS/hcma_audit.py" /var/lib/hcma-monitor/store/memoria.db --garantia 2>/dev/null || true)"
[ "$GARANTIA" != "ancla_firmada" ]; chk $? "pre-firma: garantía no es ancla_firmada (fail-closed)"
# (3) FIRMA del ancla (sign_anchor.py, NO sign_checkpoint.py — clave distinta, head del ancla.log).
# (2) CANARIO: sembrar un hecho contra el monitor (socket del agente) para que ancla.log tenga head
# que firmar. Best-effort: si el op/canal no está disponible en esta VM, imprime una pista y el
# chequeo de abajo reporta "ancla.log ausente" (a ajustar en la primera corrida).
if [ -S /run/hcma/gobernanza.sock ]; then
  HCMA_SCRIPTS="$SCRIPTS" python3 - <<'PY'
import os, socket, sys
sys.path.insert(0, os.environ["HCMA_SCRIPTS"])
import monitor_ipc as IPC
try:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect("/run/hcma/gobernanza.sock")
    IPC.send_frame(s, {"tipo": "escribir_hecho", "key": "e2e:canario", "value": "ok", "derived_from": {}})
    r = IPC.receive_frame(s)
    s.close()
    print("canario:", "ok" if r.get("ok") else r.get("detalle"))
except Exception as e:
    print("canario FAIL:", e)
PY
else
  bad "governance socket ausente (/run/hcma/gobernanza.sock) — no se pudo sembrar el canario"
fi
# generar-clave es de una sola vez: falla si ya existe (re-run), lo cual es correcto.
python3 "$SCRIPTS/sign_anchor.py" generar-clave >/dev/null 2>&1 || true
if [ -f "$MON_ANCLA" ]; then
  python3 "$SCRIPTS/sign_anchor.py" firmar "$MON_ANCLA" >/dev/null 2>&1
  chk $? "sign_anchor firmar $MON_ANCLA"
  # (4) POST-FIRMA: el ancla DEBE reportar ancla_firmada (no el health-check completo, que tiene
  # otros fallos esperados por los skips de Firecracker/audit-watcher).
  GARANTIA="$(HCMA_ANCLA_PATH="$MON_ANCLA" python3 "$SCRIPTS/hcma_audit.py" /var/lib/hcma-monitor/store/memoria.db --garantia 2>/dev/null || true)"
  [ "$GARANTIA" = "ancla_firmada" ]; chk $? "post-firma: ancla_firmada (sign_anchor ok)"
else
  bad "ancla.log ausente (no hay head que firmar: escribir un hecho por el monitor primero)"
fi

echo ""
echo "=== E. negativos / fail-closed ==="
# Egreso bloqueado: un curl directo desde el UID del dashboard debe fallar.
if su -s /bin/sh hcma-dash -c 'curl -sS --max-time 3 https://example.com/ >/dev/null 2>&1'; then
  bad "curl directo desde hcma-dash NO falló (egreso no bloqueado)"
else
  ok "curl directo desde hcma-dash falla (egreso bloqueado)"
fi
# Signer caído => sign_vote fail-closed (no firma, no cuelga): lo verifica el unit test; acá
# comprobamos que el servicio responde al ciclo stop/start sin dejar el socket en mal estado.
systemctl stop hcma-signer.service 2>/dev/null || true
[ ! -S /run/hcma-signer/sign.sock ]; chk $? "signer stop: socket desaparece"
systemctl start hcma-signer.service 2>/dev/null || true
_signaler_wait
[ -S /run/hcma-signer/sign.sock ]; chk $? "signer start: socket reaparece"

echo ""
echo "=================================================================="
echo " E2E RESULTADO: $PASS PASS / $FAIL FAIL"
echo "=================================================================="
[ "$FAIL" -eq 0 ]
