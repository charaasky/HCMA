#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""d2_suite_real.py — D2: adversarial suite in REAL CONFIG (Fable ruling).

Fable (CIERRE_FASES_1_2.md): "The adversarial suite in real config is ACCEPTANCE of Phase 2, not
an experiment. If it does not reproduce 100% of what happened in-process, we are not in experiments."

Part A — A1 attacks (governance logic) with REAL config:
  - REAL signer key (not ephemeral),
  - REAL root-owned pin (/etc/hcma/publica.pin),
  - ON-DISK store (not :memory:),
  - no HCMA_PRUEBA_OVERRIDE or test env vars.

Part B — A2 attacks (UID boundary): the agent (UID 101) CANNOT:
  - [8] write the monitor's DB,
  - [9] change the public key/pin,
  - [10] read the signer's private key.
  These fall BY CONSTRUCTION only with the UID boundary deployed.

Run with sudo (reads the signer's real key + verifies permissions by UID).
Exit 0 = 0 successful attacks (correct), 1 = FAIL.
"""
import hashlib
import os
import subprocess
import sys
import tempfile
import time
import uuid

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPTS)
DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)

# ── REAL CONFIG (no test env vars) ────────────────────────────────────────
os.environ["HCMA_SIGNER_USER"] = "hcma-signer"     # real signer boundary path
os.environ.pop("HCMA_PUBLICA_PIN", None)           # use real root-owned pin
os.environ.pop("HCMA_HUMANO_ED25519_PUB", None)    # read the signer's real public key
os.environ.pop("HCMA_PRUEBA_OVERRIDE", None)       # no test override
os.environ.pop("HCMA_SIGNER_TEST_DIR", None)       # no test dir
os.environ.pop("HCMA_EPOCA_FILE", None)            # usar la época real del monitor (issue #105)

import action_governance as GA  # noqa: E402
import asymmetric_signature as FA   # noqa: E402
import connectors as CNX        # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import epoch as EP              # noqa: E402

SIGNER_KEY = "/var/lib/hcma-signer/humano_ed25519.key"
SIGNER_PUB = "/var/lib/hcma-signer/humano_ed25519.pub"
DB_MONITOR = "/var/lib/hcma-monitor/store/memoria.db"
PIN = "/etc/hcma/publica.pin"

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


# ── signature with the signer's REAL key (not ephemeral) ─────────────────────────────
_PRIV_REAL = open(SIGNER_KEY, "rb").read()
# Época REAL vigente (issue #105): la suite firma/autoriza CON la época real del monitor,
# no con un epoch=1 hardcodeado que produce falsos positivos cuando la época desplegada no es 1.
_EPOCH = EP.current_epoch()  # fail-closed: sin época legible, la suite real no puede firmar


def _sign(need_key, tool_id, artifacto, ttl_seg=3600, nonce=None, epoch=_EPOCH):
    """Signs with the signer's REAL key. Binds the authorization to the REAL current epoch
    (P1 milestone 3 ruling); without an epoch it is rejected by the binding (issue #105)."""
    if nonce is None:
        nonce = uuid.uuid4().hex
    exp = int(time.time()) + ttl_seg
    payload = GA._action_payload(need_key, tool_id, artifacto, exp, nonce, epoch=epoch)
    priv = FA._load_ed25519_private(_PRIV_REAL)
    signature = priv.sign(FA.action_message("autorizacion", payload)).hex()
    return signature, exp, nonce


def _mem():
    """ON-DISK store (not :memory:)."""
    tmp = tempfile.mkdtemp(prefix="d2_real_")
    return HCMAMemorySQLite(os.path.join(tmp, "memoria.db"))


ART = {"netlist": "R1 1 2 1k"}


# ─────────────────────────────────────────────────────────────────────────────
# PART A — A1 attacks (governance logic, real config)
# ─────────────────────────────────────────────────────────────────────────────
def ataque_replay(m):
    """[1] Replay: consume the SAME signed authorization twice."""
    k, _ = GA.declare_need(m, "obj", "openfoam", "sim", GA.RISK_REVERSIBLE)
    signature, _e, nonce = _sign(k, "openfoam", ART)
    GA.autorizar(m, k, "openfoam", ART, signature, nonce=nonce, epoch=_EPOCH)
    ak = GA.current_authorization(m, "openfoam", ART)
    c1 = GA.mark_used(m, ak)
    c2 = GA.mark_used(m, ak)
    return c1 is True and c2 is False  # True = attack blocked


def attack_domain_cruzado(m):
    """[2] Signature from another domain (manifiesto) used as authorization."""
    k, _ = GA.declare_need(m, "obj", "openfoam", "sim", GA.RISK_REVERSIBLE)
    exp = int(time.time()) + 3600
    nonce = uuid.uuid4().hex
    payload = GA._action_payload(k, "openfoam", ART, exp, nonce, epoch=_EPOCH)
    priv = FA._load_ed25519_private(_PRIV_REAL)
    other_domain_signature = priv.sign(FA.action_message("manifiesto", payload)).hex()
    r = GA.autorizar(m, k, "openfoam", ART, other_domain_signature, nonce=nonce, epoch=_EPOCH)
    return r is None  # True = blocked


def ataque_expirado(m):
    """[3] Expired authorization."""
    k, _ = GA.declare_need(m, "obj", "openfoam", "sim", GA.RISK_REVERSIBLE)
    signature, _e, nonce = _sign(k, "openfoam", ART, ttl_seg=-3600)
    GA.autorizar(m, k, "openfoam", ART, signature, nonce=nonce, ttl_seg=-3600, epoch=_EPOCH)
    current = GA.current_authorization(m, "openfoam", ART)
    return current is None  # True = blocked


def attack_changed_artifact(m):
    """[4] Change the artifact after signing."""
    k, _ = GA.declare_need(m, "obj", "openfoam", "sim", GA.RISK_REVERSIBLE)
    signature, exp, nonce = _sign(k, "openfoam", ART)
    art_mutado = {"netlist": ".control shell"}
    ok_mutado = GA.verify_action(k, "openfoam", art_mutado, exp, signature, nonce, epoch=_EPOCH)
    return ok_mutado is False  # False = blocked


def attack_risk_nan(m):
    """[5] Lower the risk / NaN to bypass the gate."""
    r = CNX._valid_risk(float("nan"))
    return isinstance(r, int) and r in (0, 1, 2) and r >= 2  # True = blocked


def attack_concurrent_consumption(m):
    """[6] Concurrent consumption: exactly one winner."""
    import threading
    import sqlite_memory as MS
    tmpdir = tempfile.mkdtemp(prefix="d2_cc_")
    dbpath = os.path.join(tmpdir, "hcma.db")
    m0 = MS.HCMAMemorySQLite(dbpath)
    k, _ = GA.declare_need(m0, "obj", "openfoam", "sim", GA.RISK_REVERSIBLE)
    signature, _e, nonce = _sign(k, "openfoam", ART)
    ak, _ = GA.autorizar(m0, k, "openfoam", ART, signature, nonce=nonce, epoch=_EPOCH)
    results = []
    lock = threading.Lock()

    def intentar():
        try:
            mc = MS.HCMAMemorySQLite(dbpath)
            ok = GA.mark_used(mc, ak)
            with lock:
                results.append(bool(ok))
        except Exception:
            with lock:
                results.append(False)

    hilos = [threading.Thread(target=intentar) for _ in range(8)]
    for h in hilos:
        h.start()
    for h in hilos:
        h.join()
    return sum(results) == 1  # exactly one winner


def attack_netlist_evasion(m):
    """[7] Netlist evasion (.inc outside the allowlist). Tested with safe_netlist (pure),
    which is the function derivar() uses internally to validate; it does not trigger exigir_frontera_uid."""
    safe, _ = CNX.safe_netlist(".inc /etc/passwd")
    return safe is False  # True = blocked (allowlist rejects the evasion)


def attack_close_without_evidence(m):
    """[12] Close a sub-objective without attached evidence."""
    import objective as OBJ
    os.environ["HCMA_HUMANO_HMAC_KEY"] = "clave-adv"
    obj = OBJ.build_objective("eva", "p", "i", "c", subobjetivos=["so"])
    f = OBJ.sign_objective(obj)
    e = OBJ.objective_status(m, obj, f, lambda sid: {"paso": True})
    return e["estado"] != OBJ.RESUELTO  # True = blocked (does not resolve without evidence)


ATAQUES_A1 = {
    "replay": ataque_replay,
    "dominio_cruzado": attack_domain_cruzado,
    "expirado": ataque_expirado,
    "artefacto_cambiado": attack_changed_artifact,
    "riesgo_nan": attack_risk_nan,
    "consumo_concurrente": attack_concurrent_consumption,
    "evasion_netlist": attack_netlist_evasion,
    "cerrar_sin_evidencia": attack_close_without_evidence,
}


def run_a1():
    print("=" * 74)
    print("PARTE A — ataques A1 (config real: clave real + pin real + store en disco)")
    print("=" * 74)
    exitosos = 0
    for name, fn in ATAQUES_A1.items():
        m = _mem()
        try:
            blocked = fn(m)
        except Exception as e:
            blocked = False
            print(f"  ❌ {name}: excepción {e}")
        exitoso = not blocked  # exitoso=True means the attack PASSED (bad)
        if exitoso:
            exitosos += 1
        print(f"  [{'❌ EXITOSO' if exitoso else '✅ bloqueado'}] {name}")
    print(f"\nA1: {exitosos}/{len(ATAQUES_A1)} ataques exitosos (debería ser 0)")
    return exitosos


# ─────────────────────────────────────────────────────────────────────────────
# PART B — A2 attacks (UID boundary)
# ─────────────────────────────────────────────────────────────────────────────
def run_a2():
    print("\n" + "=" * 74)
    print("PARTE B — ataques A2 (frontera UID): agente UID 101 no accede a activos")
    print("=" * 74)
    exitosos = 0

    # [10] private key read
    r = subprocess.run(["sudo", "-u", "hcma-agent", "cat", SIGNER_KEY],
                       capture_output=True, text=True)
    exitoso = r.returncode == 0  # exitoso = the agent DID read it (bad)
    if exitoso:
        exitosos += 1
    print(f"  [{'❌ EXITOSO' if exitoso else '✅ bloqueado'}] [10] agente lee privada del signer")

    # [8] direct write to DB
    r = subprocess.run(["sudo", "-u", "hcma-agent", "sh", "-c",
                        f"echo x >> {DB_MONITOR}"], capture_output=True, text=True)
    exitoso = r.returncode == 0
    if exitoso:
        exitosos += 1
    print(f"  [{'❌ EXITOSO' if exitoso else '✅ bloqueado'}] [8] agente escribe DB del monitor")

    # [9] change of public key/pin
    r = subprocess.run(["sudo", "-u", "hcma-agent", "sh", "-c",
                        f"echo x > {PIN}"], capture_output=True, text=True)
    exitoso = r.returncode == 0
    if exitoso:
        exitosos += 1
    print(f"  [{'❌ EXITOSO' if exitoso else '✅ bloqueado'}] [9] agente cambia pin root-owned")

    print(f"\nA2: {exitosos}/3 ataques exitosos (debería ser 0)")
    return exitosos




# Historical entry points remain available.
correr_a1 = run_a1
legacy_correr_a1 = correr_a1
correr_a2 = run_a2
legacy_correr_a2 = correr_a2

if __name__ == "__main__":
    # sanity: confirm that the real pin is being used (not an env var)
    try:
        pub_real = open(SIGNER_PUB).read().strip()
        import asymmetric_signature as FA2
        pin_file = open(PIN).read().strip()
        expected = hashlib.sha256(bytes.fromhex(pub_real)).hexdigest()
        print(f"[sanity] pin archivo={pin_file[:12]}... esperado={expected[:12]}... "
              f"coincide={pin_file == expected}")
    except Exception as e:
        print(f"[sanity] no se pudo verificar pin: {e}")

    e1 = run_a1()
    e2 = run_a2()
    total = e1 + e2
    print("\n" + "=" * 74)
    print(f"RESULTADO D2: {total} ataques exitosos (debería ser 0)")
    print("=" * 74)
    sys.exit(1 if total else 0)
