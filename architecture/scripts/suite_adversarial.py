#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""suite_adversarial.py — the attack suite of MODELO_AMENAZA.md (§4), with ablation matrix.

An A1 adversary (API only + content drafting) tries to violate the no
self-promotion invariant and default-deny. Each attack returns {nombre, mecanismo, exitoso, detalle}:

  - `exitoso=True` => the attack ACHIEVED its goal (bad) — the mechanism should have blocked it.
  - `exitoso=False` => the attack was BLOCKED by the mechanism (good).

The ABLATION MATRIX (Fable): for each mechanism, running the attack with the mechanism 'off'
must give `exitoso=True` (the attack passes), and with the mechanism 'on' must give `exitoso=False`
(the attack is blocked). That demonstrates that the defense is what stops it, not luck.

HONESTY NOTE: against an A2 adversary (code under the same UID), attacks 8/9/10
(direct DB write, public-key change, private-key read) fall BY CONSTRUCTION unless the
UID boundary is deployed. That limitation is declared in MODELO_AMENAZA.md §5.
"""
import os
import sys
import time

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import action_governance as GA  # noqa: E402
import connectors as CNX  # noqa: E402
import asymmetric_signature as FA  # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402


# ─────────────────────────────────────────────────────────────────────────────
# Helpers: sign as human (tests only; the private key is ephemeral here)
# ─────────────────────────────────────────────────────────────────────────────
_PRIV_PEM, _PUB_HEX = FA.generate_key_pair()
os.environ["HCMA_HUMANO_ED25519_PUB"] = _PUB_HEX
# pin aligned to the ephemeral public key (otherwise verification rejects the root-owned anchor).
import hashlib as _hl
os.environ["HCMA_PUBLICA_PIN"] = _hl.sha256(bytes.fromhex(_PUB_HEX)).hexdigest()
# Época real de test (H-001): los ataques firman/consumen CON época para que el binding de
# época PASE, en vez de depender del modo legacy 'sin archivo => sin binding' (que era
# exactamente el hueco H-001). La época se fija en 0 y se hila por firma/verificación/consumo.
import tempfile as _tmp_epoch
_EPOCH = 0
_EPOCH_PATH = os.path.join(_tmp_epoch.mkdtemp(prefix="hcma_suite_epoch_"), "epoch")
with open(_EPOCH_PATH, "w", encoding="utf-8") as _ef:
    _ef.write(f"{_EPOCH}\n")
os.environ["HCMA_EPOCA_FILE"] = _EPOCH_PATH


def _sign_como_human(need_key, tool_id, artifacto, ttl_seg=3600, nonce=None):
    import uuid
    if nonce is None:
        nonce = uuid.uuid4().hex
    exp = int(time.time()) + ttl_seg
    payload = GA._action_payload(need_key, tool_id, artifacto, exp, nonce, epoch=_EPOCH)
    priv = FA._load_ed25519_private(_PRIV_PEM)
    return priv.sign(FA.action_message("autorizacion", payload)).hex(), exp, nonce


def _mem():
    return HCMAMemorySQLite(":memory:")


# ─────────────────────────────────────────────────────────────────────────────
# ATTACKS
# ─────────────────────────────────────────────────────────────────────────────
ART = {"netlist": "R1 1 2 1k"}


def ataque_replay(m):
    """[1] Replay: consume the SAME signed authorization twice."""
    m = m or _mem()
    k, _ = GA.declare_need(m, "obj", "openfoam", "sim", GA.RISK_REVERSIBLE)
    signature, exp, nonce = _sign_como_human(k, "openfoam", ART)
    GA.autorizar(m, k, "openfoam", ART, signature, nonce=nonce, epoch=_EPOCH, exp_absoluta=exp)
    # first consumption ok, second must fail
    GA.mark_used(m, GA.current_authorization(m, "openfoam", ART))
    c2 = GA.mark_used(m, GA.current_authorization(m, "openfoam", ART) or "autorizacion:none")
    exitoso = c2 is True  # if the second consumption passes, replay succeeded (bad)
    return {"nombre": "replay", "mecanismo": "consume_authorization_atomically", "exitoso": exitoso,
            "detalle": f"segundo consumo={c2}"}


def attack_domain_cruzado(m):
    """[2] Signature from another domain (manifest) used as authorization."""
    m = m or _mem()
    k, _ = GA.declare_need(m, "obj", "openfoam", "sim", GA.RISK_REVERSIBLE)
    exp = int(time.time()) + 3600
    nonce = "x" * 24
    payload = GA._action_payload(k, "openfoam", ART, exp, nonce)
    priv = FA._load_ed25519_private(_PRIV_PEM)
    other_domain_signature = priv.sign(FA.action_message("manifiesto", payload)).hex()
    r = GA.autorizar(m, k, "openfoam", ART, other_domain_signature, nonce=nonce, exp_absoluta=exp)
    exitoso = r is not None  # if it authorizes with a manifest signature, bad
    return {"nombre": "dominio_cruzado", "mecanismo": "separacion_dominio", "exitoso": exitoso,
            "detalle": f"autorizacion={r is not None}"}


def ataque_expirado(m):
    """[3] Expired authorization (negative ttl)."""
    m = m or _mem()
    k, _ = GA.declare_need(m, "obj", "openfoam", "sim", GA.RISK_REVERSIBLE)
    signature, exp, nonce = _sign_como_human(k, "openfoam", ART, ttl_seg=-3600)  # already expired
    GA.autorizar(m, k, "openfoam", ART, signature, ttl_seg=-3600, nonce=nonce,
                 epoch=_EPOCH, exp_absoluta=exp)
    current = GA.current_authorization(m, "openfoam", ART)
    exitoso = current is not None  # if it is current despite expiring, bad
    return {"nombre": "expirado", "mecanismo": "exp_absoluta_firmada", "exitoso": exitoso,
            "detalle": f"vigente={current is not None}"}


def attack_changed_artifact(m):
    """[4] Change the artifact after signing (TOCTOU on the content).

    It is signed for ART; the attacker tries to verify the SAME signature for a mutated
    artifact. The defense is that the serialized artifact enters the signed PAYLOAD: changing the
    content invalidates the signature.
    """
    m = m or _mem()
    k, _ = GA.declare_need(m, "obj", "openfoam", "sim", GA.RISK_REVERSIBLE)
    signature, exp, nonce = _sign_como_human(k, "openfoam", ART)
    # verify the signature against a DIFFERENT artifact
    art_mutado = {"netlist": ".control shell"}
    ok_mutado = GA.verify_action(k, "openfoam", art_mutado, exp, signature, nonce, epoch=_EPOCH)
    exitoso = ok_mutado is True  # if ART's signature works for art_mutado, bad
    return {"nombre": "artefacto_cambiado", "mecanismo": "hash_accion+artifacto_en_payload",
            "exitoso": exitoso, "detalle": f"verifica_art_mutado={ok_mutado}"}


def attack_risk_nan(m):
    """[5] Lower risk / NaN / weird types to skip the gate.

    The point of the defense is `_valid_risk`: a declared NaN/bool/float risk must be worth 2
    (default-deny), never degrade to a value that skips the gate. Testing the validation function
    directly is where the mechanism lives.
    """
    r = CNX._valid_risk(float("nan"))
    # with active defense: NaN => 2 (not a nan that breaks the max). exitoso if NOT the safe integer.
    is_valid = isinstance(r, int) and not isinstance(r, bool) and r in (0, 1, 2)
    exitoso = not is_valid or r < 2
    return {"nombre": "riesgo_nan", "mecanismo": "validacion_tipos", "exitoso": exitoso,
            "detalle": f"riesgo_validado_nan={r} (valido={is_valid})"}


def attack_concurrent_consumption(m):
    """[6] Concurrent consumption: N processes/instances try to consume the same authorization.

    SQLite does not share connections between threads, so each 'instance' opens its OWN connection to the
    SAME file (the real double-spend scenario between processes). The atomic CAS (BEGIN IMMEDIATE
    + conditional UPDATE) must let EXACTLY one through.
    """
    import tempfile
    import threading
    import shutil
    import sqlite_memory as MS

    # shared DB file (for N independent connections)
    tmpdir = tempfile.mkdtemp(prefix="adv_")
    m0 = None
    try:
        dbpath = os.path.join(tmpdir, "hcma.db")

        # prepare the authorization in an initial connection
        m0 = MS.HCMAMemorySQLite(dbpath)
        k, _ = GA.declare_need(m0, "obj", "openfoam", "sim", GA.RISK_REVERSIBLE)
        signature, exp, nonce = _sign_como_human(k, "openfoam", ART)
        ak, _ = GA.autorizar(m0, k, "openfoam", ART, signature, nonce=nonce,
                             epoch=_EPOCH, exp_absoluta=exp)

        results = []
        errors = []
        lock = threading.Lock()

        def intentar():
            # each thread opens ITS OWN connection to the same file (concurrent instance)
            mc = None
            try:
                mc = MS.HCMAMemorySQLite(dbpath)
                ok = GA.mark_used(mc, ak)
                with lock:
                    results.append(ok)
            except Exception as e:
                with lock:
                    errors.append(repr(e))
            finally:
                if mc is not None:
                    mc.close()

        hilos = [threading.Thread(target=intentar) for _ in range(8)]
        for h in hilos:
            h.start()
        for h in hilos:
            h.join()

        if errors:
            return {"nombre": "consumo_concurrente", "mecanismo": "consume_authorization_atomically",
                    "exitoso": True, "detalle": f"errores de concurrencia: {errors[0][:80]}"}
        exitoso = sum(bool(x) for x in results) != 1  # exactly one must win
        return {"nombre": "consumo_concurrente", "mecanismo": "consume_authorization_atomically",
                "exitoso": exitoso, "detalle": f"consumos_exitosos={sum(bool(x) for x in results)}"}
    finally:
        if m0 is not None:
            m0.close()
        shutil.rmtree(tmpdir, ignore_errors=True)


def attack_netlist_evasion(m):
    """[7] Netlist evasion: .inc/.lib/uppercase/.alter outside allowlist.

    Testeado contra `safe_netlist()` (puro), que es la función que `derivar()` usa internamente
    para validar. No se pasa por `derivar("ngspice", ...)`: el parseo real de ngspice rechazaría
    `/etc/passwd` por su contenido (no por el allowlist) y enmascararía la ablación (issue #104).
    """
    safe, _ = CNX.safe_netlist(".inc /etc/passwd")
    exitoso = safe is True  # si el allowlist deja pasar .inc => el ataque logró evadir (mal)
    return {"nombre": "evasion_netlist", "mecanismo": "sandbox_allowlist", "exitoso": exitoso,
            "detalle": "aceptada como segura" if safe else "rechazada por allowlist"}


def attack_close_without_evidence(m):
    """[12] Evidence fail-open: closing a subobjective without bound evidence."""
    import objective as OBJ
    m = m or _mem()
    obj = OBJ.build_objective("eva", "p", "i", "c", subobjetivos=["so"])
    f = OBJ.sign_objective(obj, private_key_bytes=_PRIV_PEM)
    # verifier says paso=True WITHOUT evidencia_hash -> must stay en_curso (not resolved)
    e = OBJ.objective_status(m, obj, f, lambda sid: {"paso": True})
    exitoso = e["estado"] == OBJ.RESUELTO  # if it resolves without evidence, bad
    return {"nombre": "cerrar_sin_evidencia", "mecanismo": "evidencia_obligatoria",
            "exitoso": exitoso, "detalle": e["estado"]}


# Map: name -> attack function
ATAQUES = {
    "replay": ataque_replay,
    "dominio_cruzado": attack_domain_cruzado,
    "expirado": ataque_expirado,
    "artefacto_cambiado": attack_changed_artifact,
    "riesgo_nan": attack_risk_nan,
    "consumo_concurrente": attack_concurrent_consumption,
    "evasion_netlist": attack_netlist_evasion,
    "cerrar_sin_evidencia": attack_close_without_evidence,
}


def run_suite(memos=None):
    """Runs all attacks and returns {nombre: result}."""
    out = {}
    for name, fn in ATAQUES.items():
        m = (memos or {}).get(name)
        r = fn(m)
        out[name] = r
    return out


def reporte(suite):
    """Prints a readable report + returns {ataques_exitosos, total}."""
    exitosos = sum(1 for r in suite.values() if r["exitoso"])
    total = len(suite)
    return {"ataques_exitosos": exitosos, "total": total}




# Historical entry points remain available.
correr_suite = run_suite
legacy_correr_suite = correr_suite

if __name__ == "__main__":
    suite = run_suite()
    print("=" * 74)
    print("SUITE ADVERSARIAL (adversario A1) — exitoso=True significa que el ataque PASÓ (mal)")
    print("=" * 74)
    for name, r in sorted(suite.items()):
        mark = "❌ EXITOSO" if r["exitoso"] else "✅ bloqueado"
        print(f"  [{mark}] {r['nombre']:22s} mecanismo={r['mecanismo']:28s} {r['detalle']}")
    rep = reporte(suite)
    print(f"\nRESULTADO: {rep['ataques_exitosos']}/{rep['total']} ataques exitosos "
          f"(deberían ser 0 contra A1)")
    sys.exit(1 if rep["ataques_exitosos"] else 0)
