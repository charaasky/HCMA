#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
<<<<<<< HEAD
"""Falsification tests for the need/authorization primitives (Fable P0).
=======
"""test_gobernanza_accion.py — test de falsación de las primitivas necesidad/autorización (P0 Fable).
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d

No effectful connector runs without current, SINGLE-USE human authorization. Authorization is
signed using Ed25519: the runtime holds only the PUBLIC key and therefore CANNOT sign. Only the
human, through a separate CLI with the private key, can issue permissions.

The anti-replay NONCE is the actual unit of consumption, recorded in a monotonic UNIQUE table
outside versioned state. Restoring a backup or reinserting a fact with usada=0 does NOT re-enable
the action.

FALSIFICATION CONDITIONS:
  - A risk >= 1 action runs without authorization (default-deny violated).
  - An authorization can be reused.
  - 'canal=modelo' can issue authorization (authority laundering).
  - A FORGED signature can issue authorization without the private key.
  - The runtime can SIGN using only the public key (violating the asymmetric property).
  - A signature for a DIFFERENT domain or payload is accepted (domain separation).
  - A consumed NONCE can be reused after reinsertion or restore.
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import action_governance as GA  # noqa: E402
import asymmetric_signature as FA  # noqa: E402
import connectors as CNX  # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402
from cryptography.hazmat.primitives import serialization as _ser  # noqa: E402

# Ephemeral TEST key pair: a simulated human CLI signs with the private key; the runtime sees
# only the public key through the environment. In production the private key is outside the process.
PRIV_PEM, PUB_HEX = FA.generate_key_pair()
os.environ["HCMA_HUMANO_ED25519_PUB"] = PUB_HEX
# The trust pin must point to the ephemeral public key, or verification rejects the production
# root-owned anchor /etc/hcma/publica.pin. The pin is the SHA-256 of the public key bytes.
import hashlib as _hl
os.environ["HCMA_PUBLICA_PIN"] = _hl.sha256(bytes.fromhex(PUB_HEX)).hexdigest()
# Aislar el binding de época: este test falsa las primitivas (firma/nonce/un-solo-uso), NO el
# binding de época (que tiene su propio test_binding_epoca.py). Sin archivo de época => modo legacy
# (auths sin época permitidas), igual que cuando este test se escribió. Sin esto, la época real de
# producción (/var/lib/hcma-monitor/epoch) rechaza toda auth sin época y 1b/4a fallan de forma
# engañosa (parece fallo de firma y es fallo de arnés).
import tempfile as _tmp
os.environ["HCMA_EPOCA_FILE"] = os.path.join(_tmp.mkdtemp(prefix="hcma_sin_epoca_"), "epoch")

PASS = 0
FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ✅ {name}")
    else:
        FAIL += 1
        print(f"  ❌ {name}  {detail}")
    return cond


def mem():
    return HCMAMemorySQLite(":memory:")


def sign_como_human(need_key, tool_id, artifacto, ttl_seg=3600, nonce=None):
    """Simulate the human CLI signing with its PRIVATE key, unavailable to the runtime.

    Return (signature_hex, absolute_expiry, nonce); generate a unique nonce when omitted.
    """
    import time
    import uuid
    if nonce is None:
        nonce = uuid.uuid4().hex
    exp = int(time.time()) + ttl_seg
    payload = GA._action_payload(need_key, tool_id, artifacto, exp, nonce)
    priv = _ser.load_pem_private_key(PRIV_PEM, password=None)
    return priv.sign(FA.action_message("autorizacion", payload)).hex(), exp, nonce


ART = {"netlist": {}}

print("=" * 74)
print("[1] primitivas: autorización vigente solo con firma Ed25519 humana")
print("=" * 74)
m = mem()
k, _ = GA.declare_need(m, "eva", "openfoam", "simular", GA.EXTERNAL_RISK)
check("1a. sin autorizar => sin autorización vigente",
<<<<<<< HEAD
      GA.current_authorization(m, "openfoam", ART) is None)
signature, _exp, nonce = sign_como_human(k, "openfoam", ART, ttl_seg=3600)
ak, _ = GA.autorizar(m, k, "openfoam", ART, signature, ttl_seg=3600, nonce=nonce)
=======
      GA.autorizacion_vigente(m, "openfoam", ART) is None)
firma, _exp, nonce = firmar_como_humano(k, "openfoam", ART, ttl_seg=3600)
ak, _ = GA.autorizar(m, k, "openfoam", ART, firma, nonce=nonce, exp_absoluta=_exp)
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
check("1b. con firma Ed25519 válida => autorización vigente",
      GA.current_authorization(m, "openfoam", ART) is not None)
check("1c. canal 'modelo' NO puede autorizar",
      GA.autorizar(m, k, "openfoam", ART, signature, canal="modelo", nonce=nonce) is None)

print("\n[1-d] PROPIEDAD ASIMÉTRICA: el runtime (solo pública) NO puede firmar")
priv_attr = getattr(GA, "_clave_privada", None)
check("1d. no hay clave privada accesible en el módulo del runtime", priv_attr is None)
check("1d2. verificar() funciona sin privada (solo pública)",
      GA.verify_action(k, "openfoam", ART, _exp, signature, nonce) is True)

print("\n[1-e] falsación criptográfica: firma FORJADA no autoriza")
m_forj = mem()
kf, _ = GA.declare_need(m_forj, "eva", "openfoam", "simular", GA.EXTERNAL_RISK)
check("1e. firma forjada => autorizar devuelve None",
      GA.autorizar(m_forj, kf, "openfoam", ART, "f" * 128, nonce="x" * 24) is None)
check("1f. firma forjada => sin autorización vigente",
      GA.current_authorization(m_forj, "openfoam", ART) is None)

print("\n[1-g] falsación criptográfica: firma de OTRO dominio no vale para esta autorización")
import time as _t
import uuid as _uuid
nonce_x = _uuid.uuid4().hex
exp_x = int(_t.time()) + 3600
payload_x = GA._action_payload(kf, "openfoam", ART, exp_x, nonce_x)
priv = _ser.load_pem_private_key(PRIV_PEM, password=None)
signature_domain_cruzado = priv.sign(FA.action_message("manifiesto", payload_x)).hex()
m_cruz = mem()
kN, _ = GA.declare_need(m_cruz, "eva", "openfoam", "simular", GA.EXTERNAL_RISK)
check("1g. firma bajo dominio 'manifiesto' no autoriza acción",
      GA.autorizar(m_cruz, kN, "openfoam", ART, signature_domain_cruzado, nonce=nonce_x) is None)

print("\n[2] un solo uso: tras consumir, la autorización caduca (CAS + nonce)")
consumption1 = GA.marcar_usada(m, ak)
consumption2 = GA.marcar_usada(m, ak)
check("2a. autorización consumida => ya no vigente",
      GA.current_authorization(m, "openfoam", ART) is None)
check("2b. primer consumo devuelve True", consumption1 is True, consumption1)
check("2c. segundo consumo devuelve False (replay rechazado)", consumption2 is False, consumption2)

print("\n[2-d] NONCE anti-replay: re-inserción con usada=0 NO re-habilita (P0 Fable)")
# simulamos restore/re-inserción: escribimos de nuevo la autorización con usada=0 pero MISMO nonce.
m_rest = mem()
<<<<<<< HEAD
kr, _ = GA.declare_need(m_rest, "eva", "openfoam", "simular", GA.RISK_REVERSIBLE)
fir_r, exp_r, nonce_r = sign_como_human(kr, "openfoam", ART, ttl_seg=3600)
GA.autorizar(m_rest, kr, "openfoam", ART, fir_r, nonce=nonce_r)
=======
kr, _ = GA.declarar_necesidad(m_rest, "eva", "openfoam", "simular", GA.RIESGO_REVERSIBLE)
fir_r, exp_r, nonce_r = firmar_como_humano(kr, "openfoam", ART, ttl_seg=3600)
GA.autorizar(m_rest, kr, "openfoam", ART, fir_r, nonce=nonce_r, exp_absoluta=exp_r)
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
# consumimos el nonce una vez (trackeado globalmente en la tabla nonces_consumidos)
check("2d1. nonce consumido queda registrado", m_rest.consume_nonce(nonce_r, "openfoam",
      GA.compute_action_hash("openfoam", ART)) is True)
# re-escribimos el hecho con usada=0 (como si restauráramos un backup) — mismo nonce
m_rest.write("autorizacion:reinsertada", {
    "necesidad": kr, "tool_id": "openfoam",
    "hash_accion": GA.compute_action_hash("openfoam", ART), "firma": fir_r,
    "nonce": nonce_r, "exp_absoluta": exp_r, "emitida": _t.time(), "ttl_seg": 3600, "usada": 0,
}, unit="", source="usuario", verified=True, meta={"tipo": "autorizacion"})
check("2d2. nonce ya consumido => no vuelve a estar vigente",
      GA.current_authorization(m_rest, "openfoam", ART) is None)

print("\n[2-e] ATOMICIDAD flag+nonce: si el nonce ya está, el flag NO se consume (rollback)")
# consumimos el nonce PRIMERO de forma independiente; luego marcar_usada debe fallar
# y NO setear el flag usada (porque la transacción atómica revierte todo).
m_atom = mem()
<<<<<<< HEAD
ka, _ = GA.declare_need(m_atom, "eva", "openfoam", "simular", GA.RISK_REVERSIBLE)
fa, _ea, na = sign_como_human(ka, "openfoam", ART, ttl_seg=3600)
ak_atom, _ = GA.autorizar(m_atom, ka, "openfoam", ART, fa, nonce=na)
=======
ka, _ = GA.declarar_necesidad(m_atom, "eva", "openfoam", "simular", GA.RIESGO_REVERSIBLE)
fa, _ea, na = firmar_como_humano(ka, "openfoam", ART, ttl_seg=3600)
ak_atom, _ = GA.autorizar(m_atom, ka, "openfoam", ART, fa, nonce=na, exp_absoluta=_ea)
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
# pre-quemamos el nonce (simula un replay de otra instancia)
m_atom.consume_nonce(na, "openfoam", GA.compute_action_hash("openfoam", ART))
# marcar_usada debe devolver False (nonce ya visto) y NO consumir el flag
r_atom = GA.marcar_usada(m_atom, ak_atom)
check("2e1. nonce pre-quemado => marcar_usada False (atómico)", r_atom is False, r_atom)
# el flag usada debe seguir en 0 (el rollback atómico NO quemó el permiso por un nonce ajeno)
fl = m_atom.current(ak_atom)
flag_val = (fl.get("value") or {}).get("usada", 1) if fl else 1
check("2e2. el flag usada NO se consume (rollback total)", flag_val == 0, flag_val)

print("\n[3] gate default-deny en el dispatcher de connectors (riesgo>=1 sin permiso => bloqueado)")
m2 = mem()
r = CNX.derivar("openfoam", ART, m=m2, objective_id="eva")
check("3a. bloqueado sin autorización", r.get("bloqueado") is True, r)
check("3b. NO ejecuta (ok=False)", r.get("ok") is False, r)
check("3c. declara la necesidad abierta", bool(r.get("necesidad")), r.get("necesidad"))

print("\n[4] con autorización, el conector SÍ corre (y consume el permiso)")
<<<<<<< HEAD
m3 = mem()
kn, _ = GA.declare_need(m3, "eva", "openfoam", "simular", GA.RISK_REVERSIBLE)
f3, _e3, n3 = sign_como_human(kn, "openfoam", ART, ttl_seg=3600)
GA.autorizar(m3, kn, "openfoam", ART, f3, nonce=n3)
r_ok = CNX.derivar("openfoam", ART, m=m3, objective_id="eva")
check("4a. con permiso corre (ok=True)", r_ok.get("ok") is True, r_ok)
check("4b. riesgo reportado", r_ok.get("riesgo") >= 1, r_ok.get("riesgo"))

print("\n[4-c] P1: REPLAY rechazado (consumo atómico, un solo gasto)")
r_replay = CNX.derivar("openfoam", ART, m=m3, objective_id="eva")
check("4c. segundo derive con la MISMA acción => bloqueado (permiso ya usado)",
      r_replay.get("bloqueado") is True, r_replay)
check("4d. replay no ejecuta (ok=False)", r_replay.get("ok") is False, r_replay)
check("4e. el permiso queda consumido (no reutilizable)",
      GA.current_authorization(m3, "openfoam", ART) is None)
=======
_foam_blockmesh = os.path.join(CNX.FOAM_BIN, "blockMesh")
if not os.path.exists(_foam_blockmesh):
    # deps ausentes (OpenFOAM no está en .deps): la sección [4] requiere ejecutar el conector real.
    # El gate de un-solo-uso ya queda cubierto en [2]/[2-e] sin depender de binarios externos.
    print(f"  ⏭️  SKIP [4]/[4-c]: OpenFOAM no instalado ({_foam_blockmesh})")
else:
    m3 = mem()
    kn, _ = GA.declarar_necesidad(m3, "eva", "openfoam", "simular", GA.RIESGO_REVERSIBLE)
    f3, _e3, n3 = firmar_como_humano(kn, "openfoam", ART, ttl_seg=3600)
    GA.autorizar(m3, kn, "openfoam", ART, f3, nonce=n3, exp_absoluta=_e3)
    r_ok = CNX.derivar("openfoam", ART, m=m3, objetivo_id="eva")
    check("4a. con permiso corre (ok=True)", r_ok.get("ok") is True, r_ok)
    check("4b. riesgo reportado", r_ok.get("riesgo") >= 1, r_ok.get("riesgo"))

    print("\n[4-c] P1: REPLAY rechazado (consumo atómico, un solo gasto)")
    r_replay = CNX.derivar("openfoam", ART, m=m3, objetivo_id="eva")
    check("4c. segundo derive con la MISMA acción => bloqueado (permiso ya usado)",
          r_replay.get("bloqueado") is True, r_replay)
    check("4d. replay no ejecuta (ok=False)", r_replay.get("ok") is False, r_replay)
    check("4e. el permiso queda consumido (no reutilizable)",
          GA.autorizacion_vigente(m3, "openfoam", ART) is None)
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d

print("\n[5] clase 0 (puro, ngspice) corre SIN autorización")
m4 = mem()
r_puro = CNX.derivar("ngspice", {"netlist": ""}, m=m4, objective_id="x")
check("5a. ngspice (riesgo 0) no exige autorización", r_puro.get("bloqueado") is not True, r_puro)

print("\n[6] necesidades_abiertas vincula por value.id_objetivo (no por key uuid)")
m5 = mem()
k1, _ = GA.declare_need(m5, "eva", "openfoam", "simular", GA.EXTERNAL_RISK)
k2, _ = GA.declare_need(m5, "otro_obj", "ngspice", "simular", GA.EXTERNAL_RISK)
n_eva = GA.open_needs(m5, "eva")
check("6a. necesidades de 'eva' = 1", len(n_eva) == 1, n_eva)
check("6b. la de 'eva' es la key declarada", bool(n_eva) and n_eva[0]["key"] == k1, n_eva)
<<<<<<< HEAD
check("6c. necesidades de 'otro_obj' = 1", len(GA.open_needs(m5, "otro_obj")) == 1)
check("6d. todas = 2", len(GA.open_needs(m5)) == 2)
check("6e. objetivo inexistente = 0", len(GA.open_needs(m5, "nadie")) == 0)
=======
check("6c. necesidades de 'otro_obj' = 1", len(GA.necesidades_abiertas(m5, "otro_obj")) == 1)
check("6d. todas = 2", len(GA.necesidades_abiertas(m5)) == 2)
check("6e. objective inexistente = 0", len(GA.necesidades_abiertas(m5, "nadie")) == 0)

print("\n[7] expiración ABSOLUTA firmada (revisión #6): se verifica contra la firmada, no se recalcula")
m6 = mem()
k6, _ = GA.declarar_necesidad(m6, "eva", "openfoam", "simular", GA.RIESGO_REVERSIBLE)
firma6, exp6, nonce6 = firmar_como_humano(k6, "openfoam", ART, ttl_seg=3600)
# flujo real: el humano firma (exp_absoluta acuñada) y el registro llega DESPUÉS. Con el código
# viejo autorizar recalculaba exp con el reloj actual y la firma legítima fallaba.
ak6, _ = GA.autorizar(m6, k6, "openfoam", ART, firma6, nonce=nonce6, exp_absoluta=exp6)
check("7a. exp_absoluta firmada => autoriza (firmar→registrar real)", ak6 is not None)
check("7b. autorización vigente con exp_absoluta firmada", GA.autorizacion_vigente(m6, "openfoam", ART) is not None)

m7 = mem()
k7, _ = GA.declarar_necesidad(m7, "eva", "openfoam", "simular", GA.RIESGO_REVERSIBLE)
firma7, exp7, nonce7 = firmar_como_humano(k7, "openfoam", ART, ttl_seg=-3600)  # ya venció
check("7c. exp_absoluta vencida => rechazada (la firma es válida, la ventana cerró)",
      GA.autorizar(m7, k7, "openfoam", ART, firma7, nonce=nonce7, exp_absoluta=exp7) is None)
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d

print(f"\nRESULT: {PASS} PASS / {FAIL} FAIL")
sys.exit(1 if FAIL else 0)
