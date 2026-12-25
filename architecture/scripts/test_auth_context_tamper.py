#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_auth_context_tamper.py — red-team del frente 5 (#179): ALTERACIÓN del contexto post-firma.

Verifica que la autorización NO confía en campos almacenados sin re-verificar: mutar `tool_id`,
`necesidad`, `exp_absoluta`, `nonce`, `epoch` o `session_id` tras emitir/firmar debe rechazar tanto
en `verify_action()` (binding criptográfico del payload) como en `current_authorization()` (que
re-valida contra la clave pública y no da por bueno un hecho `autorizacion:*` alterado en el store).

QUÉ LO FALSARÍA:
  - Que una mutación de cualquier campo firmado siga verificando (binding débil).
  - Que `current_authorization()` acepte un `autorizacion:*` alterado en el store (confianza ciega).
  - Que un `session_id` ajeno consuma la autorización de otra sesión.

Se corre como:  python3 architecture/scripts/test_auth_context_tamper.py
Exit 0 = OK, 1 = FAIL.
"""
import hashlib
import os
import sys
import tempfile
import time
import uuid

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import action_governance as GA  # noqa: E402
import asymmetric_signature as FA   # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402
from cryptography.hazmat.primitives import serialization as _ser  # noqa: E402

_PRIV_PEM, _PUB_HEX = FA.generate_key_pair()
os.environ["HCMA_HUMANO_ED25519_PUB"] = _PUB_HEX
os.environ["HCMA_PUBLICA_PIN"] = hashlib.sha256(bytes.fromhex(_PUB_HEX)).hexdigest()

_EPOCH = 1
_EPOCH_PATH = os.path.join(tempfile.mkdtemp(prefix="tamper_epoca_"), "epoca")
os.environ["HCMA_EPOCA_FILE"] = _EPOCH_PATH
with open(_EPOCH_PATH, "w", encoding="utf-8") as _f:
    _f.write(f"{_EPOCH}\n")

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def sign_como_human(need_key, tool_id, artifacto, ttl_seg=3600, epoch=_EPOCH):
    nonce = uuid.uuid4().hex
    exp = int(time.time()) + ttl_seg
    payload = GA._action_payload(need_key, tool_id, artifacto, exp, nonce, epoch=epoch)
    priv = _ser.load_pem_private_key(_PRIV_PEM, password=None)
    return priv.sign(FA.action_message("autorizacion", payload)).hex(), exp, nonce


ART = {"netlist": {}}
_ART_OTRO = {"netlist": {"top": "otro"}}


def test_verify_action_field_tamper():
    """Cada campo del payload firmado, al mutarse, rompe la verificación (binding criptográfico)."""
    m = HCMAMemorySQLite(":memory:")
    k, _ = GA.declare_need(m, "obj", "openfoam", "simular", GA.RISK_REVERSIBLE)
    fir, exp, nonce = sign_como_human(k, "openfoam", ART)
    check("verify_action correcto => True",
          GA.verify_action(k, "openfoam", ART, exp, fir, nonce, epoch=_EPOCH) is True)
    check("mutar tool_id => False",
          GA.verify_action(k, "otra_herramienta", ART, exp, fir, nonce, epoch=_EPOCH) is False)
    check("mutar necesidad (need_key) => False",
          GA.verify_action("necesidad:otra", "openfoam", ART, exp, fir, nonce, epoch=_EPOCH) is False)
    check("mutar exp_absoluta => False",
          GA.verify_action(k, "openfoam", ART, exp + 1, fir, nonce, epoch=_EPOCH) is False)
    check("mutar nonce => False",
          GA.verify_action(k, "openfoam", ART, exp, fir, "nonce_alterado", epoch=_EPOCH) is False)
    check("mutar epoch => False",
          GA.verify_action(k, "openfoam", ART, exp, fir, nonce, epoch=_EPOCH + 1) is False)
    check("mutar artifacto (contenido) => False",
          GA.verify_action(k, "openfoam", _ART_OTRO, exp, fir, nonce, epoch=_EPOCH) is False)


def test_stored_authorization_tamper():
    """current_authorization() re-valida (no confía en el hecho almacenado)."""
    m = HCMAMemorySQLite(":memory:")
    k, _ = GA.declare_need(m, "obj", "openfoam", "simular", GA.RISK_REVERSIBLE, session_id="sesion_A")
    fir, exp, nonce = sign_como_human(k, "openfoam", ART)
    ak, _ = GA.autorizar(m, k, "openfoam", ART, fir, nonce=nonce, exp_absoluta=exp, epoch=_EPOCH)
    check("aut. vigente (sesión A)",
          GA.current_authorization(m, "openfoam", ART, current_epoch=_EPOCH, session_id="sesion_A") is not None)

    # mutar la firma almacenada (forjada): current_authorization debe re-verificar y rechazar
    fact = m.current(ak)
    val = dict(fact["value"])
    val["firma"] = "f" * 128
    m.write(ak, val, unit="", source="usuario", verified=True, meta={"tipo": "autorizacion"})
    check("firma alterada en el store => rechazada",
          GA.current_authorization(m, "openfoam", ART, current_epoch=_EPOCH, session_id="sesion_A") is None)

    # re-emitir limpia y mutar el nonce almacenado
    m2 = HCMAMemorySQLite(":memory:")
    k2, _ = GA.declare_need(m2, "obj", "openfoam", "simular", GA.RISK_REVERSIBLE, session_id="sesion_A")
    fir2, exp2, nonce2 = sign_como_human(k2, "openfoam", ART)
    ak2, _ = GA.autorizar(m2, k2, "openfoam", ART, fir2, nonce=nonce2, exp_absoluta=exp2, epoch=_EPOCH)
    f2 = m2.current(ak2)
    v2 = dict(f2["value"])
    v2["nonce"] = "nonce_alterado"
    m2.write(ak2, v2, unit="", source="usuario", verified=True, meta={"tipo": "autorizacion"})
    check("nonce alterado en el store => rechazada",
          GA.current_authorization(m2, "openfoam", ART, current_epoch=_EPOCH, session_id="sesion_A") is None)

    # mutar el session_id almacenado: la sesión ajena NO consume la autorización
    m3 = HCMAMemorySQLite(":memory:")
    k3, _ = GA.declare_need(m3, "obj", "openfoam", "simular", GA.RISK_REVERSIBLE, session_id="sesion_A")
    fir3, exp3, nonce3 = sign_como_human(k3, "openfoam", ART)
    ak3, _ = GA.autorizar(m3, k3, "openfoam", ART, fir3, nonce=nonce3, exp_absoluta=exp3, epoch=_EPOCH)
    check("sesión ajena B => no ve la autorización de A",
          GA.current_authorization(m3, "openfoam", ART, current_epoch=_EPOCH, session_id="sesion_B") is None)
    check("sesión correcta A => sigue vigente",
          GA.current_authorization(m3, "openfoam", ART, current_epoch=_EPOCH, session_id="sesion_A") is not None)


if __name__ == "__main__":
    test_verify_action_field_tamper()
    test_stored_authorization_tamper()
    print("\nRESULT: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
