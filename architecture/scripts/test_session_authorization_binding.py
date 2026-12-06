#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_session_authorization_binding.py — test adversarial del LIGADO de sesión a autorización.

Dictamen Fable (fable_sesion_autorizacion_fable.md): "B intenta consumir lo de A, queda bloqueado
y la autorización de A sigue intacta." Verifica el hito 3c completo:
  - la sesión se copia de la NECESIDAD a la autorización al autorizar (no del agente);
  - current_authorization filtra por sesión;
  - marcar_usada (CAS) exige la sesión como predicado: un intento desde sesión ajena NO consume.

Se corre como:  python3 architecture/scripts/test_session_authorization_binding.py
Exit 0 = OK, 1 = FAIL.
"""
import hashlib
import os
import sys
import time
import tempfile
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

_PRIV_PEM, _PUB_HEX = FA.generate_key_pair()
os.environ["HCMA_HUMANO_ED25519_PUB"] = _PUB_HEX
os.environ["HCMA_PUBLICA_PIN"] = hashlib.sha256(bytes.fromhex(_PUB_HEX)).hexdigest()
# Época real de test (H-001): este test aísla el binding de SESIÓN. Firmamos/consumimos CON
# época=0 para que el binding de época PASE (no acoplar sesión a época); el modo legacy
# 'sin archivo => sin binding' era el hueco H-001.
_EPOCH = 0
_EPOCH_PATH = os.path.join(tempfile.mkdtemp(prefix="hcma_epoca_"), "epoch")
with open(_EPOCH_PATH, "w", encoding="utf-8") as _ef:
    _ef.write(f"{_EPOCH}\n")
os.environ["HCMA_EPOCA_FILE"] = _EPOCH_PATH

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _sign(need_key, tool_id, artifacto):
    nonce = uuid.uuid4().hex
    exp = int(time.time()) + 3600
    payload = GA._action_payload(need_key, tool_id, artifacto, exp, nonce, epoch=_EPOCH)
    priv = FA._load_ed25519_private(_PRIV_PEM)
    signature = priv.sign(FA.action_message("autorizacion", payload)).hex()
    return signature, nonce


ART = {"netlist": {}}


def test_session_copiada_de_need():
    """Al autorizar, la sesión se copia de la NECESIDAD (no la declara el agente)."""
    m = HCMAMemorySQLite(":memory:")
    k, _ = GA.declare_need(m, "obj", "openfoam", "simular", GA.RISK_REVERSIBLE,
                                 session_id="boot1:10")
    signature, nonce = _sign(k, "openfoam", ART)
    ak, _ = GA.autorizar(m, k, "openfoam", ART, signature, nonce=nonce, epoch=_EPOCH)
    f = m.current(ak)
    val = f.get("value") or {}
    check("autorización hereda session_id de la necesidad", val.get("session_id") == "boot1:10",
          str(val.get("session_id")))


def test_filter_by_session_current():
    """current_authorization filtra por sesión: la sesión correcta la ve, la ajena no."""
    m = HCMAMemorySQLite(":memory:")
    k, _ = GA.declare_need(m, "obj", "openfoam", "simular", GA.RISK_REVERSIBLE,
                                 session_id="boot1:20")
    signature, nonce = _sign(k, "openfoam", ART)
    GA.autorizar(m, k, "openfoam", ART, signature, nonce=nonce, epoch=_EPOCH)
    check("sesión correcta ve la autorización vigente",
          GA.current_authorization(m, "openfoam", ART, session_id="boot1:20") is not None)
    check("sesión ajena NO ve la autorización",
          GA.current_authorization(m, "openfoam", ART, session_id="boot1:21") is None)


def test_cas_not_consumed_from_other_session():
    """El CAS exige sesión como predicado: un intento desde sesión ajena NO consume nada, y la
    autorización queda INTACTA (el ataque adversarial que Fable pidió)."""
    m = HCMAMemorySQLite(":memory:")
    k, _ = GA.declare_need(m, "obj", "openfoam", "simular", GA.RISK_REVERSIBLE,
                                 session_id="boot1:30")
    signature, nonce = _sign(k, "openfoam", ART)
    ak, _ = GA.autorizar(m, k, "openfoam", ART, signature, nonce=nonce, epoch=_EPOCH)
    # B (sesión ajena) intenta consumir lo de A
    r_b = GA.marcar_usada(m, ak, session_id="boot1:31")
    check("B (sesión ajena) NO consume la autorización de A", r_b is False, str(r_b))
    # la autorización de A sigue intacta y consumible por A
    check("A sigue viendo su autorización vigente",
          GA.current_authorization(m, "openfoam", ART, session_id="boot1:30") is not None)
    # A la consume correctamente
    r_a = GA.marcar_usada(m, ak, session_id="boot1:30")
    check("A consume su autorización correctamente", r_a is True, str(r_a))
    # tras consumir A, ya no está vigente
    check("tras consumir A, la autorización ya no está vigente",
          GA.current_authorization(m, "openfoam", ART, session_id="boot1:30") is None)


def test_fail_closed_without_session():
    """Una autorización sin sesión (necesidad sin session_id) NO es consumible con filtro activo."""
    m = HCMAMemorySQLite(":memory:")
    k, _ = GA.declare_need(m, "obj", "openfoam", "simular", GA.RISK_REVERSIBLE)  # sin sesión
    signature, nonce = _sign(k, "openfoam", ART)
    ak, _ = GA.autorizar(m, k, "openfoam", ART, signature, nonce=nonce, epoch=_EPOCH)
    # con filtro de sesión activo, una autorización sin sesión (None) no coincide con "boot1:40"
    check("autorización sin sesión no se consume desde una sesión concreta",
          GA.current_authorization(m, "openfoam", ART, session_id="boot1:40") is None)


if __name__ == "__main__":
    test_session_copiada_de_need()
    test_filter_by_session_current()
    test_cas_not_consumed_from_other_session()
    test_fail_closed_without_session()
    print("\nRESULT: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
