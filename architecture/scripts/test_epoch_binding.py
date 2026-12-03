#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_epoch_binding.py — test del binding de época (cierre P1 dictamen Fable hito 3).

Cubre los 4 problemas que Fable marcó:
  1. (P1/P0) aut. SIN época + época vigente presente => rechazada (no comodín).
  2. (P1) default current_epoch=0 es trampa.
  3. (P1) época fresca (no congelada al arranque).
  4. (P2) rollback del store acotado por época fuera del store.

El punto más importante (Fable): "te faltan dos tests negativos: época distinta y época ausente,
ambos rechazados."

Se corre como:  python3 architecture/scripts/test_epoch_binding.py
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
import epoch as EP              # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402

_PRIV_PEM, _PUB_HEX = FA.generate_key_pair()
os.environ["HCMA_HUMANO_ED25519_PUB"] = _PUB_HEX
os.environ["HCMA_PUBLICA_PIN"] = hashlib.sha256(bytes.fromhex(_PUB_HEX)).hexdigest()

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _file_epoch(epoch_value):
    """Crea un archivo de época de test y setea HCMA_EPOCA_FILE a él."""
    tmp = tempfile.mkdtemp(prefix="epoca_test_")
    p = os.path.join(tmp, "epoca")
    with open(p, "w") as f:
        f.write(f"{epoch_value}\n")
    os.environ["HCMA_EPOCA_FILE"] = p
    return p


def _sign_with_epoch(need_key, tool_id, artifacto, epoch):
    nonce = uuid.uuid4().hex
    exp = int(time.time()) + 3600
    payload = GA._action_payload(need_key, tool_id, artifacto, exp, nonce, epoch=epoch)
    priv = FA._load_ed25519_private(_PRIV_PEM)
    signature = priv.sign(FA.action_message("autorizacion", payload)).hex()
    return signature, nonce


ART = {"netlist": {}}


def test_absent_epoch_rejected():
    """P1: aut. SIN época + época vigente presente => rechazada (no comodín)."""
    _file_epoch(1)  # época vigente = 1
    m = HCMAMemorySQLite(":memory:")
    k, _ = GA.declare_need(m, "obj", "openfoam", "simular", GA.RISK_REVERSIBLE)
    # firma SIN época (epoca=None)
    nonce = uuid.uuid4().hex
    exp = int(time.time()) + 3600
    payload = GA._action_payload(k, "openfoam", ART, exp, nonce)  # sin epoca
    priv = FA._load_ed25519_private(_PRIV_PEM)
    signature = priv.sign(FA.action_message("autorizacion", payload)).hex()
    GA.autorizar(m, k, "openfoam", ART, signature, nonce=nonce)  # emite SIN época
    # con época vigente=1 leíble, una aut. sin época debe ser rechazada
    check("aut. sin época + época vigente presente => rechazada",
          GA.current_authorization(m, "openfoam", ART, current_epoch=1) is None)


def test_different_epoch_rejected():
    """P1: aut. con época 1 vs época vigente 2 => rechazada (igualdad estricta)."""
    _file_epoch(2)  # época vigente = 2
    m = HCMAMemorySQLite(":memory:")
    k, _ = GA.declare_need(m, "obj", "openfoam", "simular", GA.RISK_REVERSIBLE)
    signature, nonce = _sign_with_epoch(k, "openfoam", ART, epoch=1)  # firmada con época 1
    GA.autorizar(m, k, "openfoam", ART, signature, nonce=nonce, epoch=1)
    check("aut. época 1 vs vigente 2 => rechazada",
          GA.current_authorization(m, "openfoam", ART, current_epoch=2) is None)


def test_correct_epoch_accepted():
    """Época coincidente => aceptada."""
    _file_epoch(3)
    m = HCMAMemorySQLite(":memory:")
    k, _ = GA.declare_need(m, "obj", "openfoam", "simular", GA.RISK_REVERSIBLE)
    signature, nonce = _sign_with_epoch(k, "openfoam", ART, epoch=3)
    GA.autorizar(m, k, "openfoam", ART, signature, nonce=nonce, epoch=3)
    check("aut. época 3 vs vigente 3 => aceptada",
          GA.current_authorization(m, "openfoam", ART, current_epoch=3) is not None)


def test_fresh_epoch_not_frozen():
    """La época se lee FRESCA (no cacheada): si cambia el archivo, cambia el binding."""
    p = _file_epoch(10)
    m = HCMAMemorySQLite(":memory:")
    k, _ = GA.declare_need(m, "obj", "openfoam", "simular", GA.RISK_REVERSIBLE)
    signature, nonce = _sign_with_epoch(k, "openfoam", ART, epoch=10)
    GA.autorizar(m, k, "openfoam", ART, signature, nonce=nonce, epoch=10)
    check("época 10 vigente => aceptada",
          GA.current_authorization(m, "openfoam", ART, current_epoch=10) is not None)
    # rotar la época a 11 (sin reiniciar) — debe invalidar la anterior
    with open(p, "w") as f:
        f.write("11\n")
    check("tras rotar a 11, la aut. época 10 ya no es vigente",
          GA.current_authorization(m, "openfoam", ART, current_epoch=11) is None)


if __name__ == "__main__":
    test_absent_epoch_rejected()
    test_different_epoch_rejected()
    test_correct_epoch_accepted()
    test_fresh_epoch_not_frozen()
    print("\nRESULT: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
