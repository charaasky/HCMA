#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_restore_rollback_redteam.py — red-team del frente 2 (#179): RESTAURACIÓN / rollback.

Las piezas sueltas ya las cubren `test_epoch_binding.py` (igualdad estricta de época), el caso
`[2-d]` de re-inserción con `usada=0` de `test_action_governance.py` (nonce anti-replay en la tabla),
`test_deleted_nonce_detected`/`test_nonce_meta_tamper_detected` (`test_verify_integrity.py`) y
`test_nonces_monitor.py` (truncado de cola del log). Este test cierra el HUECO del flujo COMPLETO:
un **snapshot SQLite real en disco** (`shutil.copy`) restaurado NO debe revivir un permiso, porque la
ÉPOCA y el LOG de nonces viven FUERA del store (no los revierte el restore).

QUÉ LO FALSARÍA:
  - Restaurar el `.db` viejo (con la autorización aún "sin usar") y que la época avanzada NO la rechace.
  - Que una ejecución con época vieja NO se marque como violación en la reconciliación.
  - Que truncar la cola de `nonces.log` (conservando `.head`) NO aborte el arranque.
  - Que la ausencia del archivo de época degrade a un permiso revivido (default-allow).

Se corre como:  python3 architecture/scripts/test_restore_rollback_redteam.py
Exit 0 = OK, 1 = FAIL.
"""
import hashlib
import os
import shutil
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
import nonces_monitor as NM     # noqa: E402
import reconciliation as RC     # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402
from cryptography.hazmat.primitives import serialization as _ser  # noqa: E402

_PRIV_PEM, _PUB_HEX = FA.generate_key_pair()
os.environ["HCMA_HUMANO_ED25519_PUB"] = _PUB_HEX
os.environ["HCMA_PUBLICA_PIN"] = hashlib.sha256(bytes.fromhex(_PUB_HEX)).hexdigest()

_EPOCH_PATH = os.path.join(tempfile.mkdtemp(prefix="restore_epoca_"), "epoca")
os.environ["HCMA_EPOCA_FILE"] = _EPOCH_PATH
with open(_EPOCH_PATH, "w", encoding="utf-8") as _f:
    _f.write("1\n")

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _file_epoch(v):
    with open(_EPOCH_PATH, "w", encoding="utf-8") as f:
        f.write(f"{v}\n")


def sign_como_human(need_key, tool_id, artifacto, ttl_seg=3600, epoch=1):
    nonce = uuid.uuid4().hex
    exp = int(time.time()) + ttl_seg
    payload = GA._action_payload(need_key, tool_id, artifacto, exp, nonce, epoch=epoch)
    priv = _ser.load_pem_private_key(_PRIV_PEM, password=None)
    return priv.sign(FA.action_message("autorizacion", payload)).hex(), exp, nonce


ART = {"netlist": {}}


def test_restore_old_db_epoch_binding():
    """Snapshot real en disco: restaurar el .db viejo NO revive un permiso (época fuera del store)."""
    _file_epoch(1)
    d = tempfile.mkdtemp(prefix="restore_")
    db = os.path.join(d, "memoria.db")
    m = HCMAMemorySQLite(db)
    k, _ = GA.declare_need(m, "obj", "openfoam", "simular", GA.RISK_REVERSIBLE)
    fir, exp, nonce = sign_como_human(k, "openfoam", ART, ttl_seg=3600, epoch=1)
    GA.autorizar(m, k, "openfoam", ART, fir, nonce=nonce, exp_absoluta=exp, epoch=1)
    check("época 1 => aut. vigente",
          GA.current_authorization(m, "openfoam", ART, current_epoch=1) is not None)
    m.close()

    # snapshot ANTES de consumir el nonce (usada=0, nonce aún no en la tabla)
    snap = os.path.join(d, "snap_v1.db")
    shutil.copy(db, snap)

    # consumir el nonce en el store vivo
    m2 = HCMAMemorySQLite(db)
    check("nonce consumido",
          m2.consume_nonce(nonce, "openfoam", GA.compute_action_hash("openfoam", ART)) is True)
    m2.close()

    # avanzar la época a 2 (vive FUERA del store: el restore no la revierte)
    _file_epoch(2)

    # restaurar el snapshot viejo: la autorización vuelve a "usada=0" y el nonce "sin consumir"
    shutil.copy(snap, db)
    m3 = HCMAMemorySQLite(db)
    check("restore + época avanzada => aut. rechazada (época estricta)",
          GA.current_authorization(m3, "openfoam", ART, current_epoch=2) is None)
    m3.close()
    shutil.rmtree(d, ignore_errors=True)


def test_rollback_old_epoch_reconcile_violation():
    """Una ejecución con época vieja (rollback del ledger) es una VIOLACIÓN en reconcile()."""
    execs = [{"tool_id": "openfoam", "hash_accion": "h1", "nonce": "n1", "epoca": 1}]
    auths = [{"tool_id": "openfoam", "hash_accion": "h1", "nonce": "n1", "epoca": 1}]
    ok = RC.reconcile(execs, auths, current_epoch=1)
    check("misma época => reconciliación ok", ok["ok"] is True, ok)
    viol = RC.reconcile(execs, auths, current_epoch=2)
    check("ejecución época vieja (1 vs 2) => violación",
          viol["ok"] is False and viol["violaciones"] == 1, viol)


def test_nonces_log_tail_truncation_fail_closed():
    """Truncar la cola de nonces.log conservando el .head => el monitor aborta (fail-closed)."""
    d = tempfile.mkdtemp(prefix="restore_nonces_")
    p = os.path.join(d, "nonces.log")
    r = NM.NonceRegistry(path=p)
    r.open_registry(fail_closed=False)
    r.consumir("a", "openfoam", "h1")
    r.consumir("b", "openfoam", "h2")
    # truncar la cola: conservar solo la primera línea (a), dejando el .head apuntando a b
    with open(p, "r", encoding="utf-8") as f:
        lines = [ln for ln in f.read().splitlines() if ln.strip()]
    with open(p, "w", encoding="utf-8") as f:
        f.write(lines[0] + "\n")
    r2 = NM.NonceRegistry(path=p)
    try:
        r2.open_registry(fail_closed=True)
        check("nonces.log truncado (cola) => fail-closed", False, "no abortó")
    except NM.NonceLogError:
        check("nonces.log truncado (cola) => fail-closed", True)
    shutil.rmtree(d, ignore_errors=True)


def test_epoch_file_absent_fail_closed():
    """Sin archivo de época, current_authorization NO revive permisos (default-deny)."""
    _file_epoch(1)
    m = HCMAMemorySQLite(":memory:")
    k, _ = GA.declare_need(m, "obj", "openfoam", "simular", GA.RISK_REVERSIBLE)
    fir, exp, nonce = sign_como_human(k, "openfoam", ART, ttl_seg=3600, epoch=1)
    GA.autorizar(m, k, "openfoam", ART, fir, nonce=nonce, exp_absoluta=exp, epoch=1)
    check("época 1 => aut. vigente",
          GA.current_authorization(m, "openfoam", ART, current_epoch=1) is not None)
    # el llamador determinó que la época NO es legible (archivo ausente) => None (default-deny)
    check("época ausente (None) => aut. rechazada",
          GA.current_authorization(m, "openfoam", ART, current_epoch=None) is None)
    # primitiva: leer un archivo de época inexistente => EpochError (fail-closed)
    try:
        EP.current_epoch(path=os.path.join(tempfile.mkdtemp(), "no_existe"))
        check("primitiva: época ausente => EpochError", False, "no lanzó")
    except EP.EpochError:
        check("primitiva: época ausente => EpochError", True)


if __name__ == "__main__":
    test_restore_old_db_epoch_binding()
    test_rollback_old_epoch_reconcile_violation()
    test_nonces_log_tail_truncation_fail_closed()
    test_epoch_file_absent_fail_closed()
    print("\nRESULT: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
