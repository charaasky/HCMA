#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""audit_reconciliation.py — POINT-IN-TIME audit (sudo, read-only) of execution ↔ authorization.

Option A (Fable ruling `fable_dashboard_fable.md`): the audit is not a live panel; it is a
point-in-time read with privileges over TWO append-only ledgers of TWO different UIDs, which the agent
(101) cannot touch:

  - ejecuciones   : /var/lib/hcma-proxy/ledger/ejecucion.log   (UID 997, proxy)
  - autorizaciones: /var/lib/hcma-monitor/nonces.log            (UID 999, monitor)

Reconciles: every risk>=1 execution must match a consumed nonce (valid authorization).
An orphan in either direction is a finding. Reports chain integrity of both ledgers.

Usage:  sudo python3 audit_reconciliation.py [ejecuciones.log] [nonces.log]
Exit 0 = no violations or broken chains · 1 = findings.
"""
import hashlib
import json
import os
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from execution_ledger import ExecutionLedger  # noqa: E402
from reconciliation import reconcile          # noqa: E402

EJEC_DEF = "/var/lib/hcma-proxy/ledger/ejecucion.log"
NONCE_DEF = "/var/lib/hcma-monitor/nonces.log"

HALLAZGOS = []


def hallazgo(msg):
    print("  ❌ " + msg)
    HALLAZGOS.append(msg)


def ok(msg):
    print("  ✅ " + msg)


def _hash_nonce_line(prev, nonce, tool_id, action_hash, ts, epoch):
    canon = json.dumps({"prev": prev, "nonce": nonce, "tool_id": tool_id,
                        "hash_accion": action_hash, "ts": ts, "epoca": epoch},
                       sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def read_nonces(path):
    """Reads the nonces log (hash-chained JSONL) and returns (registros, integra)."""
    if not os.path.exists(path):
        return [], False  # absent => finding (the fail-closed monitor would block it)
    records = []
    prev = ""
    integra = True
    for i, line in enumerate(open(path, encoding="utf-8")):
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            integra = False
            continue
        expected = _hash_nonce_line(prev, rec.get("nonce", ""), rec.get("tool_id", ""),
                                     rec.get("hash_accion", ""), rec.get("ts", ""),
                                     rec.get("epoca", 0))
        # (issue #218) `prev` ya entra al SHA-256 de `hash` (igual que NonceRegistry.open_registry),
        # y NonceRegistry.consumir() NO escribe el campo `prev` en la línea. Exigirlo como clave
        # obligatoria rompía la validación a partir del 2.º nonce. Solo se valida si la línea lo trae
        # (compat con logs previos), confiando en el hash encadenado como fuente de integridad.
        if rec.get("hash") != expected or ("prev" in rec and rec["prev"] != prev):
            integra = False
        records.append({"tool_id": rec.get("tool_id", ""),
                          "hash_accion": rec.get("hash_accion", ""),
                          "nonce": rec.get("nonce", ""),
                          "epoca": rec.get("epoca", 0)})
        prev = rec.get("hash", "")
    return records, integra


def main():
    ej = sys.argv[1] if len(sys.argv) > 1 else EJEC_DEF
    no = sys.argv[2] if len(sys.argv) > 2 else NONCE_DEF

    print("=" * 74)
    print("RECONCILIATION AUDIT (execution ↔ authorization)")
    print("=" * 74)

    # 1. execution ledger (proxy)
    try:
        inputs, integra_ej = ExecutionLedger(ej).read()
    except OSError as e:
        hallazgo(f"cannot read the execution ledger (did you run with sudo?): {e}")
        sys.exit(1)
    if integra_ej:
        ok(f"execution ledger intact ({len(inputs)} entries)")
    else:
        hallazgo("execution ledger chain BROKEN or truncated")

    # 2. nonces log (monitor)
    try:
        nonces, integra_no = read_nonces(no)
    except OSError as e:
        hallazgo(f"cannot read the nonce log (sudo?): {e}")
        sys.exit(1)
    if os.path.exists(no) and integra_no:
        ok(f"nonce log intact ({len(nonces)} consumed authorizations)")
    elif not os.path.exists(no):
        hallazgo("nonce log MISSING (the monitor should not accept authorizations)")
    else:
        hallazgo("nonce log chain BROKEN or truncated")

    # 3. reconciliation
    ejecs = [{"tool_id": e["tool_id"], "hash_accion": e["hash_accion"],
              "nonce": e["nonce"], "epoca": e["epoca"]} for e in inputs]
    r = reconcile(ejecs, nonces)
    print("\n  executions:", r["n_ejecuciones"],
          "| authorizations:", r["n_autorizaciones"],
          "| matched:", r["emparejadas"])
    if r["violaciones"] == 0:
        ok("0 executions without valid authorization")
    else:
        hallazgo(f"{r['violaciones']} execution(s) WITHOUT valid authorization (P0)")
        for x in r["ejecuciones_sin_autorizacion"][:10]:
            hallazgo(f"    - tool={x.get('tool_id')} nonce={x.get('nonce')!r} "
                     f"hash={x.get('hash_accion', '')[:12]}…")
    if r["autorizaciones_sin_ejecucion"]:
        hallazgo(f"{len(r['autorizaciones_sin_ejecucion'])} consumed authorization(s) without "
                 f"observed execution (requires explanation)")

    print("\n" + "=" * 74)
    if HALLAZGOS:
        print(f"RESULT: {len(HALLAZGOS)} findings")
        print("=" * 74)
        sys.exit(1)
    print("RESULT: clean (no violations or broken chains)")
    print("=" * 74)
    sys.exit(0)


# Historical function names remain available.
leer_nonces = read_nonces
legacy_leer_nonces = leer_nonces


if __name__ == "__main__":
    main()
