#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_scope_router.py — scope routing determinista (SARSI).

Verifica:
  [1] assign_primary / get_primary round-trip (agente primario accountable).
  [2] route in-scope -> aceptado.
  [3] route out-of-scope -> handoff (rechazo con motivo).
  [4] route sin primario -> rechazo.

Exit 0 = OK, 1 = FAIL.
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import scope_router  # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402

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


m = HCMAMemorySQLite(":memory:")

print("=" * 74)
print("[1] assign_primary / get_primary")
print("=" * 74)
scope_router.assign_primary(m, "t1", "alice")
check("1a. agente primario persistido y recuperado", scope_router.get_primary(m, "t1") == "alice",
      scope_router.get_primary(m, "t1"))

print("\n" + "=" * 74)
print("[2] route in-scope -> aceptado")
print("=" * 74)
r = scope_router.route("t1", "u:alice:nota", ["u:alice:", "auto:"], m=m)
check("2a. in-scope aceptado para el primario", r["aceptado"] is True, r)

print("\n" + "=" * 74)
print("[3] route out-of-scope -> handoff")
print("=" * 74)
r2 = scope_router.route("t1", "u:bob:secreto", ["u:alice:", "auto:"], m=m)
check("3a. out-of-scope rechazado con handoff",
      r2["aceptado"] is False and "handoff" in r2["motivo"], r2)

print("\n" + "=" * 74)
print("[4] route sin primario -> rechazo")
print("=" * 74)
r3 = scope_router.route("t2", "auto:x", ["auto:"], m=m)
check("4a. sin agente primario asignado", r3["aceptado"] is False and r3["agente_primario"] is None,
      r3)

print(f"\nRESULT: {PASS} PASS / {FAIL} FAIL")
sys.exit(1 if FAIL else 0)
