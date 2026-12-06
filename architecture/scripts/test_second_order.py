#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_second_order.py — detección de anomalías de segundo orden sobre el log inmutable.

Verifica:
  [1] recurrencia: el mismo valor propuesto >=3 veces se detecta.
  [2] ediciones_opuestas: valor escrito -> retract -> mismo valor escrito de nuevo.
  [3] sin anomalías: una key limpia devuelve vacío.

Exit 0 = OK, 1 = FAIL.
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import second_order  # noqa: E402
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
print("[1] recurrencia: el mismo valor propuesto 3 veces")
print("=" * 74)
for _ in range(3):
    m.write("auto:x", "a", source="modelo")
r = second_order.analyze(m, "auto:x")
check("1a. recurrencia detectada (count=3)",
      len(r["recurrencia"]) == 1 and r["recurrencia"][0]["count"] == 3, r)

print("\n" + "=" * 74)
print("[2] ediciones_opuestas: write -> retract -> write del mismo valor")
print("=" * 74)
m.write("auto:y", "b", source="modelo")
m.retract("auto:y", "revisión", author="usuario")
m.write("auto:y", "b", source="modelo")
r2 = second_order.analyze(m, "auto:y")
check("2a. edición opuesta detectada (write antes y después del retract)",
      len(r2["ediciones_opuestas"]) == 1, r2)

print("\n" + "=" * 74)
print("[3] key limpia => sin anomalías")
print("=" * 74)
m.write("auto:z", "c", source="modelo")
r3 = second_order.analyze(m, "auto:z")
check("3a. sin recurrencia ni ediciones opuestas",
      r3["recurrencia"] == [] and r3["ediciones_opuestas"] == [], r3)

print(f"\nRESULT: {PASS} PASS / {FAIL} FAIL")
sys.exit(1 if FAIL else 0)
