#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_lineage_closure.py — verified_closure + anchoring_audit (linaje determinista).

Aplica dos primitivas de auditoría determinista sobre el DAG de linaje:

  [1] verified_closure(key) — cierre transitivo de `derived_from` + soporte mínimo (raíces
      clasificadas por tipo: oráculo / spec / evidencia / desconocida).
  [2] anchoring_audit() — detecta cualquier hecho `verified` con fuente 'modelo'
      (auto-certificación), el invariante "el modelo no se auto-verifica".

Exit 0 = OK, 1 = FAIL.
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import lineage  # noqa: E402
import skill_lib  # noqa: E402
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


def mem():
    return HCMAMemorySQLite(":memory:")


m = mem()

print("=" * 74)
print("[1] verified_closure: cierre transitivo + soporte mínimo")
print("=" * 74)
# Linaje: oráculo (fuente:led, ingeniero) <- test:x (calculator) <- skill:lamp:ok:h (calculator)
v_src = skill_lib.register_source(m, "led", "tabla_fabricante", "catálogo LED", source="ingeniero")
v_test = m.write("test:x", {"caso": "t1"}, source="calculator", verified=True,
                 derived_from={"fuente:led": v_src})
v_ok = m.write("skill:lamp:ok:h", {"impl_hash": "h"}, source="calculator", verified=True,
               derived_from={"test:x": v_test})

c = lineage.verified_closure(m, "skill:lamp:ok:h", v_ok)
keys = sorted(n["key"] for n in c["nodos"])
check("1a. cierre transitivo = 3 hechos (ok <- test <- fuente)",
      keys == ["fuente:led", "skill:lamp:ok:h", "test:x"], keys)
check("1b. soporte mínimo = solo el oráculo",
      [s["key"] for s in c["soporte_minimo"]] == ["fuente:led"],
      [s["key"] for s in c["soporte_minimo"]])
check("1c. oráculo clasificado como 'oraculo'",
      c["soporte_minimo"][0]["tipo"] == "oraculo", c["soporte_minimo"])
check("1d. grado computado = 'canonico'", c["grado"] == "canonico", c["grado"])

print("\n" + "=" * 74)
print("[2] verified_closure sobre un hecho inexistente (fail-closed)")
print("=" * 74)
c2 = lineage.verified_closure(m, "no:existe", 999)
check("2a. nodos vacíos + grado 'desconocido'",
      c2["nodos"] == [] and c2["grado"] == "desconocido", c2)

print("\n" + "=" * 74)
print("[3] anchoring_audit: ningún verified con fuente 'modelo'")
print("=" * 74)
check("3a. store limpio => 0 violaciones", lineage.anchoring_audit(m) == [],
      lineage.anchoring_audit(m))

# Inyectar una violación (auto-certificación simulada) por SQL crudo para probar el detector.
m.write("auto:claim", "x", source="modelo")  # unverified por diseño
check("3b. claim modelo es unverified (no dispara)", lineage.anchoring_audit(m) == [])
m.conn.execute("UPDATE facts SET verified=1, authority=1 WHERE key='auto:claim'")
m.conn.commit()
viol = lineage.anchoring_audit(m)
check("3c. el detector atrapa la auto-certificación inyectada",
      len(viol) == 1 and viol[0]["key"] == "auto:claim" and viol[0]["fuente"] == "modelo",
      viol)

print(f"\nRESULT: {PASS} PASS / {FAIL} FAIL")
sys.exit(1 if FAIL else 0)
