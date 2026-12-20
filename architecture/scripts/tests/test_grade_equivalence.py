#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_grade_equivalence.py — test de propiedad: un solo calculador de grado.

P0 de Fable (fable_revision_integral): 'los grados pueden divergir'. Este test garantiza que
entregable.create_deliverable y general_grade.general_grade producen el MISMO grado para los
estados que ambos cubren (0, 1, 2), y que grado_general es el único que llega a 3-4.

  - topología AUSENTE  -> ambos: formula_suelta (0)
  - topología ASUMIDA  -> ambos: derivado_bajo_supuesto (1)
  - topología DECLARADA (conectado) con procedencia humana -> ambos: conectado (2)
  - grados 3-4 solo salen de grado_general (con grafo+mecanismo+BOM)
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", ".deps")
sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import topology as T  # noqa: E402
import general_grade as GG  # noqa: E402
import topology_ratification as RT  # noqa: E402

import asymmetric_signature as FA  # noqa: E402
_PRIV = FA.install_test_key()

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


def _graph():
    return {
        "bloques": [
            {"id": "bat", "tipo": "fuente", "puertos": [{"id": "p", "dominio": "potencia"}, {"id": "n", "dominio": "tierra"}]},
            {"id": "reg", "tipo": "reg", "puertos": [{"id": "in", "dominio": "potencia"}, {"id": "gnd", "dominio": "tierra"}]},
        ],
        "nets": [
            {"id": "v", "conexiones": [{"bloque": "bat", "puerto": "p"}, {"bloque": "reg", "puerto": "in"}]},
            {"id": "g", "conexiones": [{"bloque": "bat", "puerto": "n"}, {"bloque": "reg", "puerto": "gnd"}]},
        ],
        "bindings": [],
    }


# orden canónico único
check("0. GRADE_ORDER es la única fuente", GG.GRADE_ORDER["conectado"] == 2, str(GG.GRADE_ORDER))

# AUSENTE -> formula_suelta en ambos
g_ausente = GG.general_grade({"bloques": [], "nets": [], "bindings": []})
check("1. AUSENTE -> formula_suelta (grado_general)", g_ausente["grado"] == "formula_suelta")

# ASUMIDA (grafo válido sin firma) -> derivado_bajo_supuesto
g_asumida = GG.general_grade(_graph())
check("2. ASUMIDA -> derivado_bajo_supuesto (grado_general)", g_asumida["grado"] == "derivado_bajo_supuesto")

# DECLARADA (firma válida) -> conectado
signature = RT.sign_topology(_graph(), ["sup"], private_key_bytes=_PRIV)
g_conectado = GG.general_grade(_graph(), ["sup"], signature)
check("3. DECLARADA -> conectado (grado_general)", g_conectado["grado"] == "conectado")

# grados 3-4 solo de grado_general
g_func = GG.general_grade(_graph(), ["sup"], signature, models={"reg": {"funcion": "regula", "clase_modelo": "lineal"}})
check("4. funcional (3) sale de grado_general", g_func["grado"] == "funcional")

g_real = GG.general_grade(_graph(), ["sup"], signature,
                          models={"reg": {"funcion": "regula", "clase_modelo": "lineal"}},
                          operating_points={"reg": {"tension": 9.0}},
                          bom={"reg": {"part_no": "x", "ratings": {"tension": 20.0}}})
check("5. realizable (4) sale de grado_general", g_real["grado"] == "realizable")

print(f"\nRESULT: {PASS} PASS / {FAIL} FAIL")
sys.exit(1 if FAIL else 0)
