#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_general_grade.py — test del integrador de escalones.

Verifica que grado_general devuelve el escalón correcto según qué datos se proveen, SIN
saltarse niveles:
  [1] grafo inválido -> formula_suelta (0)
  [2] grafo válido sin firma -> derivado_bajo_supuesto (1)
  [3] grafo firmado (firma válida) -> conectado (2)
  [4] + modelos de mecanismo cubiertos -> funcional (3)
  [5] + BOM/ratings -> realizable (4)
  [6] fabricable (5) nunca se alcanza por software (lo declara)
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", ".deps")
sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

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


def _graph_valid():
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


_SUP = ["supuesto"]


print("[1] grafo inválido -> formula_suelta")
check("1a.", GG.general_grade({"bloques": [], "nets": [], "bindings": []})["grado"] == "formula_suelta")

print("\n[2] grafo válido sin firma -> derivado_bajo_supuesto")
g = _graph_valid()
check("2a.", GG.general_grade(g)["grado"] == "derivado_bajo_supuesto")

print("\n[3] grafo firmado -> conectado")
signature = RT.sign_topology(g, _SUP, private_key_bytes=_PRIV)
check("3a.", GG.general_grade(g, _SUP, signature)["grado"] == "conectado")

print("\n[4] + mecanismo cubierto -> funcional")
model_values = {"reg": {"funcion": "regula", "clase_modelo": "lineal"}}
check("4a.", GG.general_grade(g, _SUP, signature, models=model_values)["grado"] == "funcional")

print("\n[5] + BOM/ratings -> realizable")
points = {"reg": {"tension": 9.0}}
bom = {"reg": {"part_no": "x", "ratings": {"tension": 20.0}}}
check("5a.", GG.general_grade(g, _SUP, signature, models=model_values,
      operating_points=points, bom=bom)["grado"] == "realizable")

print("\n[6] fabricable (5) declarado como NO software")
r6 = GG.general_grade(g, _SUP, signature, models=model_values, operating_points=points, bom=bom)
check("6a. tope es realizable (4), no fabricable", r6["grado"] == "realizable")
check("6b. declara evidencia física", any(k in " ".join(r6["falta_para_subir"]).lower()
      for k in ("evidencia", "fisica", "física", "layout", "medicion", "medición")),
      str(r6["falta_para_subir"]))

print(f"\nRESULT: {PASS} PASS / {FAIL} FAIL")
sys.exit(1 if FAIL else 0)
