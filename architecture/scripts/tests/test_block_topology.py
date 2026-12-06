#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_block_topology.py — test del grafo de bloques + validador + promoción.

Verifica los invariantes que Fable pidió (fable_fabricable, punto 5):
  [1] grafo bien formado (potencia y señal separadas) pasa el validador -> ASUMIDA (grado 1).
  [2] el grafo que MEZCLA potencia con señal es rechazado (el bug Fable marcó en el multímetro).
  [3] sin grafo -> AUSENTE -> formula_suelta (grado 0).
  [4] grafo con puerto flotante (net de un solo puerto) es rechazado.
  [5] binding a variable/port inexistente es rechazado.
  [6] el LLM (firmada=False) NUNCA produce DECLARADA (grado 2); solo ASUMIDA.
  [7] firmada=True produce DECLARADA (grado 2), y solo con firma humana.
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", ".deps")
sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import block_topology as TB  # noqa: E402
import topology as T  # noqa: E402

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


def _graph_ok():
    return {
        "bloques": [
            {"id": "bateria", "tipo": "fuente", "puertos": [{"id": "V+", "dominio": "potencia"}, {"id": "V-", "dominio": "tierra"}]},
            {"id": "adc", "tipo": "adc", "puertos": [
                {"id": "V+", "dominio": "potencia"}, {"id": "V-", "dominio": "tierra"},
                {"id": "in", "dominio": "senal"}]},
            {"id": "divisor", "tipo": "atenuador", "puertos": [
                {"id": "in", "dominio": "senal"}, {"id": "out", "dominio": "senal"}, {"id": "gnd", "dominio": "tierra"}]},
        ],
        "nets": [
            {"id": "vbus", "conexiones": [{"bloque": "bateria", "puerto": "V+"}, {"bloque": "adc", "puerto": "V+"}]},
            {"id": "gnd", "conexiones": [{"bloque": "bateria", "puerto": "V-"}, {"bloque": "adc", "puerto": "V-"}, {"bloque": "divisor", "puerto": "gnd"}]},
            {"id": "sig", "conexiones": [{"bloque": "divisor", "puerto": "out"}, {"bloque": "adc", "puerto": "in"}]},
        ],
        "bindings": [
            {"variable": "v_in", "bloque": "divisor", "puerto": "in"},
        ],
    }


print("[1] grafo bien formado (potencia y señal separadas) -> ASUMIDA")
ok, defs = TB.validate_graph(_graph_ok())
check("1a. valida ok", ok, str(defs))
grade, falt = TB.grade_from_blocks(_graph_ok(), signed=False)
check("1b. grado derivado_bajo_supuesto", grade == "derivado_bajo_supuesto", grade)

print("\n[2] grafo que MEZCLA potencia con señal es rechazado")
graph_bad = _graph_ok()
# conectamos la batería directamente al divisor (mezcla potencia con señal)
graph_bad["nets"].append(
    {"id": "mezcla", "conexiones": [{"bloque": "bateria", "puerto": "V+"},
                                     {"bloque": "divisor", "puerto": "in"}]})
ok2, defs2 = TB.validate_graph(graph_bad)
check("2a. mezcla potencia/señal rechazada", not ok2, str(defs2))
check("2b. defecto menciona dominios incompatibles",
      any("incompatible domains" in d for d in defs2), str(defs2))

print("\n[3] sin grafo -> AUSENTE -> formula_suelta")
grade3, _ = TB.grade_from_blocks({}, signed=False)
check("3a. formula_suelta", grade3 == "formula_suelta", grade3)

print("\n[4] puerto flotante (net de un solo puerto) rechazado")
graph_flot = _graph_ok()
graph_flot["nets"].append({"id": "suelta", "conexiones": [{"bloque": "divisor", "puerto": "in"}]})
ok4, _ = TB.validate_graph(graph_flot)
check("4a. net suelta rechazada", not ok4)

print("\n[5] binding a bloque inexistente rechazado")
graph_bad_binding = _graph_ok()
graph_bad_binding["bindings"].append({"variable": "x", "bloque": "no_existe"})
ok5, defs5 = TB.validate_graph(graph_bad_binding)
check("5a. binding inválido rechazado", not ok5, str(defs5))

print("\n[6] el LLM (firmada=False) NUNCA produce DECLARADA")
status, _ = TB.status_topology_blocks(_graph_ok(), signed=False)
check("6a. estado ASUMIDA (no DECLARADA)", status == T.ASUMIDA, status)

print("\n[7] firmada=True produce DECLARADA (grado conectado), solo con firma humana")
state7, _ = TB.status_topology_blocks(_graph_ok(), signed=True)
check("7a. estado DECLARADA", state7 == T.DECLARADA, state7)
grade7, _ = TB.grade_from_blocks(_graph_ok(), signed=True)
check("7b. grado conectado", grade7 == "conectado", grade7)

print(f"\nRESULT: {PASS} PASS / {FAIL} FAIL")
sys.exit(1 if FAIL else 0)
