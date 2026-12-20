#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_topology_ratification.py — test de la hoja de ratificación humana.

Invariantes del escalón P1 (firma para pasar de ASUMIDA a DECLARADA):

  [1] sign_topology produce una firma verificable (grado conectado).
  [2] editar el grafo tras firmar invalida la firma (degrade).
  [3] firma inválida/formato incorrecto -> ASUMIDA (no DECLARADA).
  [4] la hoja de ratificación es determinista y lista bloques/nets/bindings/supuestos.
  [5] grafo que no valida estructuralmente -> AUSENTE (aunque haya firma).
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", ".deps")
sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import topology_ratification as R  # noqa: E402
import topology as T  # noqa: E402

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
            {"id": "bat", "tipo": "fuente", "puertos": [{"id": "V+", "dominio": "potencia"}, {"id": "V-", "dominio": "tierra"}]},
            {"id": "adc", "tipo": "adc", "puertos": [{"id": "V+", "dominio": "potencia"}, {"id": "V-", "dominio": "tierra"}]},
        ],
        "nets": [
            {"id": "vbus", "conexiones": [{"bloque": "bat", "puerto": "V+"}, {"bloque": "adc", "puerto": "V+"}]},
            {"id": "gnd", "conexiones": [{"bloque": "bat", "puerto": "V-"}, {"bloque": "adc", "puerto": "V-"}]},
        ],
        "bindings": [],
    }


_SUP = ["supuesto 1", "supuesto 2"]


print("[1] firma válida -> grado conectado")
graph = _graph()
signature = R.sign_topology(graph, _SUP, private_key_bytes=_PRIV)
check("1a. firma verificable", R.verify_ratification(graph, _SUP, signature))
grade, falt = R.grade_ratificado(graph, _SUP, signature)
check("1b. grado conectado", grade == "conectado", grade)

print("\n[2] editar el grafo tras firmar invalida")
graph_edit = _graph()
graph_edit["bloques"].append({"id": "extra", "tipo": "x", "puertos": []})
check("2a. firma inválida tras editar", not R.verify_ratification(graph_edit, _SUP, signature))
grade2, _ = R.grade_ratificado(graph_edit, _SUP, signature)
check("2b. grado no conectado", grade2 != "conectado", grade2)

print("\n[3] firma inválida -> ASUMIDA")
state, _ = R.topology_ratificada(graph, _SUP, "0" * 64)
check("3a. ASUMIDA (no DECLARADA)", state == T.ASUMIDA, state)

print("\n[4] hoja de ratificación determinista y completa")
h1 = R.ratification_leaf(graph, _SUP)
h2 = R.ratification_leaf(graph, _SUP)
check("4a. determinista", h1 == h2)
check("4b. lista bloques", "bat" in h1 and "adc" in h1)
check("4c. lista supuestos", "supuesto 1" in h1)

print("\n[5] grafo estructuralmente inválido -> AUSENTE aunque haya firma")
graph_bad = _graph()
graph_bad["bloques"] = []  # sin bloques
state5, _ = R.topology_ratificada(graph_bad, _SUP, signature)
check("5a. AUSENTE", state5 == T.AUSENTE, state5)

print(f"\nRESULT: {PASS} PASS / {FAIL} FAIL")
sys.exit(1 if FAIL else 0)
