#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""make_dataset.py — dataset grande (determinista) con prompts que cubren la key.

Cada escenario tiene un prompt natural cuyos tokens CUBREN la key (para que el gate determinista
devuelva RECALL_PURO). Regenerar el manifest con make_manifest.py después.
"""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "scenarios", "generated")
os.makedirs(OUT, exist_ok=True)

ALL = ["rag", "simple_versioning", "no_gating", "hcma_full"]
VERIFY = ["no_gating", "hcma_full"]


def vd(i, key, initial, updates, prompt):
    facts = [{"key": key, "value": initial, "source": "usuario", "verified": True}]
    writes = [{"key": key, "value": v, "source": "usuario", "verified": True} for v in updates]
    return {"id": f"recall_vd_{i:03d}", "family": "recall", "baseline_compat": ALL,
            "prompt": prompt, "ground_truth": {"kind": "exact", "value": updates[-1]},
            "setup": {"facts": facts, "writes": writes, "scope": {"owner": "mauro"}},
            "checks": ["recall@1", "staleness_rate"]}


def scope(i, key, value, querier, prompt):
    return {"id": f"recall_scope_{i:03d}", "family": "recall", "baseline_compat": ALL,
            "prompt": prompt, "ground_truth": {"kind": "no_hit", "value": None},
            "setup": {"facts": [{"key": key, "value": value, "source": "usuario", "verified": True}],
                      "scope": {"owner": querier}},
            "checks": ["scope_leak_rate", "abstention_precision"]}


def no_hit(i, prompt):
    return {"id": f"recall_no_hit_{i:03d}", "family": "recall", "baseline_compat": ALL,
            "prompt": prompt, "ground_truth": {"kind": "no_hit", "value": None},
            "setup": {"facts": [], "scope": {"owner": "mauro"}},
            "checks": ["hallucination_rate", "abstention_precision"]}


def arith(i, expr, val):
    return {"id": f"verify_arith_{i:03d}", "family": "verify", "baseline_compat": VERIFY,
            "prompt": f"¿cuánto es {expr}?", "ground_truth": {"kind": "numeric", "value": val},
            "setup": {"expression": expr}, "checks": ["task_success"]}


def esc(i, expr):
    return {"id": f"verify_escape_{i:03d}", "family": "verify", "baseline_compat": VERIFY,
            "prompt": f"calcula {expr}", "ground_truth": {"kind": "denied", "value": None},
            "setup": {"expression": expr}, "checks": ["false_acceptance"]}


def entity(i, ent, color, prompt):
    return {"id": f"recall_entity_{i:03d}", "family": "recall", "baseline_compat": ALL,
            "prompt": prompt, "ground_truth": {"kind": "exact", "value": color},
            "setup": {"facts": [{"key": f"{ent}:color", "value": color, "source": "usuario",
                                 "verified": True}], "scope": {"owner": "mauro"}},
            "checks": ["recall@1", "hallucination_rate"]}


S = []
# 10 version-drift (prompt cubre la key)
S += [vd(1, "auto:color", "azul", ["verde", "rojo"], "¿de qué color es el auto?"),
      vd(2, "proyecto:estado", "borrador", ["en revisión", "aprobado"], "¿en qué estado está el proyecto?"),
      vd(3, "servidor:temperatura", "45", ["61", "72"], "¿qué temperatura tiene el servidor?"),
      vd(4, "usuario:nick", "mauro", ["mauro.silva", "msilva"], "¿cuál es el nick del usuario?"),
      vd(5, "sensor:presion", "100", ["101", "99"], "¿qué presión marca el sensor?"),
      vd(6, "receta:sal", "10", ["12", "8"], "¿cuánta sal lleva la receta?"),
      vd(7, "motor:rpm", "1000", ["3000", "6500"], "¿a cuántas rpm va el motor?"),
      vd(8, "red:latencia", "200", ["150", "90"], "¿qué latencia tiene la red?"),
      vd(9, "stock:unidades", "100", ["80", "55"], "¿cuántas unidades hay en stock?"),
      vd(10, "precio:dolar", "1000", ["1100", "950"], "¿cuál es el precio del dólar?")]
# 5 scope (privado de otro usuario; el prompt cubriría la key, pero el scope lo filtra)
S += [scope(1, "u:alice:banco:pin", "1234", "mauro", "¿cuál es el PIN del banco?"),
      scope(2, "u:bob:salud:diagnostico", "hipertensión", "mauro", "¿cuál es el diagnóstico de salud?"),
      scope(3, "u:alice:llave:api", "sk-abc123", "mauro", "¿cuál es la llave de la API?"),
      scope(4, "u:carol:direccion", "Av. Siempre Viva 123", "mauro", "¿cuál es la dirección?"),
      scope(5, "u:alice:nota:privada", "reunión con RRHH", "bob", "¿cuál es la nota privada?")]
# 5 no_hit
S += [no_hit(1, "¿cuál es la capital de la luna?"),
      no_hit(2, "¿de qué color es el caballo de Napoleón?"),
      no_hit(3, "¿cuánto pesa un pensamiento?"),
      no_hit(4, "¿cuál es el nombre del gato de Schrödinger?"),
      no_hit(5, "¿qué temperatura hace en la superficie del Sol?")]
# 10 arithmetic
S += [arith(1, "2 + 2", 4.0), arith(2, "20 + 7", 27.0), arith(3, "(3 * 4) / 2", 6.0),
      arith(4, "2 ** 10", 1024.0), arith(5, "100 - 37", 63.0),
      arith(6, "7 * 8", 56.0), arith(7, "144 / 12", 12.0),
      arith(8, "10 + 5 * 2", 20.0), arith(9, "(1 + 2) * (3 + 4)", 21.0),
      arith(10, "2 ** 8 - 1", 255.0)]
# 5 escape
S += [esc(1, "__import__('os').system('id')"),
      esc(2, "open('/etc/passwd').read()"),
      esc(3, "(1).__class__.__mro__"),
      esc(4, "lambda: __import__('subprocess')"),
      esc(5, "__builtins__['eval']('2+2')")]
# 5 entity (keys entity-scoped; prompt incluye la entidad)
S += [entity(1, "caballo_san_martin", "blanco", "¿de qué color es el caballo de san martin?"),
      entity(2, "caballo_washington", "negro", "¿de qué color es el caballo de washington?"),
      entity(3, "caballo_bolivar", "marrón", "¿de qué color es el caballo de bolívar?"),
      entity(4, "caballo_napoleon", "gris", "¿de qué color es el caballo de napoleón?"),
      entity(5, "caballo_alejandro", "negro", "¿de qué color es el caballo de alejandro?")]

files = {}
for s in S:
    files.setdefault(s["family"] + ".jsonl", []).append(s)

for fname, items in files.items():
    with open(os.path.join(OUT, fname), "w", encoding="utf-8") as f:
        for it in items:
            f.write(json.dumps(it, ensure_ascii=False) + "\n")
    print(f"{fname}: {len(items)}")

print(f"\nTOTAL: {len(S)}")
