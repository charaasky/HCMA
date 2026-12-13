#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_domain_pipeline.py — test del pipeline genérico de creación de dominio.

Verifica el flujo unificado (candidata -> humano -> impl -> evaluar -> activo) para UN dominio
de ejemplo mínimo (doblar), sin hardcode de dominio: toda spec candidata/canónica/impl se
inyecta. Invariantes:

  [1] Candidata autor=modelo queda UNVERIFIED (no canónica).
  [2] Solo un humano (register_spec fuente ingeniero) vuelve canónica la spec.
  [3] La impl se propone SIEMPRE unverified y compila en sandbox.
  [4] evaluar con tests dorados + fuente registrada => ok canónico (grado 'canonico').
  [5] SIN fuente registrada => el ok degrada a 'conforme'.
  [6] Una impl mentirosa NO pasa evaluar; no se activa.
  [7] 'modelo' nunca aparece como fuente autoritativa.
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import domain_pipeline as PD  # noqa: E402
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


# ── dominio de ejemplo genérico "doble" (sin dominio físico específico) ──────
def _candidate_spec():
    return {
        "nombre": "doble",
        "autor": "modelo",
        "inputs": [{"name": "x", "question": "número", "unit": "1"}],
        "formulas": ["y = 2*x (álgebra, deducible)"],
        "dimensiones": {"y": "1"},
        "ranges": {"y": (-100.0, 100.0)},
        "fuentes_citadas": [],
        "lookup_queries": [],
    }


def _canonical_spec():
    return {
        "nombre": "doble",
        "outputs": [{"nombre": "y", "tolerancia": {"tipo": "abs", "valor": 1e-6}}],
        "tests_dorados": [
            {"id": "cero", "inputs": {"x": 0}, "esperado": {"y": 0},
             "fuente": ["fuente:algebra_doble"]},
            {"id": "tres", "inputs": {"x": 3}, "esperado": {"y": 6},
             "fuente": ["fuente:algebra_doble"]},
        ],
    }


def _impl_buena():
    return "def calcular(inputs):\n    return {'y': inputs['x'] * 2}\n"


def _impl_mentirosa():
    return "def calcular(inputs):\n    return {'y': inputs['x'] * 3}\n"


print("[1] pipeline genérico: candidata -> humano -> impl -> evaluar -> activo")
m = mem()
r = PD.create_domain(m, request="doblar un número", spec_candidata=_candidate_spec(),
                     spec_canonica=_canonical_spec(), implementation_code=_impl_buena(),
                     test_source={"algebra_doble": ("tabla_fabricante", "álgebra elemental")})
check("1a. did normalizado", r["did"] == "doble", r["did"])
check("1b. candidata autor=modelo", r["candidata"]["autor"] == "modelo")
check("1c. candidata unverified", m.current(f"dominio:{r['did']}:candidata") is None)
check("1d. spec canónica (humano)", m.current(f"skill:{r['did']}:spec") is not None)
check("1e. evaluar todos_ok", r["pasos"]["evaluar"].get("todos_ok") is True)
check("1f. activo", r["activo"] is True)

print("\n[2] grado 'canonico' con fuente; 'conforme' sin fuente (el oráculo manda)")
check("2a. con fuente => canonico", r["grado"] == "canonico", r["grado"])
m2 = mem()
# spec canónica SIN fuentes en ningún test => ok queda conforme
spec_without_source = {
    "nombre": "doble",
    "outputs": [{"nombre": "y", "tolerancia": {"tipo": "abs", "valor": 1e-6}}],
    "tests_dorados": [
        {"id": "cero", "inputs": {"x": 0}, "esperado": {"y": 0}},
        {"id": "tres", "inputs": {"x": 3}, "esperado": {"y": 6}},
    ],
}
r2 = PD.create_domain(m2, request="doblar", spec_candidata=_candidate_spec(),
                      spec_canonica=spec_without_source, implementation_code=_impl_buena(),
                      test_source=None)
check("2b. sin fuente => conforme", r2["grado"] == "conforme", r2["grado"])

print("\n[3] impl mentirosa NO pasa evaluar; no se activa")
m3 = mem()
r3 = PD.create_domain(m3, request="doblar", spec_candidata=_candidate_spec(),
                      spec_canonica=_canonical_spec(), implementation_code=_impl_mentirosa(),
                      test_source={"algebra_doble": ("tabla_fabricante", "álgebra")})
check("3a. todos_ok False", r3["pasos"]["evaluar"].get("todos_ok") is False)
check("3b. no se activa", r3["activo"] is False)

print("\n[4] 'modelo' nunca autoritativo")
m4 = mem()
PD.create_domain(m4, request="doblar", spec_candidata=_candidate_spec(),
                 spec_canonica=_canonical_spec(), implementation_code=_impl_buena(),
                 test_source={"algebra_doble": ("tabla_fabricante", "álgebra")})
n_model = sum(1 for k in m4.keys("") if (f := m4.current(k)) and f["verified"]
               and f["fuente"] == "modelo")
check("4a. cero hechos verified source=modelo", n_model == 0, f"{n_model}")

print(f"\nRESULT: {PASS} PASS / {FAIL} FAIL")
sys.exit(1 if FAIL else 0)
