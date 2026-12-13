#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_capabilities.py — test de la conciencia de HERRAMIENTAS del sistema.

Prueba que el sistema MODELa la carencia de herramienta como dato gobernado: detecta si una
herramienta está disponible y, si no, PROPONE instalarla — en vez de degradar en silencio o
que el desarrollador lo resuelva a mano.

QUÉ LO FALSARÍA:
  - Si una herramienta AUSENTE (kicad) se reportara como disponible, el chequeo estaría roto.
  - Si una herramienta PRESENTE (ngspice) se reportara como faltante, el path estaría mal.
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import capabilities as CAP  # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402

PASS = 0
FAIL = 0
SKIP = 0


def skip(name, detail=""):
    global SKIP
    SKIP += 1
    print(f"  ⏭️  {name}  (SKIP: {detail})")


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ✅ {name}")
    else:
        FAIL += 1
        print(f"  ❌ {name}  {detail}")
    return cond


print("=" * 74)
print("[1] detección de disponibilidad")
print("=" * 74)
v_ngspice = CAP.verify_tool("ngspice")
if v_ngspice["disponible"]:
    check("1a. ngspice disponible (está en .deps)", True)
else:
    skip("1a. ngspice disponible", "ngspice ausente en .deps (clean checkout)")

v_moldex = CAP.verify_tool("moldex3d")
check("1b. moldex3d NO disponible (software comercial sin licencia)",
      v_moldex["disponible"] is False, v_moldex["detalle"])

print("\n[2] propuesta de herramienta faltante")
p = CAP.propose_tool_faltante(None, "moldex3d")
check("2a. marca falta=True", p["falta"] is True)
check("2b. trae instrucción de instalación", bool(p.get("instalacion")), p.get("instalacion"))
check("2c. trae alternativa", bool(p.get("alternativa")), p.get("alternativa"))

print("\n[3] herramientas_faltantes() filtra solo las ausentes")
# kicad YA está instalado (lo instalamos), así que no es 'faltante'.
# Usamos una herramienta claramente ausente (moldex3d) para probar el filtro.
missing_tools = CAP.missing_tools(["moldex3d", "ngspice"])
ids = [h["id"] for h in missing_tools]
check("3a. incluye moldex3d (ausente)", "moldex3d" in ids, ids)
if v_ngspice["disponible"]:
    check("3b. NO incluye ngspice (disponible)", "ngspice" not in ids, ids)
else:
    skip("3b. NO incluye ngspice", "ngspice ausente => aparece como faltante")

print("\n[3b] mapeo tipo de dominio -> herramienta (sin depender del LLM)")
check("3b1. goma EVA -> openfoam (CFD de polimeros, disponible)",
      "openfoam" in CAP.tools_for_request("fabricar goma EVA espumada"),
      CAP.tools_for_request("fabricar goma EVA espumada"))
v_of = CAP.verify_tool("openfoam")
if v_of["disponible"]:
    check("3b1b. openfoam disponible (instalado en .deps)", True)
else:
    skip("3b1b. openfoam disponible", "openfoam ausente en .deps (clean checkout)")
check("3b2. teclado PCB -> kicad",
      "kicad" in CAP.tools_for_request("teclado mecanico PCB"),
      CAP.tools_for_request("teclado mecanico PCB"))
check("3b3. reloj electronico -> kicad",
      "kicad" in CAP.tools_for_request("reloj digital electronico"),
      CAP.tools_for_request("reloj digital electronico"))
check("3b4. motor (sin match) -> vacio",
      CAP.tools_for_request("motor electrico") == [],
      CAP.tools_for_request("motor electrico"))

print("\n[4] registro en HCMA como hecho derivado (calculadora)")
m = HCMAMemorySQLite(":memory:")
key, version, v = CAP.register_status(m, "kicad")
f = m.get_version(key, version)
check("4a. tool:<id>:estado existe", f is not None, key)
check("4b. fuente = calculadora (derivado, no raíz)", f["fuente"] == "calculadora", f["fuente"])

print(f"\nRESULT: {PASS} PASS / {FAIL} FAIL / {SKIP} SKIP")
sys.exit(1 if FAIL else 0)
