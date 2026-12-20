#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_objective.py — test de falsación de OBJETIVO/SUB-OBJETIVO (P0-2/P0-3 de Fable).

QUÉ LO FALSARÍA:
  - Si editar el CRITERIO de aceptación no invalidara la firma (oráculo autoproclamado).
  - Si el estado se pudiera marcar 'resuelto' sin check determinista.
  - Si una necesidad sin autorización no bloqueara.
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import asymmetric_signature as FA  # noqa: E402
_PRIV = FA.install_test_key()
import objective as OBJ  # noqa: E402
import action_governance as GA  # noqa: E402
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


print("=" * 74)
print("[1] criterio CONGELADO: se firma antes; editar lo invalida")
print("=" * 74)
obj = OBJ.build_objective(
    "eva", "simular espumado", "producir sim verificada", "densidad ±10%",
    subobjetivos=["modelo", "datos"])
f = OBJ.sign_objective(obj, private_key_bytes=_PRIV)
check("1a. firma válida sobre criterio original", OBJ.verify_objective(obj, f))
obj_edit = OBJ.build_objective(
    "eva", "simular espumado", "producir sim verificada", "densidad ±5%",
    subobjetivos=["modelo", "datos"])
check("1b. editar criterio invalida la firma", not OBJ.verify_objective(obj_edit, f))

print("\n[2] sin firma => bloqueado (criterio no congelado)")
m = mem()
e = OBJ.objective_status(m, obj, "firma_invalida", lambda sid: {"paso": False})
check("2a. sin firma válida => bloqueado", e["estado"] == OBJ.BLOCKED, e)

print("\n[3] estado DERIVADO: 'resuelto' SOLO con check determinista + EVIDENCIA atada")
# P0 fail-open corregido (Fable): paso=True SIN evidencia => NO resuelto (en_curso)
e_no_evid = OBJ.objective_status(m, obj, f, lambda sid: {"paso": True})
check("3a. paso=True SIN evidencia_hash => NO resuelto (fail-open cerrado)",
      e_no_evid["estado"] == OBJ.EN_CURSO, e_no_evid)
# con evidencia atada => resuelto
for sid in ("modelo", "datos"):
    OBJ.register_evidence(m, obj, f, sid, "evid1")
e_res = OBJ.objective_status(m, obj, f, lambda sid: {"paso": True, "evidencia_hash": "evid1"})
check("3b. con evidencia atada => resuelto", e_res["estado"] == OBJ.RESUELTO, e_res)
e_cur = OBJ.objective_status(m, obj, f, lambda sid: {"paso": False})
check("3c. check False => en_curso", e_cur["estado"] == OBJ.EN_CURSO, e_cur)

print("\n[4] necesidad sin autorizar => bloqueado (resultado de PRIMERA CLASE)")
m2 = mem()
GA.declare_need(m2, "modelo", "openfoam", "simular", GA.EXTERNAL_RISK)
e_bloq = OBJ.objective_status(m2, obj, f, lambda sid: {"paso": True})
check("4a. necesidad abierta => bloqueado", e_bloq["estado"] == OBJ.BLOCKED, e_bloq)
check("4b. lista qué falta", len(e_bloq["faltan_autorizacion"]) > 0, e_bloq["faltan_autorizacion"])

print("\n[5] P1: evidencia ATADA al objetivo firmado (anti reuso de evidencia de otra corrida)")
m3 = mem()
# el verificador devuelve un evidencia_hash: el cierre SOLO vale si está atada a este objetivo
check("5a. verificar() devuelve evidencia_hash sin registrar => NO cierra (en_curso)",
      OBJ.objective_status(m3, obj, f, lambda sid: {"paso": True, "evidencia_hash": "abc"})["estado"] == OBJ.EN_CURSO)
# registrar la evidencia atada -> ahora sí cierra
OBJ.register_evidence(m3, obj, f, "modelo", "abc", tool="ngspice")
OBJ.register_evidence(m3, obj, f, "datos", "abc", tool="ngspice")
check("5b. evidencia ATADA => cierra",
      OBJ.objective_status(m3, obj, f, lambda sid: {"paso": True, "evidencia_hash": "abc"})["estado"] == OBJ.RESUELTO)

print("\n[5-c] evidencia de OTRO objetivo NO sirve para este (anti reuso)")
m4 = mem()
# objetivo con criterio DISTINTO (mismo id, distinto criterio) -> distinto objetivo_hash
obj2 = OBJ.build_objective("eva", "simular espumado", "producir sim verificada", "densidad ±20%",
                               subobjetivos=["modelo", "datos"])
f2 = OBJ.sign_objective(obj2, private_key_bytes=_PRIV)
# registramos evidencia bajo obj2
OBJ.register_evidence(m4, obj2, f2, "modelo", "abc", tool="ngspice")
# pero evaluamos con obj (el original): la evidencia NO está atada al hash de obj
check("5c. evidencia registrada bajo OTRO criterio no cierra ESTE objetivo",
      OBJ.objective_status(m4, obj, f, lambda sid: {"paso": True, "evidencia_hash": "abc"})["estado"] == OBJ.EN_CURSO)

print("\n[5-d] register_evidence con firma INVÁLIDA => None (no registra)")
r = OBJ.register_evidence(m4, obj, "firma_mala", "modelo", "abc")
check("5d. firma inválida => register_evidence devuelve None", r is None, r)

print("\n[6] separación de dominios: firma de un dominio NO verifica bajo otro")
sig_objetivo = OBJ.sign_objective(obj, private_key_bytes=_PRIV)
check("6a. firma 'objetivo' NO verifica como 'manifiesto'",
      not FA.verify("manifiesto", obj, sig_objetivo))
check("6b. firma 'objetivo' NO verifica como 'procedencia'",
      not FA.verify("procedencia", {"did": "x", "pedido": "p", "spec": {}}, sig_objetivo))
check("6c. firma 'objetivo' NO verifica como 'topologia'",
      not FA.verify("topologia", {"grafo": {}, "supuestos": []}, sig_objetivo))

print(f"\nRESULT: {PASS} PASS / {FAIL} FAIL")
sys.exit(1 if FAIL else 0)
