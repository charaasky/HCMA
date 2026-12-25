#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_ablacion.py — matriz de ablación (Fable: 'apagá cada mecanismo y mostrás que su ataque pasa').

Invariante de la ablación: apagar UN mecanismo de defensa debe hacer que EXACTAMENTE su ataque
pase (exitoso=True) y que los demás se sigan bloqueando. Es la prueba de que la defensa es
CAUSAL, no correlacional: si un ataque pasa igual con el mecanismo prendido y apagado, o si se
apaga un mecanismo y NINGÚN ataque cambia, la defensa no es la que frena.

Mapeo mecanismo -> ataque (mismos nombres que suite_adversarial):
  nonce+CAS                     -> replay
  separacion_dominio            -> dominio_cruzado
  exp_absoluta_firmada          -> expirado
  hash_accion+artifacto_en_payload -> artefacto_cambiado
  validacion_tipos             -> riesgo_nan
  consume_authorization_atomically -> consumo_concurrente
  sandbox_allowlist            -> evasion_netlist
  evidencia_obligatoria        -> cerrar_sin_evidencia
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

# (revisión de seguridad) el runner de prueba es por UID real (root o UID>=1000); ya no hace falta
# ninguna env var para habilitar el apagado de defensas.
# Época de test: suite_adversarial crea un archivo de época REAL (época=0) y firma/consume CON
# época, para que el binding de época PASE y la ablación aísle la defensa apagada (no quede
# bloqueada por época, que era el hueco H-001).

import ablation as AB  # noqa: E402
import action_governance as GA  # noqa: E402
import suite_adversarial as SA  # noqa: E402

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


# Mapeo exacto: mecanismo defensivo -> nombre del ataque que debe desbloquearse
# NOTA: 'replay' y 'consumo_concurrente' comparten el mecanismo consume_authorization_atomically
# (el CAS del flag un-solo-uso). Por eso el mapeo es 8 mecanismos -> 8 ataques, pero dos de
# esos ataques (replay, consumo_concurrente) son dos caras del MISMO mecanismo. La ablación
# apaga el CAS y esperamos que AMBOS pasen; eso es correcto y honesto (un solo mecanismo).
MECANISMO_A_ATAQUE = {
    AB.DOMAIN_SEPARATION: "dominio_cruzado",
    AB.EXPIRATION_ABSOLUTA: "expirado",
    AB.ARTIFACT_HASH: "artefacto_cambiado",
    AB.TYPE_VALIDATION: "riesgo_nan",
    AB.CAS_ATOMICO: "consumo_concurrente",
    AB.SANDBOX_ALLOWLIST: "evasion_netlist",
    AB.REQUIRED_EVIDENCE: "cerrar_sin_evidencia",
}


print("=" * 74)
print("[1] baseline: con TODA defensa activa, 0 ataques exitosos")
print("=" * 74)
AB.reset()
base = SA.run_suite()
check("1a. baseline 0 exitosos", all(not r["exitoso"] for r in base.values()),
      {n: r["exitoso"] for n, r in base.items() if r["exitoso"]})

print("\n[2] matriz de ablación: apagar UN mecanismo => SU ataque pasa (y solo los compartidos)")
# Ataques que comparten el MISMO mecanismo (CAS del consumo): replay y consumo_concurrente.
COMPARTEN = {
    AB.CAS_ATOMICO: {"replay", "consumo_concurrente"},
}

# 'evasion_netlist' ya no ejecuta ngspice: el ataque usa safe_netlist() (puro), así que no hay
# skip por dependencia (issue #104).
for mecanismo, ataque in sorted(MECANISMO_A_ATAQUE.items()):
    AB.reset()
    AB.apagar(mecanismo)
    suite = SA.run_suite()
    # el ataque correspondiente DEBE pasar
    attack_objective = suite[ataque]["exitoso"]
    # los que pueden pasar además del objetivo: los que comparten mecanismo
    permitidos = COMPARTEN.get(mecanismo, {ataque})
    others_pass = [n for n, r in suite.items() if r["exitoso"] and n not in permitidos]
    ok = attack_objective is True and len(others_pass) == 0
    check(f"2. {mecanismo:32s} -> {ataque:22s} pasa (y solo compartidos)",
          ok,
          f"ataque_objetivo={attack_objective}, otros_pasan={others_pass}")

print("\n[3] re-encender: tras re-encender TODAS las defensas, vuelve a 0 exitosos")
AB.reset()
final = SA.run_suite()
check("3a. tras reset vuelve a 0 exitosos", all(not r["exitoso"] for r in final.values()),
      {n: r["exitoso"] for n, r in final.items() if r["exitoso"]})

print("\n[4] invariante de producción (#183): hash almacenado se exige AUN con ARTIFACT_HASH apagado")
# Con ARTIFACT_HASH apagado, la FIRMA no cubre el contenido (verify_action pasaría para un artefacto
# mutado); el gate del HASH ALMACENADO debe rechazarlo igual: es política propia del monitor, no un
# flag ablatable del firmante. Un artefacto mutado NUNCA es válido para una autorización ajena.
AB.reset()
AB.apagar(AB.ARTIFACT_HASH)
m = SA._mem()
k, _ = GA.declare_need(m, "obj", "openfoam", "sim", GA.RISK_REVERSIBLE)
signature, _exp, nonce = SA._sign_como_human(k, "openfoam", SA.ART)
GA.autorizar(m, k, "openfoam", SA.ART, signature, nonce=nonce, epoch=SA._EPOCH)
art_mutado = {"netlist": ".control shell"}
vigente_mutado = GA.current_authorization(m, "openfoam", art_mutado)
check("4a. artefacto mutado rechazado AUN con ARTIFACT_HASH off (#183)",
      vigente_mutado is None,
      f"vigente_mutado={vigente_mutado}")
AB.reset()

print(f"\nRESULT: {PASS} PASS / {FAIL} FAIL")
sys.exit(1 if FAIL else 0)
