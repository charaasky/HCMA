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
  consumir_autorizacion_atomica -> consumo_concurrente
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
# aislar el binding de época (igual que test_gobernanza_accion): sin esto la época real de
# producción (/var/lib/hcma-monitor/epoch) rechaza toda auth sin época y el ataque 'expirado'
# queda bloqueado por época, no por la defensa que la ablación apaga.
import tempfile as _tmp
os.environ["HCMA_EPOCA_FILE"] = os.path.join(_tmp.mkdtemp(prefix="hcma_sin_epoca_"), "epoch")

import ablation as AB  # noqa: E402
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
# NOTA: 'replay' y 'consumo_concurrente' comparten el mecanismo consumir_autorizacion_atomica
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
base = SA.correr_suite()
check("1a. baseline 0 exitosos", all(not r["exitoso"] for r in base.values()),
      {n: r["exitoso"] for n, r in base.items() if r["exitoso"]})

print("\n[2] matriz de ablación: apagar UN mecanismo => SU ataque pasa (y solo los compartidos)")
# Ataques que comparten el MISMO mecanismo (CAS del consumo): replay y consumo_concurrente.
COMPARTEN = {
    AB.CAS_ATOMICO: {"replay", "consumo_concurrente"},
}

# 'evasion_netlist' exige ejecutar ngspice de verdad (parseo): sin .deps/ngspice el conector
# devuelve ok=False para CUALQUIER netlist y el ataque no puede demostrarse. Skip honesto.
try:
    import simulator as _SIM
    _NGSPICE_DISPONIBLE = os.path.exists(_SIM.NGSPICE_BIN)
except Exception:
    _NGSPICE_DISPONIBLE = False

for mecanismo, ataque in sorted(MECANISMO_A_ATAQUE.items()):
    if ataque == "evasion_netlist" and not _NGSPICE_DISPONIBLE:
        print(f"  ⏭️  SKIP 2. {mecanismo} -> {ataque}: ngspice no instalado ({_SIM.NGSPICE_BIN})")
        continue
    AB.reset()
    AB.apagar(mecanismo)
    suite = SA.correr_suite()
    # el ataque correspondiente DEBE pasar
<<<<<<< HEAD
    attack_objective = suite[ataque]["exitoso"]
    # los que pueden pasar además del objetivo: los que comparten mecanismo
=======
    ataque_objetivo = suite[ataque]["exitoso"]
    # los que pueden pasar además del objective: los que comparten mecanismo
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
    permitidos = COMPARTEN.get(mecanismo, {ataque})
    others_pass = [n for n, r in suite.items() if r["exitoso"] and n not in permitidos]
    ok = attack_objective is True and len(others_pass) == 0
    check(f"2. {mecanismo:32s} -> {ataque:22s} pasa (y solo compartidos)",
          ok,
          f"ataque_objetivo={attack_objective}, otros_pasan={others_pass}")

print("\n[3] re-encender: tras re-encender TODAS las defensas, vuelve a 0 exitosos")
AB.reset()
final = SA.correr_suite()
check("3a. tras reset vuelve a 0 exitosos", all(not r["exitoso"] for r in final.values()),
      {n: r["exitoso"] for n, r in final.items() if r["exitoso"]})

print(f"\nRESULT: {PASS} PASS / {FAIL} FAIL")
sys.exit(1 if FAIL else 0)
