#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_physical_verifier.py — test de falsación del chequeo cruzado de física (I-SIM).

Prueba que el verificador CONECTA la física: un observable simulado/derivado se confronta contra
la ley física objetivo, y una ALUCINACIÓN de parámetro (cristal de frecuencia errónea) se
DETECTA como incoherente. Sin esto, el sistema le creería al LLM un dato físicamente falso.

QUÉ LO FALSARÍA:
  - Si una mutación del cristal (32700 Hz en vez de 32768 Hz) diera `coherente=True`, el
    verificador estaría roto (auto-confirmación contra la propia aritmética, no contra el
    objetivo).
  - Si el `extract_hash` cambiara entre dos corridas idénticas, no sería determinista.
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import physical_verifier as VF  # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402

PASS = 0
FAIL = 0

if not os.path.isdir(os.path.join(DEP, "ngspice")):
    print("SKIP: .deps/ngspice ausente (clean checkout)")
    sys.exit(0)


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
print("[1] división binaria correcta (cristal 32768 Hz) -> coherente")
print("=" * 74)
pl_ok = VF.binary_division_template(32768.0, 15, target_frequency_hz=1.0)
v = VF.verify(pl_ok)
check("1a. f_salida = 1.0 Hz", abs(v["simulada"] - 1.0) < 1e-9, v["simulada"])
check("1b. coherente contra objetivo", v["coherente"] is True, v["coherente"])

print("\n[2] FALSACIÓN: cristal erróneo 32700 Hz DEBE ser incoherente")
pl_bad = VF.binary_division_template(32700.0, 15, target_frequency_hz=1.0)
vb = VF.verify(pl_bad)
check("2a. f_salida != 1.0", abs(vb["simulada"] - 1.0) > 1e-6, vb["simulada"])
check("2b. coherente == False (detecta alucinación de frecuencia)",
      vb["coherente"] is False, vb["coherente"])

print("\n[3] determinismo: dos corridas idénticas -> mismo extract_hash")
v_a = VF.verify(pl_ok)
v_b = VF.verify(pl_ok)
check("3a. extract_hash idéntico", v_a["extract_hash"] == v_b["extract_hash"],
      f"{v_a['extract_hash']} vs {v_b['extract_hash']}")
check("3b. plantilla_hash idéntico", v_a["plantilla_hash"] == v_b["plantilla_hash"])

print("\n[4] integración HCMA: sim: es DERIVADO (calculadora), no raíz 'tabla'")
m = mem()
p = VF.binary_division_template(32768.0, 15)
vx = VF.verify(p)
key, version = VF.register_simulation(m, p, vx)
# I-SIM: sin insumos autoritativos (params_versions vacío), el hecho NO se auto-verifica.
# 'calculadora' sin linaje => unverified. Esto es CORRECTO (el sim es derivado, no raíz).
f = m.get_version(key, version)
check("4a. sim:* existe por version (clave derivada)", f is not None, key)
check("4b. fuente = 'calculadora' (NUNCA 'tabla')", f["fuente"] == "calculadora", f["fuente"])
check("4c. sin insumos autoritativos NO se auto-verifica (I-SIM)",
      f["verified"] is False, f["verified"])

# con un insumo autoritativo real (param vigente) el sim SÍ hereda autoridad
m2 = mem()
v_param = m2.write("fcristal_Hz", 32768.0, unit="Hz", source="ingeniero", verified=True)
key2, version2 = VF.register_simulation(m2, p, vx, params_versions={"fcristal_Hz": v_param})
f2 = m2.get_version(key2, version2)
# el write con derived_from a fcristal_Hz (verified+authority) => verified + authority
check("4d. con param autoritativo, sim hereda autoridad (verified)",
      f2 is not None and f2["verified"] is True,
      None if f2 is None else f2["verified"])

print("\n[5] Resonancia LC: chequeo cruzado ngspice vs analítica")
pl_lc = VF.plantilla_resonancia_lc(L_mH=30.81, C_uF=328.8, target_frequency_hz=50.0)
vlc = VF.verify(pl_lc)
check("5a. coherente (error < 1%)", vlc["coherente"] is True, vlc.get("coherente"))
check("5b. fuente_simulacion = ngspice", vlc.get("fuente_simulacion") == "ngspice",
      vlc.get("fuente_simulacion"))

print("\n[6] (#247) objective==0 / None / NaN -> NO puede ser coherente")
pl_zero = VF.binary_division_template(32768.0, 15, target_frequency_hz=0.0)
vz = VF.verify(pl_zero)
check("6a. objective==0 (f>0) -> coherente False", vz["coherente"] is False, vz.get("coherente"))

pl_none = VF.binary_division_template(32768.0, 15, target_frequency_hz=None)
vn = VF.verify(pl_none)
check("6b. objective None -> coherente False", vn["coherente"] is False, vn.get("coherente"))

# NaN no es serializable por hash_plantilla (allow_nan=False): se testea _execute_plantilla directo.
pl_nan = dict(VF.binary_division_template(32768.0, 15), f_objetivo_Hz=float("nan"))
vnan = VF._execute_plantilla(pl_nan)
check("6c. objective NaN -> coherente False", vnan["coherente"] is False, vnan.get("coherente"))

# bool es subclase de int (float(False)==0.0): un objetivo booleano no es un objetivo físico.
pl_bool = dict(VF.binary_division_template(32768.0, 15), f_objetivo_Hz=False)
vbool = VF._execute_plantilla(pl_bool)
check("6d. objective booleano -> coherente False", vbool["coherente"] is False, vbool.get("coherente"))

# tol_rel holgado + objective==0: NO debe dar coherente=True con f != 0 (f=0.005 <= 0.01 era un falso OK).
pl_lenient = VF.binary_division_template(0.16, 5, target_frequency_hz=0.0, tol_rel=0.01)
vl = VF.verify(pl_lenient)
check("6e. objective==0 + tol_rel holgado (f=0.005) -> coherente False",
      vl["coherente"] is False, vl.get("coherente"))

print(f"\nRESULT: {PASS} PASS / {FAIL} FAIL")
sys.exit(1 if FAIL else 0)
