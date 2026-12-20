#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_skill_builder.py — test de falsación del orquestador de skills (P0 corregido).

Prueba la NO-ESCALADA: el orquestador fabrica un skill CANDIDATO (autor=modelo) y la física
se usa SOLO como VETO (refutar absurdos), NUNCA como promoción. El grado máximo SIN firma humana
es 1 (derivado_bajo_supuesto). La canonicidad (>=2) exige firma humana.

QUÉ LO FALSARÍA:
  - Si un diseño correcto quedara 'canonico' sin firma humana, habría auto-promoción (P0).
  - Si una impl MENTIROSA (devuelve 999 Hz) pasara la evaluación, el veto no funciona.
  - Si una impl CONSTANTE con nombre de observable spoofeado ('f_salida_Hz' devuelto por un
    PLL/teclado) quedara 'canónico', el binding de cota sería explotable (P1 de Fable).
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import skill_builder as CS  # noqa: E402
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


DESIGN_OK = {
    "nombre": "reloj_electronico",
    "inputs": [{"name": "f_cristal_Hz", "question": "frecuencia", "unit": "Hz"}],
    "formulas": ["f_salida_Hz = f_cristal_Hz / 2^15"],
    "codigo_impl": "def calcular(inputs):\n"
                   "    f = float(inputs['f_cristal_Hz'])\n"
                   "    return {'f_salida_Hz': f / (2 ** 15)}\n",
    "tests_dorados": [
        {"id": "t1", "inputs": {"f_cristal_Hz": 32768.0}, "esperado": {"f_salida_Hz": 1.0}},
    ],
    "esquema": "cristal -> divisor -> display",
    "materiales": [["cristal_32k768", 1, "unidad"]],
    "dimensiones": {"aprox_pcb_mm": "120 x 80"},
    "lookup_queries": [],
}

# impl que devuelve 999 Hz (físicamente inviable, viola la cota de 1 Hz)
DISHONEST_DESIGN = dict(DESIGN_OK)
DISHONEST_DESIGN["codigo_impl"] = "def calcular(inputs):\n    return {'f_salida_Hz': 999.0}\n"

# impl CONSTANTE que devuelve exactamente 1.0 (hardcodea el valor, no calcula física)
CONSTANT_DESIGN = dict(DESIGN_OK)
CONSTANT_DESIGN["codigo_impl"] = "def calcular(inputs):\n    return {'f_salida_Hz': 1.0}\n"

# impl que PASA el veto (1.0 Hz dentro de cota) pero NO reconcilia los tests (esperado 2.0)
INCONSISTENT_DESIGN = dict(DESIGN_OK)
INCONSISTENT_DESIGN["codigo_impl"] = "def calcular(inputs):\n    return {'f_salida_Hz': 1.0}\n"
INCONSISTENT_DESIGN["tests_dorados"] = [
    {"id": "t1", "inputs": {"f_cristal_Hz": 32768.0}, "esperado": {"f_salida_Hz": 2.0}},
]


print("=" * 74)
print("[1] P0 corregido: diseño correcto queda CANDIDATO (grado 1), NO canónico")
print("=" * 74)
m = mem()
r = CS.build_skill(m, "diseñame un reloj", design=DESIGN_OK, use_llm=False)
check("1a. estado no_vetado (pasó el veto, NO 'verificado')",
      r["estado"] == "no_vetado", r["estado"])
check("1b. evaluar consistencia todos_ok", r["evaluar"]["todos_ok"] is True, r["evaluar"])
check("1c. grado <= 1 (derivado_bajo_supuesto), NO canonico",
      r["skill_grade"] == "derivado_bajo_supuesto", r["skill_grade"])
check("1d. veto de física pasa (1.0 Hz dentro de cota)", r["veto_fisica"]["ok"] is True,
      r["veto_fisica"])

print("\n[2] FALSACIÓN: impl mentirosa (999 Hz) VIOLA el veto físico")
m2 = mem()
r2 = CS.build_skill(m2, "reloj", design=DISHONEST_DESIGN, use_llm=False)
check("2a. veto_fisica NO pasa (999 Hz fuera de cota)", r2["veto_fisica"]["ok"] is False,
      r2["veto_fisica"])
check("2b. estado = inviable_fisicamente (no fabrica)", r2["estado"] == "inviable_fisicamente",
      r2["estado"])
check("2c. grado = derivado_bajo_supuesto (procedencia), el veto NO degrada el grado",
      r2["skill_grade"] == "derivado_bajo_supuesto", r2["skill_grade"])

print("\n[3] ADVERSARIAL (P1): impl CONSTANTE no sube de grado (no hay promoción)")
m3 = mem()
r3 = CS.build_skill(m3, "reloj", design=CONSTANT_DESIGN, use_llm=False)
check("3a. impl constante NO queda 'canónico' (techo grado 1)",
      r3["skill_grade"] != "canonico", r3["skill_grade"])

print("\n[4] sin impl (abstención) => declara sin_impl, no inventa")
m4 = mem()
d4 = dict(DESIGN_OK); d4["codigo_impl"] = ""
r4 = CS.build_skill(m4, "x", design=d4, use_llm=False)
check("4a. estado sin_impl", r4["estado"] == "sin_impl", r4["estado"])

print("\n[5] FALSACIÓN de coherencia: veto=True + evaluar=False => grado 1, NO 'desconocido'")
m5 = mem()
r5 = CS.build_skill(m5, "reloj", design=INCONSISTENT_DESIGN, use_llm=False)
check("5a. veto pasa (1.0 Hz dentro de cota)", r5["veto_fisica"]["ok"] is True, r5["veto_fisica"])
check("5b. evaluar consistencia False (esperado 2.0 != 1.0)",
      r5["evaluar"]["todos_ok"] is False, r5["evaluar"])
check("5c. grado = derivado_bajo_supuesto (NO 'desconocido')",
      r5["skill_grade"] == "derivado_bajo_supuesto", r5["skill_grade"])
check("5d. estado = candidato_con_inconsistencia_interna",
      r5["estado"] == "candidato_con_inconsistencia_interna", r5["estado"])

print("\n[6] ORTOGONALIDAD grado/veto (test que pide Fable): grado idéntico pase o falle el veto")
check("6a. grado idéntico con veto OK y veto FALLA (grado != f(veto))",
      r["skill_grade"] == r2["skill_grade"] == "derivado_bajo_supuesto",
      f"r={r['skill_grade']} r2={r2['skill_grade']}")
check("6b. lo que cambia con el veto es el ESTADO, no el grado",
      r["estado"] != r2["estado"], f"{r['estado']} vs {r2['estado']}")

print("\n[7] P0 'testbench no del agente': el veto se ata a FÍSICA CERRADA, no a tests_dorados")
check("7a. testbench_hash presente (derivado de cota de física, no del diseño)",
      bool(r.get("testbench_hash")), r.get("testbench_hash"))
check("7b. testbench_hash es ESTABLE (no depende de los tests_dorados del diseño)",
      r["testbench_hash"] == r2["testbench_hash"] == r5["testbench_hash"],
      f"{r['testbench_hash']} vs {r2['testbench_hash']}")

print("\n[8] REINTENTO GUIADO: el prompt incluye código previo + detalle del fallo")
p = CS._regen_prompt("diseñame un reloj",
                     [{"id": "t1", "inputs": {"f_cristal_Hz": 32768.0}, "esperado": {"f_salida_Hz": 2.0}}],
                     ["f_salida_Hz = f_cristal_Hz / 2^15"], 2,
                     code_previo="def calcular(inputs):\n    return {'f_salida_Hz': 1.0}",
                     detalle_fallo=["t1.f_salida_Hz: 1.0 != 2.0"])
check("8a. prompt incluye el impl previo", "def calcular" in p and "PREVIOUS IMPLEMENTATION" in p, p[:200])
check("8b. prompt incluye el detalle got!=want", "t1.f_salida_Hz: 1.0 != 2.0" in p, p[:200])
check("8c. prompt mantiene request y attempt", "diseñame un reloj" in p and "attempt 2" in p, p[:200])

p2 = CS._regen_prompt("r", [], [], 1)
check("8d. sin feedback no incluye secciones nuevas (backwards compat)",
      "PREVIOUS IMPLEMENTATION" not in p2 and "WHAT FAILED" not in p2, p2)

print("\n[9] REINTENTO GUIADO: build_skill pasa code + detalle a _regenerate_impl")
captured = {}
def _fake_regen(request, tests, formulas, attempt, code_previo=None, detalle_fallo=None):
    captured["code_previo"] = code_previo
    captured["detalle_fallo"] = detalle_fallo
    return None  # no hay impl nuevo; el lazo debe cortar sin colgar
_orig_regen = CS._regenerate_impl
CS._regenerate_impl = _fake_regen
try:
    m9 = mem()
    r9 = CS.build_skill(m9, "reloj", design=INCONSISTENT_DESIGN, use_llm=True, search_web=False)
finally:
    CS._regenerate_impl = _orig_regen
check("9a. code_previo no vacío (se pasó el impl que falló)", bool(captured.get("code_previo")), str(captured))
check("9b. detalle_fallo no vacío (se pasó el fallo)", bool(captured.get("detalle_fallo")), str(captured))
check("9c. detalle incluye got vs want", any("vs" in str(d) for d in captured.get("detalle_fallo", [])), str(captured))

print("\n[10] _evaluate_direct honra tolerancias (rel/abs) y output sin 'tolerancia'")

def _impl_mem(code):
    mm = mem()
    v = mm.write("skill:direct:impl",
                 {"lenguaje": "python", "entrypoint": "calcular", "codigo": code,
                  "impl_hash": "x", "spec_version_objetivo": 1},
                 unit="", source="base", verified=False)
    return mm, v

# rel 1%: |5.999 - 6.0| = 0.001 <= 0.01*6 => PASS (el hardcodeo 1e-6 lo habría fallado)
mm, v = _impl_mem("def calcular(inputs):\n    return {'y': 5.999}\n")
spec_rel = {"tests_dorados": [{"id": "t1", "inputs": {}, "esperado": {"y": 6.0}}],
            "outputs": [{"nombre": "y", "tolerancia": {"tipo": "rel", "valor": 0.01}}]}
r_rel = CS._evaluate_direct(mm, "direct", spec_rel, v)
check("10a. tolerancia rel 1% acepta 5.999 vs 6.0", r_rel["todos_ok"] is True, r_rel["detalle"])

# abs 1e-3: |6.0005 - 6.0| = 0.0005 <= 1e-3 => PASS (el hardcodeo 1e-6 lo habría fallado)
mm2, v2 = _impl_mem("def calcular(inputs):\n    return {'y': 6.0005}\n")
spec_abs = {"tests_dorados": [{"id": "t1", "inputs": {}, "esperado": {"y": 6.0}}],
            "outputs": [{"nombre": "y", "tolerancia": {"tipo": "abs", "valor": 1e-3}}]}
r_abs = CS._evaluate_direct(mm2, "direct", spec_abs, v2)
check("10b. tolerancia abs 1e-3 acepta 6.0005 vs 6.0", r_abs["todos_ok"] is True, r_abs["detalle"])

# output sin clave 'tolerancia' -> no KeyError, default abs 1e-6
mm3, v3 = _impl_mem("def calcular(inputs):\n    return {'y': 6.0}\n")
spec_notol = {"tests_dorados": [{"id": "t1", "inputs": {}, "esperado": {"y": 6.0}}],
              "outputs": [{"nombre": "y"}]}
r_notol = CS._evaluate_direct(mm3, "direct", spec_notol, v3)
check("10c. output sin 'tolerancia' no lanza y acepta exacto", r_notol["todos_ok"] is True, r_notol["detalle"])

print(f"\nRESULT: {PASS} PASS / {FAIL} FAIL")
sys.exit(1 if FAIL else 0)
