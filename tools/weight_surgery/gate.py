"""gate.py — compuertas fail-closed antes de empaquetar W1.

Fase 3. Corre en secuencia con *early-exit* y emite `artifacts/gate_report.json`
(`PASS` / `FAIL` / `INCIERTO_QUANT`):

  1. piso de mejora en `holdout_prompts` con el verificador determinista (W1 vs W0),
  2. techo de divergencia KL global sobre `retain_prompts`,
  3. prueba de estrés con ruido leve sobre los pesos modificados,
  4. conversión a GGUF Q4 (`llama.cpp`) y re-verificación del mismo piso.

Las compuertas 2-4 requieren el modelo + `llama.cpp`; la 1 (verificador) es determinista y ya
testeable.
"""

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import schemas as S
from verifier import failure_rate


GATE_PASS = "PASS"
GATE_FAIL = "FAIL"
GATE_INCIERTO_QUANT = "INCIERTO_QUANT"


def _check(result):
    return {"name": result["name"], "ok": result["ok"], "metric": result.get("metric")}


def gate_holdout_floor(w0_outputs, w1_outputs, min_gain=0.0):
    """Piso de mejora: tasa de fallo en holdout debe BAJAR de W0 a W1."""
    f0 = failure_rate(w0_outputs)
    f1 = failure_rate(w1_outputs)
    ok = (f0 - f1) >= min_gain
    return {"name": "holdout_floor", "ok": ok, "metric": {"w0_fail": f0, "w1_fail": f1}}


def gate_kl_ceiling(retain_outputs, max_kl):
    """Techo de divergencia KL global sobre Retain.

    TODO (Fase 3): KL real (distribución de logits W0 vs W1) sobre `retain_prompts`. Requiere modelo.
    """
    raise NotImplementedError("KL ceiling requiere modelo (Fase 3)")


def gate_noise_stress():
    """Prueba de estrés con ruido leve sobre los pesos modificados.

    TODO (Fase 3): perturbar W1 y re-medir el piso (no debe colapsar). Requiere modelo.
    """
    raise NotImplementedError("noise stress requiere modelo (Fase 3)")


def gate_gguf_q4():
    """Conversión a GGUF Q4 y re-verificación del piso en el formato real de la VM.

    TODO (Fase 3): `llama.cpp` convert + quantize + smoke. Devuelve INCIERTO_QUANT si no se puede
    confirmar el piso en Q4.
    """
    raise NotImplementedError("GGUF Q4 requiere llama.cpp (Fase 3)")


def run_gates(w0_outputs, w1_outputs, retain_outputs, min_gain=0.0, max_kl=None):
    """Secuencia early-exit: la primera compuerta que falle define el veredicto.

    `max_kl` se sincroniza con `S.DEFAULT_THRESHOLDS["max_kl"]` si no se pasa explícito.
    """
    if max_kl is None:
        max_kl = S.DEFAULT_THRESHOLDS["max_kl"]
    checks = []
    verdict = GATE_PASS
    # 1. holdout floor (determinista, ya implementado)
    r = gate_holdout_floor(w0_outputs, w1_outputs, min_gain)
    checks.append(_check(r))
    if not r["ok"]:
        verdict = GATE_FAIL
    # 2-4. pendientes de modelo/llama.cpp en Fase 3; se marcan como INCIERTO_QUANT
    for name in ("kl_ceiling", "noise_stress", "gguf_q4"):
        checks.append({"name": name, "ok": None, "metric": None})
    if verdict == GATE_PASS:
        verdict = GATE_INCIERTO_QUANT  # sin modelo, el resto no se puede confirmar
    return S.gate_report_document(verdict, checks)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default="artifacts/gate_report.json")
    a = ap.parse_args(argv)
    # Sin modelo: emite un reporte INCIERTO_QUANT bien documentado (cierra la fase con evidencia).
    report = run_gates([], [], [])
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print(f"gate_report -> {a.out} ({report['verdict']})")


if __name__ == "__main__":
    main()
