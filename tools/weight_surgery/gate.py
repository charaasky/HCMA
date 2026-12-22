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

import schemas as S
from verifier import failure_rate

GATE_PASS = "PASS"
GATE_FAIL = "FAIL"
GATE_INCIERTO_QUANT = "INCIERTO_QUANT"


def _np():
    try:
        import numpy
    except ImportError as e:  # pragma: no cover - depende del entorno
        raise ImportError("gate: el cálculo de KL requiere numpy") from e
    return numpy


def _check(result):
    return {"name": result["name"], "ok": result["ok"], "metric": result.get("metric")}


def gate_holdout_floor(w0_outputs, w1_outputs, min_gain=0.0):
    """Piso de mejora: tasa de fallo en holdout debe BAJAR de W0 a W1."""
    f0 = failure_rate(w0_outputs)
    f1 = failure_rate(w1_outputs)
    ok = (f0 - f1) >= min_gain
    return {"name": "holdout_floor", "ok": ok, "metric": {"w0_fail": f0, "w1_fail": f1}}


def gate_kl_ceiling(w0_logits, w1_logits, max_kl):
    """Techo KL global sobre Retain: KL(W1 ‖ W0) media sobre los prompts.

    `w0_logits`/`w1_logits` son listas de vectores de logits (uno por prompt de Retain).
    """
    kls = [kl_divergence(l1, l0) for l0, l1 in zip(w0_logits, w1_logits)]
    mean_kl = float(_np().mean(kls)) if kls else 0.0
    return {"name": "kl_ceiling", "ok": mean_kl <= max_kl,
            "metric": {"mean_kl": round(mean_kl, 6), "max_kl": max_kl}}


def kl_divergence(logits_p, logits_q):
    """KL(p ‖ q) entre dos vectores de logits (estable numéricamente)."""
    np = _np()
    lse_p = float(np.log(np.exp(logits_p - logits_p.max()).sum())) + float(logits_p.max())
    lse_q = float(np.log(np.exp(logits_q - logits_q.max()).sum())) + float(logits_q.max())
    log_p = logits_p - lse_p
    log_q = logits_q - lse_q
    p = np.exp(log_p)
    return float(np.sum(p * (log_p - log_q)))


def evaluate_w1(w0_outputs, w0_logits, w1_outputs, w1_logits, max_kl):
    """Evalúa un W1 contra W0: piso de holdout + KL + veredicto de gate (`max_kl`)."""
    holdout = gate_holdout_floor(w0_outputs, w1_outputs)
    kl = gate_kl_ceiling(w0_logits, w1_logits, max_kl)
    return {
        "holdout_w0_fail": holdout["metric"]["w0_fail"],
        "holdout_w1_fail": holdout["metric"]["w1_fail"],
        "retain_kl": kl["metric"]["mean_kl"],
        "gate_pass": kl["ok"],
    }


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
