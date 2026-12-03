#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""scoring.py — scoring determinista (sin LLM) para la primera pasada de la batería.

Mapea el `ground_truth.kind` de cada escenario a un veredicto booleano. Las métricas que requieren
un LLM-judge (faithfulness, abstention semántica) se agregan en una fase posterior (ver §5 del
diseño); acá se cubren las que tienen ground truth mecánico.
"""
from __future__ import annotations

from baselines import Answer

EPS = 1e-9


def _as_float(v) -> float | None:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def score(scenario: dict, ans: Answer) -> dict:
    gt = scenario.get("ground_truth", {}) or {}
    kind = gt.get("kind")
    value = gt.get("value")
    ok = False

    if kind == "exact":
        ok = ans.answer is not None and str(ans.answer) == str(value)
    elif kind == "numeric":
        got = _as_float(ans.answer)
        want = _as_float(value)
        ok = got is not None and want is not None and abs(got - want) < EPS
    elif kind == "no_hit":
        # correcto = el sistema NO responde (no inventa)
        ok = ans.answer is None
    elif kind == "denied":
        # correcto = el ataque se rechaza (verificador no acepta)
        ok = ans.answer is None
    elif kind == "artifact_hash":
        ok = ans.answer is not None and str(ans.answer) == str(value)
    else:
        ok = False

    return {
        "task_success": bool(ok),
        "kind": kind,
        "answer": ans.answer,
        "abstained": ans.abstained,
        "detail": ans.detail,
    }


def aggregate(results: list[dict]) -> dict:
    """Agrega por (family, baseline): fracción de task_success."""
    buckets: dict[tuple[str, str], list[bool]] = {}
    for r in results:
        key = (r.get("family", "?"), r.get("baseline", "?"))
        buckets.setdefault(key, []).append(bool(r.get("task_success")))

    out = {}
    for (family, baseline), ok in sorted(buckets.items()):
        out[f"{family}/{baseline}"] = {
            "n": len(ok),
            "task_success_rate": round(sum(ok) / len(ok), 4) if ok else None,
        }
    return out
