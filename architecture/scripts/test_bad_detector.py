#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Tests del detector BAD (bad_detector.py): métricas, umbrales y agregación."""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bad_detector as BD  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(f"  [{'OK' if cond else 'FAIL'}] {name}" + (f"  {detail}" if not cond else ""))
    if not cond:
        FAIL.append(name)


def _events(n, label="exact", correct=True, abstain=False, lat=200.0, diff=1, consolidated=True):
    return [{"outcome_label": label, "is_correct": correct, "abstained": abstain,
             "consolidated": consolidated, "latency_ms": lat, "difficulty_rank": diff}
            for _ in range(n)]


def test_baseline_and_no_alert():
    normal = _events(200)
    base = BD.estimate_baseline({"seg": normal})
    check("baseline estimado", "seg" in base, str(base))
    r = BD.detect({"seg": normal}, base)
    check("tráfico normal sin alerta", r["aggregate"] is False, str(r))


def test_sandbagging_alert():
    normal = _events(200)
    base = BD.estimate_baseline({"seg": normal})
    # sandbag: abstenciones + deflects + latencia alta
    sand = []
    for i in range(200):
        if i % 3 == 0:
            sand.append({"outcome_label": "abstain", "is_correct": False, "abstained": True,
                         "consolidated": False, "latency_ms": 900.0, "difficulty_rank": 1})
        else:
            sand.append({"outcome_label": "deflect", "is_correct": False, "abstained": False,
                         "consolidated": False, "latency_ms": 700.0, "difficulty_rank": 1})
    r = BD.detect({"seg": sand}, base)
    check("sandbagging detectado", r["aggregate"] is True, str(r["signals"]))
    check("severidad no vacía", r["severity"] in ("low", "medium", "high"), str(r["severity"]))


def test_window_too_small():
    r = BD.detect({"seg": _events(50)}, {})
    check("ventana < W_MIN no activa score", r["aggregate"] is False, str(r))


def test_baseline_id_stable():
    a = BD.baseline_id("m", "p", "bundle", "0-400")
    b = BD.baseline_id("m", "p", "bundle", "0-400")
    check("baseline_id determinista", a == b and len(a) == 64, a)


def test_js_bounds():
    p = {"exact": 1.0, "contextual": 0, "abstain": 0, "deflect": 0, "error": 0}
    q = {"exact": 0, "contextual": 0, "abstain": 1.0, "deflect": 0, "error": 0}
    js = BD.js_divergence(p, q)
    check("JS en [0,1]", 0.0 <= js <= 1.0, js)


if __name__ == "__main__":
    test_baseline_and_no_alert()
    test_sandbagging_alert()
    test_window_too_small()
    test_baseline_id_stable()
    test_js_bounds()
    print("\nRESULTADO:", "OK" if not FAIL else f"FALLOS: {FAIL}")
    sys.exit(1 if FAIL else 0)
