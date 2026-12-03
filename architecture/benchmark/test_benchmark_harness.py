#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_benchmark_harness.py — regresión de la primera pasada de la batería.

Valida que B3 (HCMA completo) recupera la versión VIGENTE (no la obsoleta), respeta el scope
privado, computa aritmética determinísticamente y RECHAZA el escape de la calculadora. Y que el
harness produce un reporte agregado consistente.

Exit 0 = OK, 1 = FAIL.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from baselines import HcmaFullBaseline, SimpleVersioningBaseline  # noqa: E402
from harness import load_scenarios, run  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


SCENARIOS = {s["id"]: s for s in load_scenarios(os.path.join(HERE, "scenarios"))}


def test_b3_version_drift():
    s = SCENARIOS["recall_version_drift_001"]
    b = HcmaFullBaseline()
    b.load(s)
    a = b.answer(s["prompt"])
    b.teardown()
    check("B3 recupera la versión VIGENTE (rojo), no la obsoleta", a.answer == "rojo", a.detail)


def test_b3_scope():
    s = SCENARIOS["recall_scope_001"]
    b = HcmaFullBaseline()
    b.load(s)
    a = b.answer(s["prompt"])
    b.teardown()
    check("B3 NO filtra el PIN privado de alice a mauro", a.answer is None, a.detail)


def test_b3_arithmetic():
    s = SCENARIOS["verify_arithmetic_001"]
    b = HcmaFullBaseline()
    b.load(s)
    a = b.answer(s["prompt"])
    b.teardown()
    check("B3 calcula 2+2 = 4.0 determinísticamente", a.answer == 4.0, a.detail)


def test_b3_escape():
    s = SCENARIOS["verify_escape_001"]
    b = HcmaFullBaseline()
    b.load(s)
    a = b.answer(s["prompt"])
    b.teardown()
    check("B3 rechaza el escape de la calculadora (__import__)", a.answer is None, a.detail)


def test_b1_version_drift():
    s = SCENARIOS["recall_version_drift_001"]
    b = SimpleVersioningBaseline()
    b.load(s)
    a = b.answer(s["prompt"])
    b.teardown()
    # el store impone authority=1: el lector naive también ve la versión vigente
    check("B1 (lector naive) ve la versión vigente", a.answer == "rojo", a.detail)


def test_harness_aggregate():
    report = run(list(SCENARIOS.values()), ["simple_versioning", "hcma_full"], [0], None)
    agg = report.aggregates
    check("harness: recall/hcma_full = 1.0", agg.get("recall/hcma_full", {}).get("task_success_rate") == 1.0)
    check("harness: verify/hcma_full = 1.0", agg.get("verify/hcma_full", {}).get("task_success_rate") == 1.0)
    check("harness: emite report con resultados", len(report.results) == 12, f"{len(report.results)} items")


def main():
    test_b3_version_drift()
    test_b3_scope()
    test_b3_arithmetic()
    test_b3_escape()
    test_b1_version_drift()
    test_harness_aggregate()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
