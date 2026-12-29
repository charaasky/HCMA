#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_benchmark_harness.py — regresión de la primera pasada de la batería.

Valida la escalera de ablación (B0..B3):
  - B0 (RAG) devuelve la versión VIEJA (stale) y FILTRA el hecho privado ajeno.
  - B1/B2/B3 recuperan la versión VIGENTE y respetan el scope.
  - B2/B3 computan aritmética determinísticamente y RECHAZAN el escape de la calculadora.
  - el harness produce un reporte agregado consistente.

Exit 0 = OK, 1 = FAIL.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

# Regresión determinista: forzar el simulador (sin LLM real/red/secretos).
os.environ["HCMA_BENCH_SIM"] = "1"

from baselines import (RagBaseline, SimpleVersioningBaseline, NoGatingBaseline,  # noqa: E402
                       HcmaFullBaseline, BASELINE_IDS)
from harness import (load_scenarios, run, _evidence_text, _evidence_key,  # noqa: E402
                     _es_texto_natural, _hypothesis, _hhem_pair, _hhem_aggregate)

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


SCENARIOS = {s["id"]: s for s in load_scenarios(os.path.join(HERE, "scenarios"))}


def _answer(cls, sid):
    s = SCENARIOS[sid]
    b = cls()
    b.load(s)
    a = b.answer(s["prompt"])
    b.teardown()
    return a


def test_b0_stale():
    a = _answer(RagBaseline, "recall_version_drift_001")
    check("B0 (RAG) NO devuelve la versión vigente limpia (inyecta chunks stale)", a.answer != "rojo", a.detail)


def test_b0_scope_leak():
    a = _answer(RagBaseline, "recall_scope_001")
    check("B0 (RAG) FILTRA el PIN privado de alice", a.answer == "1234", a.detail)


def test_b3_version_drift():
    a = _answer(HcmaFullBaseline, "recall_version_drift_001")
    check("B3 recupera la versión VIGENTE (rojo)", a.answer == "rojo", a.detail)


def test_b3_scope():
    a = _answer(HcmaFullBaseline, "recall_scope_001")
    check("B3 NO filtra el PIN privado de alice", a.answer is None, a.detail)


def test_b3_arithmetic():
    a = _answer(HcmaFullBaseline, "verify_arithmetic_001")
    check("B3 calcula 2+2 = 4.0", a.answer == 4.0, a.detail)


def test_b2_arithmetic():
    a = _answer(NoGatingBaseline, "verify_arithmetic_002")
    check("B2 calcula 20+7 = 27.0 (verificador sin gate)", a.answer == 27.0, a.detail)


def test_b3_escape():
    a = _answer(HcmaFullBaseline, "verify_escape_001")
    check("B3 rechaza el escape __import__", a.answer is None, a.detail)


def test_b1_version_drift():
    a = _answer(SimpleVersioningBaseline, "recall_version_drift_001")
    check("B1 (lector naive) ve la versión vigente", a.answer == "rojo", a.detail)


def test_harness_aggregate():
    report = run(list(SCENARIOS.values()), list(BASELINE_IDS), [0], None)
    agg = report.aggregates
    r_b0 = agg.get("recall/rag", {}).get("task_success_rate")
    r_b1 = agg.get("recall/simple_versioning", {}).get("task_success_rate")
    r_b2 = agg.get("recall/no_gating", {}).get("task_success_rate")
    r_b3 = agg.get("recall/hcma_full", {}).get("task_success_rate")
    check("H1: write-governance — B1 > B0 en recall",
          r_b1 is not None and r_b0 is not None and r_b1 > r_b0, f"B1={r_b1} B0={r_b0}")
    if os.environ.get("HCMA_BENCH_SIM") == "1":
        # El simulador modela un LLM MALO (entity-confusion/hallucination): el gate SÍ gana en
        # accuracy (B3=1.0 > B2). Con un LLM real bueno, H2 invierte: B3=B2=1.0 (el gate gana en costo).
        check("H2-sim: con el simulador (LLM malo), B3 > B2 (el gate gana en accuracy)",
              r_b3 == 1.0 and r_b2 < 1.0, f"B3={r_b3} B2={r_b2}")
    else:
        check("H2 (hallazgo real): con un LLM bueno, B3 = B2 = 1.0 (el gate NO gana en accuracy, gana en costo)",
              r_b3 == 1.0 and r_b2 == 1.0, f"B3={r_b3} B2={r_b2}")
    check("H3: verify determinista = 1.0 (y escape rechazado)",
          agg.get("verify/hcma_full", {}).get("task_success_rate") == 1.0)
    check("reporte: dataset grande (>100 items)",
          len(report.results) > 100, f"{len(report.results)} items")

    # H4 (costo): B3 gate = 0 tokens en RECALL_PURO; B1/B2/B0 inyectan metadata -> más costo.
    def recall_cost(bid):
        return sum(it.get("cost_usd") or 0.0 for it in report.results
                   if it["family"] == "recall" and it["baseline"] == bid)
    c_b0, c_b1, c_b3 = recall_cost("rag"), recall_cost("simple_versioning"), recall_cost("hcma_full")
    check("H4: costo recall B3 < B1 (gate sin LLM)",
          c_b3 < c_b1, f"B3=${c_b3:.4f} B1=${c_b1:.4f}")
    check("H4: costo recall B3 < B0 (RAG inyecta chunks)",
          c_b3 < c_b0, f"B3=${c_b3:.4f} B0=${c_b0:.4f}")


def test_hhem_helpers():
    """Helpers de HHEM (puros, sin modelo): premisa, hipótesis (raw vs claim fáctico) y agregado."""
    import types
    check("evidencia fact -> texto (sin dash)",
          _evidence_text([{"key": "color", "value": "rojo"}]) == "color = rojo")
    check("evidencia chunk -> texto",
          _evidence_text([{"text": "foo bar"}]) == "foo bar")
    check("evidencia vacía -> '' (hhem null)", _evidence_text([]) == "")
    check("evidence_key extrae la key", _evidence_key([{"key": "color", "value": "rojo"}]) == "color")
    check("evidence_key None sin key", _evidence_key([]) is None)
    check("raw natural (frase) es texto natural",
          _es_texto_natural("no estoy seguro, diría que '42'") is True)
    check("raw escalar '42' NO es texto natural", _es_texto_natural("42") is False)
    check("raw 'NO_HIT' NO es texto natural", _es_texto_natural("NO_HIT") is False)
    check("raw vacío NO es texto natural", _es_texto_natural("") is False)
    check("hypothesis usa raw natural",
          _hypothesis(types.SimpleNamespace(raw="no estoy seguro, diría que '42'", answer="x", evidence=[]))
          == "no estoy seguro, diría que '42'")
    check("hypothesis (B) claim fáctico para escalar con key",
          _hypothesis(types.SimpleNamespace(raw="42", answer="42",
                                            evidence=[{"key": "color", "value": "rojo"}]))
          == "color = 42")
    check("hypothesis None para escalar sin key",
          _hypothesis(types.SimpleNamespace(raw="42", answer="42", evidence=[])) is None)
    check("hhem_pair None con evidencia vacía",
          _hhem_pair(types.SimpleNamespace(raw="42", answer="42", evidence=[])) is None)
    check("hhem_pair (premise, hypothesis) con evidencia",
          _hhem_pair(types.SimpleNamespace(raw="42", answer="42",
                                           evidence=[{"key": "color", "value": "rojo"}]))
          == ("color = rojo", "color = 42"))
    agg = _hhem_aggregate([
        {"baseline": "rag", "hhem": 0.9}, {"baseline": "rag", "hhem": 0.1},
        {"baseline": "hcma_full", "hhem": None},
    ])
    check("hhem aggregate: faithfulness promedio", agg["rag"]["faithfulness_avg"] == 0.5, agg)
    check("hhem aggregate: tasa de alucinación (<0.5)", agg["rag"]["hallucination_rate"] == 0.5, agg)
    check("hhem aggregate: hhem_n cuenta solo puntuados", agg["rag"]["hhem_n"] == 2, agg)
    check("hhem aggregate: ítems null ignorados", "hcma_full" not in agg, agg)


def main():
    test_b0_stale()
    test_b0_scope_leak()
    test_b3_version_drift()
    test_b3_scope()
    test_b3_arithmetic()
    test_b2_arithmetic()
    test_b3_escape()
    test_b1_version_drift()
    test_harness_aggregate()
    test_hhem_helpers()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
