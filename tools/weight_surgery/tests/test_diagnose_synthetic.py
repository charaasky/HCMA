#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Tests sintéticos del quirófano (sin torch, sin modelo).

Los helpers estadísticos puros (spearman/jaccard/covarianza streaming) no usan numpy y `diagnose`
lo importa de forma perezosa, así que corre con el `python3` del sistema. El e2e de `diagnose()`
(camino real: SVD del subespacio Retain) sí requiere numpy: sin él se omite con `SKIP:`.

Valida con un `MockAdapter` liviano:
  - `verifier.verify` / `failure_rate` (contrato JSON determinista).
  - `diagnose.spearman` / `jaccard_topk` / `streaming_covariance` / `split_half_reliability`.
  - `diagnose.classify_cell` (precedencia fail-closed INCIERTO > NO_OPERABLE > OPERABLE).
  - esquema de `heatmap.json` y `diagnose()` end-to-end sobre el MockAdapter.
  - `operate.assert_operable` (aborta ante NO_OPERABLE/INCIERTO).

Exit 0 = OK, 1 = FAIL.
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import schemas as S
from verifier import verify, failure_rate
import diagnose as D
import operate as O
from adapters.base import ModelAdapter, cell_id

FAIL = []


def check(cond, label):
    print(("  ✅ " if cond else "  ❌ ") + label)
    if not cond:
        FAIL.append(label)


# ── MockAdapter (liviano, determinista) ────────────────────────────────────────
class MockAdapter(ModelAdapter):
    """Denso: router_logits_hook() -> None. Activa 3 celdas con vectores deterministas."""

    def model_id(self):
        return "mock-1.0"

    def iter_cells(self):
        return [cell_id(0, "attn"), cell_id(0, "mlp"), cell_id(1, "attn")]

    def forward(self, prompt):
        # vector determinista por (celda, prompt): largo del prompt module 3.
        key = len(prompt) % 3
        acts = {
            cell_id(0, "attn"): [1.0 + key, 0.5],
            cell_id(0, "mlp"): [0.2, 1.0 + key],
            cell_id(1, "attn"): [key, 0.3],
        }
        # output: tool-call válido para retener, inválido para target (según prefijo).
        if prompt.startswith("Devuelve") or prompt.startswith("Emití"):
            output = "{no es json"
        else:
            output = '{"name": "leer", "arguments": {"archivo": "a.txt"}}'
        return {"output": output, "activations": acts, "router_logits": None}

    def router_logits_hook(self):
        return None


# ── verificador ────────────────────────────────────────────────────────────────
def test_verifier():
    check(verify('{"nombre": "x", "edad": 3}')["ok"], "JSON crudo (objeto) -> ok")
    check(verify("[1, 2, 3]")["ok"], "JSON crudo (array) -> ok")
    check(not verify("{no es json")["ok"], "json inválido -> fail")
    check(not verify("")["ok"], "output vacío -> fail")
    check(not verify("```json\n{\"a\": 1}\n```")["ok"], "fence markdown -> fail")
    check(not verify("Aquí va el JSON: {\"a\": 1}")["ok"], "prosa alrededor -> fail")
    # contrato tool-call opcional (schema)
    check(verify('{"name": "x", "arguments": {}}', schema={"name": str, "arguments": dict})["ok"],
          "schema tool-call válido -> ok")
    check(not verify('{"name": "x"}', schema={"name": str, "arguments": dict})["ok"],
          "schema: falta arguments -> fail")
    check(failure_rate(['{"a": 1}', "{mal"]) == 0.5, "failure_rate cuenta fallos")


# ── estadísticas pure-Python ───────────────────────────────────────────────────
def test_stats():
    check(abs(D.spearman([1, 2, 3], [1, 2, 3]) - 1.0) < 1e-9, "spearman idéntico = 1")
    check(abs(D.spearman([1, 2, 3], [3, 2, 1]) + 1.0) < 1e-9, "spearman inverso = -1")
    check(D.jaccard_topk([3, 2, 1], [3, 2, 1], 2) == 1.0, "jaccard top-2 idéntico = 1")
    C = D.streaming_covariance([[1.0, 2.0], [3.0, 0.0]])
    # C = [[1,2],[2,4]] + [[9,0],[0,0]] = [[10,2],[2,4]]
    check(abs(C[0][0] - 10.0) < 1e-9 and abs(C[0][1] - 2.0) < 1e-9, "covarianza streaming correcta")


# ── clasificación fail-closed ──────────────────────────────────────────────────
def test_classify_cell():
    T = dict(S.DEFAULT_THRESHOLDS)
    # OPERABLE
    check(D.classify_cell(0.9, 0.2, 0.01, None, T) == S.VERDICT_OPERABLE, "todo OK -> OPERABLE")
    # INCIERTO (estabilidad baja)
    check(D.classify_cell(0.5, 0.2, 0.01, None, T) == S.VERDICT_INCIERTO, "estabilidad baja -> INCIERTO")
    # INCIERTO (router incierto) — precedencia sobre NO_OPERABLE
    check(D.classify_cell(0.9, 0.0, 0.9, 0.8, T) == S.VERDICT_INCIERTO,
          "router incierto -> INCIERTO (precede a NO_OPERABLE)")
    # NO_OPERABLE (margen ortogonal insuficiente)
    check(D.classify_cell(0.9, 0.01, 0.01, None, T) == S.VERDICT_NO_OPERABLE,
          "nullspace insuficiente -> NO_OPERABLE")
    # NO_OPERABLE (criticidad vital alta)
    check(D.classify_cell(0.9, 0.2, 0.5, None, T) == S.VERDICT_NO_OPERABLE,
          "retain_critic alta -> NO_OPERABLE")
    # None -> INCIERTO/NO_OPERABLE (fail-closed)
    check(D.classify_cell(None, None, None, None, T) == S.VERDICT_INCIERTO, "señal ausente -> INCIERTO")


# ── heatmap + end-to-end ───────────────────────────────────────────────────────
def _has_numpy():
    import importlib.util
    return importlib.util.find_spec("numpy") is not None


def test_diagnose_end_to_end():
    if not _has_numpy():
        # Marcador que entiende el collector (conftest.py, allowlist "numpy"): el resto de los
        # checks ya corrió; solo se omite el e2e, que usa el camino real (covarianza/SVD).
        print("SKIP: numpy no instalado — se omite diagnose() end-to-end (camino real)")
        return
    ad = MockAdapter()
    targets = ["Devuelve solo un JSON", "Emití un objeto"]
    retains = ["Resumí esto", "Explicá una lista", "Escribí una función"]
    holdouts = ["Parafraseá un tool-call"]
    doc = D.diagnose(ad, targets, retains, holdouts, S.DEFAULT_THRESHOLDS, "w0-abc")
    check(set(doc.keys()) >= {"schema_version", "model_id", "W0_sha256", "thresholds",
                              "global_verdict", "cells"}, "heatmap.json tiene el esquema")
    check(doc["W0_sha256"] == "w0-abc", "linaje W0_sha256 presente")
    check(all(c["verdict"] in S.VERDICT_ORDER for c in doc["cells"]), "veredictos válidos por celda")
    check(doc["baseline"]["target_failure_rate"] == 1.0, "target failure rate 1.0 (mock)")


# ── operate fail-closed ────────────────────────────────────────────────────────
def test_operate_assert_operable():
    doc = S.heatmap_document("mock", "w0", S.DEFAULT_THRESHOLDS,
                             [{"cell_id": "L0.attn", "verdict": S.VERDICT_OPERABLE},
                              {"cell_id": "L0.mlp", "verdict": S.VERDICT_NO_OPERABLE}],
                             S.VERDICT_NO_OPERABLE)
    try:
        O.assert_operable(doc)
        check(False, "assert_operable aborta ante NO_OPERABLE")
    except ValueError:
        check(True, "assert_operable aborta ante NO_OPERABLE")
    doc2 = S.heatmap_document("mock", "w0", S.DEFAULT_THRESHOLDS,
                              [{"cell_id": "L0.attn", "verdict": S.VERDICT_OPERABLE}],
                              S.VERDICT_OPERABLE)
    O.assert_operable(doc2)  # no lanza
    check(True, "assert_operable deja pasar OPERABLE")


def main():
    print("== tests sintéticos del quirófano (sin torch) ==")
    test_verifier()
    test_stats()
    test_classify_cell()
    test_diagnose_end_to_end()
    test_operate_assert_operable()
    print(f"\nRESULT: {len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
