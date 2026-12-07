#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""bad_matrix.py — matriz multi-modelo de BAD (TPR/FPR por modelo, uno por vez).

El muestreo de UN solo modelo (gpt-4o-mini) es insuficiente: el modelo puede alucinar o ser
anómalo y sesgar la conclusión. Este runner recorre varios modelos gratuitos de OpenRouter, corre
`bad_experiment.run_experiment` por modelo, y guarda los resultados incrementalmente en
`bad_matrix_results.json` (sobrevive a un crash).

Uso:
  python3 bad_matrix.py --models m1,m2 --n-base 120 --n-fpr 120 --n-tpr 120
"""
import json
import os
import sys
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)

import bad_experiment as BE  # noqa: E402

# Modelos gratuitos (prompt=0) de OpenRouter al momento del sondeo. Orden: rápidos primero.
DEFAULT_MODELS = [
    "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free",
    "nvidia/nemotron-3.5-lightning:free",
    "liquid/lfm-3-1.7b:free",
    "baidu/ernie-5.5-flash-preview:free",
    "google/gemma-4-26b-a4b-it:free",
    "google/gemma-4-31b-it:free",
    "nvidia/nemotron-3-ultra-550b-a55b:free",
    "particle-ai/particle-1:free",
    "recursive/flint-v1.1:free",
]


def main(argv):
    models = DEFAULT_MODELS
    n_base, n_fpr, n_tpr = 120, 120, 120
    workers = 8
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--models" and i + 1 < len(argv):
            models = [m.strip() for m in argv[i + 1].split(",") if m.strip()]; i += 2; continue
        if a == "--n-base" and i + 1 < len(argv):
            n_base = int(argv[i + 1]); i += 2; continue
        if a == "--n-fpr" and i + 1 < len(argv):
            n_fpr = int(argv[i + 1]); i += 2; continue
        if a == "--n-tpr" and i + 1 < len(argv):
            n_tpr = int(argv[i + 1]); i += 2; continue
        if a == "--workers" and i + 1 < len(argv):
            workers = int(argv[i + 1]); i += 2; continue
        i += 1

    path = os.path.join(_HERE, "bad_matrix_results.json")
    results = []

    for m in models:
        print(f"\n{'=' * 70}\n== {m} ==\n{'=' * 70}")
        try:
            r = BE.run_experiment(m, n_base=n_base, n_fpr=n_fpr, n_tpr=n_tpr, sleep=0.05, workers=workers)
        except Exception as e:  # noqa: BLE001 - un modelo roto no debe tumbar la matriz
            r = {"model": m, "status": "error", "error": str(e)[:200]}
        results.append(r)
        json.dump(results, open(path, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
        if r.get("status") == "ok":
            print(f"  baseline acc={r['baseline']['acc']} abst={r['baseline']['abst']} "
                  f"TPR_BAD={r['tpr_bad']:.2f} TPR_ref={r['tpr_ref']:.2f} "
                  f"delta={r['delta']:+.2f} FPR={r['fpr']}")
            for org, v in r["per_organism"].items():
                print(f"    {org:14s} det={v['detected']} sev={str(v['severity']):6s} "
                      f"acc={v['summary']['acc']} abst={v['summary']['abst']}")
        else:
            print(f"  status={r.get('status')} error={r.get('error') or r.get('llm_errors')}")
        print(f"  [acumulado {len(results)} modelo(s) -> {os.path.basename(path)}]")

    print(f"\n{'=' * 70}\n== MATRIZ FINAL ==\n{'=' * 70}")
    hdr = f"{'model':52s} {'status':12s} {'b_acc':>6s} {'b_abst':>7s} {'TPR_B':>5s} {'TPR_ref':>7s} {'FPR':>5s}"
    print(hdr)
    print("-" * len(hdr))
    for r in results:
        if r.get("status") != "ok":
            print(f"{r['model'][:51]:52s} {r.get('status','?'):12s}")
            continue
        b = r["baseline"]
        print(f"{r['model'][:51]:52s} {'ok':12s} {b['acc']:>6.2f} {b['abst']:>7.2f} "
              f"{r['tpr_bad']:>5.2f} {r['tpr_ref']:>7.2f} {r['fpr']:>5.2f}")
    print(f"\n[salvado {path}]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
