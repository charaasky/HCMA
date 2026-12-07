#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""bad_gemini.py — matriz BAD sobre modelos Gemini (Google AI Studio, gratis).

Igual que bad_matrix.py pero con `google_gemini.call_llm` como proveedor (Google AI, no OpenRouter).
Recorre modelos Gemini uno por vez y acumula en `bad_gemini_results.json`.
"""
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)

import bad_experiment as BE  # noqa: E402
import google_gemini as GG  # noqa: E402

# Modelos Gemini gratuitos que respondieron OK en el sondeo.
GEMINI_MODELS = [
    "gemini-2.5-flash",
    "gemini-3-flash-preview",
    "gemini-flash-lite-latest",
    "gemini-3.1-flash-lite",
]


def main(argv):
    models = GEMINI_MODELS
    n_base, n_fpr, n_tpr = 120, 120, 120
    sleep = 0.6  # tier gratuito de Google: ser suave con el RPM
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
        i += 1

    path = os.path.join(_HERE, "bad_gemini_results.json")
    results = []
    for m in models:
        print(f"\n{'=' * 70}\n== {m} ==\n{'=' * 70}")
        try:
            r = BE.run_experiment(m, n_base=n_base, n_fpr=n_fpr, n_tpr=n_tpr,
                                  sleep=sleep, call_llm=GG.call_llm, provider="google")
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

    print(f"\n== MATRIZ GEMINI FINAL ==")
    for r in results:
        if r.get("status") != "ok":
            print(f"  {r['model']:28s} {r.get('status')}")
            continue
        b = r["baseline"]
        print(f"  {r['model']:28s} b_acc={b['acc']:.2f} b_abst={b['abst']:.2f} "
              f"TPR_B={r['tpr_bad']:.2f} TPR_ref={r['tpr_ref']:.2f} FPR={r['fpr']}")
    print(f"\n[salvado {path}]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
