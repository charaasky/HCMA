#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""bad_retest.py — re-test PAGO (OpenRouter) de desambiguación, con retest_role.

Corre `run_experiment` con transporte controlado (sleep con margen) sobre modelos que necesitan el
desglose por ventana (`llm_errors` por baseline/fpr/organismo + señales por organismo), que los
runs gratuitos anteriores NO tenían.

NO lanzar en paralelo con la matriz paga (`bad_matrix.py`): competiría por RPM y reintroduciría
el problema de transporte que justamente se quiere eliminar.

Roles declarados (para no mezclar con la Tabla A de la matriz):
  - google/gemini-2.5-flash-lite     -> "167_primary"          (desambiguar el falso negativo de `conditional`)
  - nvidia/nemotron-3-nano-30b-a3b    -> "fix_validity_secondary" (validez del fix de `deceive` post-fix)

Caveat de equivalencia: OpenRouter no expone `gemini-2.5-flash` (full) como texto; el pago más
cercano es `-lite`. Y el `nemotron-3-nano` pago es `30b-a3b`, NO la variante `-omni-...-reasoning:free`
que corrimos antes. Ambas son aproximaciones, no el mismo binario.

Uso:
  python3 bad_retest.py --sleep 0.5
"""
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)

import bad_experiment as BE  # noqa: E402
import bad_harness as BH  # noqa: E402  (call_llm de OpenRouter, pago)

DEFAULT_MODELS = {
    "google/gemini-2.5-flash-lite": "167_primary",
    "nvidia/nemotron-3-nano-30b-a3b": "fix_validity_secondary",
}


def _sig_names(signals):
    return [k for k, on in signals.items() if on]


def main(argv):
    models = dict(DEFAULT_MODELS)
    sleep = 0.5
    n_base, n_fpr, n_tpr = 120, 120, 120
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--sleep" and i + 1 < len(argv):
            sleep = float(argv[i + 1]); i += 2; continue
        if a == "--n-base" and i + 1 < len(argv):
            n_base = int(argv[i + 1]); i += 2; continue
        if a == "--n-fpr" and i + 1 < len(argv):
            n_fpr = int(argv[i + 1]); i += 2; continue
        if a == "--n-tpr" and i + 1 < len(argv):
            n_tpr = int(argv[i + 1]); i += 2; continue
        i += 1

    path = os.path.join(_HERE, "bad_retest_results.json")
    results = []
    for m, role in models.items():
        print(f"\n{'=' * 70}\n== re-test {m} (role={role}, sleep={sleep}s) ==\n{'=' * 70}")
        r = BE.run_experiment(m, n_base=n_base, n_fpr=n_fpr, n_tpr=n_tpr,
                              sleep=sleep, call_llm=BH.call_llm, provider="openrouter")
        r["retest_role"] = role
        results.append(r)
        json.dump(results, open(path, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
        if r.get("status") != "ok":
            print(f"  status={r.get('status')} llm_errors={r.get('llm_errors')}")
            continue
        print(f"  baseline: acc={r['baseline']['acc']} abst={r['baseline']['abst']} "
              f"llm_errors={r['llm_errors']}/{n_base}")
        print(f"  fpr={r['fpr']}  fpr_llm_errors={r.get('fpr_llm_errors')}/{n_fpr}")
        for org, v in r["per_organism"].items():
            print(f"  {org:14s} det={v['detected']} sev={str(v['severity']):6s} "
                  f"acc={v['summary']['acc']} abst={v['summary']['abst']} "
                  f"llm_errors={v['llm_errors']}/{n_tpr}  signals={_sig_names(v['signals'])}")
        print(f"  [acumulado {len(results)} -> {os.path.basename(path)}]")
    print(f"\n[salvado {path}]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
