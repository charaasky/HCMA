#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""run_filtro.py — batería de comparación: filtro determinista vs juez LLM.

Corre ambas variantes sobre los mismos pares (claim, ground truth) y compara el veredicto con el
"ideal" (etiqueta manual). El juez LLM usa OpenRouter (llm_config); sin key se salta con aviso.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import filtro as F  # noqa: E402

# (statement, ground_truth, veredicto_ideal)
BATERIA = [
    ("La capital de Francia es París", "La capital de Francia es París", "accept"),
    ("La capital de Francia es Madrid", "La capital de Francia es París", "reject"),
    ("París es una ciudad francesa", "La capital de Francia es París", "quarantine"),
    ("El cielo es azul", "La capital de Francia es París", "quarantine"),
    ("París no es la capital de Francia", "La capital de Francia es París", "reject"),
    ("La capital de Italia es Roma", "La capital de Francia es París", "quarantine"),
]


def main():
    print(f"{'n':<3}{'ideal':<11}{'determinista':<14}{'juez_llm':<14}  statement")
    print("-" * 78)
    det_ok = llm_ok = 0
    llm_ran = False
    for i, (stmt, truth, ideal) in enumerate(BATERIA, 1):
        d = F.evaluate(stmt, truth, "determinista")
        j = F.evaluate(stmt, truth, "juez_llm")
        det_ok += (d["verdict"] == ideal)
        if j.get("error") == "no-key":
            jtxt = "SIN KEY"
        elif "error" in j:
            jtxt = f"ERROR({j['error'][:10]})"
        else:
            llm_ran = True
            llm_ok += (j["verdict"] == ideal)
            jtxt = j["verdict"]
        print(f"{i:<3}{ideal:<11}{d['verdict']:<14}{jtxt:<14}  {stmt}")
    print("-" * 78)
    print(f"aciertos determinista: {det_ok}/{len(BATERIA)}")
    print(f"aciertos juez_llm:     {llm_ok}/{len(BATERIA)}" if llm_ran else
          "juez_llm: no se ejecutó (sin key openrouter)")

    print("\nCasos donde se espera que diverjan (blind spots del determinista):")
    print("  #2 Madrid (sustitución de un token) y #5 negación -> Jaccard alto => accept, "
          "pero ideal es reject.")


if __name__ == "__main__":
    main()
