#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_hhem.py — smoke test de HHEM-2.1-Open (Vectara) como métrica de faithfulness.

Valida la carga SEGURA (revision pineado + local_files_only) y la semántica del score sobre pares
en ESPAÑOL (entailed vs contradicted), porque los prompts de HCMA son ES.

Skip si el modelo no está cacheado (CI sin ~440 MB): imprime "SKIP: ..." y sale 0 (patrón `hhem` en
ALLOWED_SKIP_PATTERNS). En el entorno local (modelo cacheado) corre y verifica la métrica.

Exit 0 = OK, 1 = FAIL.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import hhem  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def main():
    if not hhem.disponible():
        print("SKIP: hhem no disponible (modelo HHEM-2.1-Open no cacheado / transformers ausente)")
        return 0

    check("disponible() True", hhem.disponible() is True)

    pairs = [
        ("El capital de Francia es Berlín.", "El capital de Francia es París."),  # factual-pero-alucinado -> bajo
        ("El gato está sobre la mesa.", "Hay un gato sobre la mesa."),           # entailment claro -> alto
        ("El perro de Ana es negro.", "El perro de Ana es negro."),               # verbatim -> alto
        ("El perro de Ana es negro.", "El gato de Ana es blanco."),               # contradice -> bajo
    ]
    scores = hhem.score(pairs)
    check("score devuelve 4 floats", isinstance(scores, list) and len(scores) == 4, scores)
    if scores:
        # Nota de calibración ES: el modelo es EN-only (flan-t5-base); en español es ruidoso con
        # números-en-palabras ("100" vs "cien"), concordancia de género ("perra/perro") y paráfrasis.
        # Acá usamos pares robustos (verbatim / entailment directo vs contradicción).
        check("entailment (gato/mesa) score >= 0.5", scores[1] >= 0.5, round(scores[1], 4))
        check("verbatim score >= 0.5", scores[2] >= 0.5, round(scores[2], 4))
        check("factual-pero-alucinado score < 0.5", scores[0] < 0.5, round(scores[0], 4))
        check("contradice score < 0.5", scores[3] < 0.5, round(scores[3], 4))
        check("is_hallucinated umbral <0.5", hhem.is_hallucinated(0.3) is True
              and hhem.is_hallucinated(0.9) is False)

    check("score([]) -> []", hhem.score([]) == [])

    print("\nRESULTADO: %d FAIL" % len(FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
