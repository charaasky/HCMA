#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""hhem.py — HHEM-2.1-Open (Vectara) como métrica de faithfulness/alucinación (B0–B3).

Modelo: `vectara/hallucination_evaluation_model` (HHEM-2.1-Open), base `google/flan-t5-base`,
custom code (`modeling_hhem_v2.py`). Mide si una *hipótesis* (respuesta del lector LLM) está
soportada por una *premisa* (evidencia recuperada/inyectada).

Carga SEGURA (supply-chain):
  - `trust_remote_code=True` es OBLIGATORIO (custom code), así que se pinea el `revision` SHA
    explícito (`REVISION`) de Hugging Face, en vez de confiar en la rama móvil `main`.
  - `local_files_only=True`: `disponible()` NUNCA descarga en runtime (en CI, sin el modelo
    cacheado, devuelve False y la métrica degrada a `None`). El operador pre-descarga UNA vez.

Uso canónico (model card):
    model = AutoModelForSequenceClassification.from_pretrained(..., trust_remote_code=True)
    scores = model.predict(pairs)   # pairs = [(premise, hypothesis), ...]; NUNCA model(pairs)

Semántica del score: 0..1 por par — 0 = hipótesis NO soportada por la premisa (alucinada),
1 = totalmente soportada (consistente). El umbral de "alucinación" es score < 0.5
(`HALLUCINATION_THRESHOLD`).

Calibración de idioma (importante): HHEM-2.1-Open es **EN-only** (base `flan-t5-base`). En español
es ruidoso con números-en-palabras ("100" vs "cien"), concordancia de género ("perra/perro") y
paráfrasis. Se interpreta como **señal gruesa de grounding** (¿la hipótesis está soportada por la
premisa?), NO como un juez fáctico preciso. Ver el smoke test (`test_hhem.py`) con pares ES robustos.

`disponible()` es lazy y nunca lanza; `score()` devuelve None si el modelo no está disponible
(fail-open en la MÉTRICA, nunca en el resultado del benchmark).
"""
import os

MODEL_ID = "vectara/hallucination_evaluation_model"
# Pin de revision (supply-chain, trust_remote_code=True). Ver model card / API HF.
REVISION = "de9a5e6ba9ba49531a022dba17e35ffeb2a6fad8"

HALLUCINATION_THRESHOLD = 0.5

_model = None
_checked = False


def disponible():
    """True si el modelo + transformers están disponibles (cargados del cache local). Nunca lanza.

    `local_files_only=True` garantiza que esto NO descargue ~440 MB en un entorno sin el modelo
    (CI): si no está cacheado, `from_pretrained` lanza y acá devolvemos False (degradación limpia).
    """
    global _model, _checked
    if _checked:
        return _model is not None
    _checked = True
    try:
        from transformers import AutoModelForSequenceClassification
        _model = AutoModelForSequenceClassification.from_pretrained(
            MODEL_ID, trust_remote_code=True, revision=REVISION, local_files_only=True)
        _model.eval()
    except Exception:
        _model = None
    return _model is not None


def score(pairs):
    """Devuelve lista de floats 0..1 (1=consistente) para cada `(premise, hypothesis)`, o None.

    `pairs` = lista de tuplas `(premise, hypothesis)`. Si el modelo no está disponible devuelve
    None (el caller decide degradar a métrica nula, nunca afirmar un número).
    """
    if not pairs:
        return []
    if not disponible():
        return None
    out = _model.predict(list(pairs))
    vals = out.tolist() if hasattr(out, "tolist") else list(out)
    return [float(v) for v in vals]


def is_hallucinated(s):
    """Umbral de alucinación: score < 0.5 => hipótesis NO soportada por la premisa."""
    return s < HALLUCINATION_THRESHOLD
