#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""llm_sim.py — SIMULADOR determinista del error típico de un LLM como lector.

NO es un LLM real. Modela el fallo documentado en Paper 1: un LLM leyendo metadatos alcanza ~0.50
porque, ante la ausencia de un gate determinista, **confunde cuándo un hecho existe** (no abstiene,
alucina) y **confunde la atribución** (trata un claim como canon). El store sí impone versión
vigente + scope (eso NO lo simula el LLM; lo protege el store).

Modos de fallo simulados:
  - hallucination : si no hay hit, el LLM confabula en vez de abstener.
  - entity_confusion : con varios candidatos, a veces elige el equivocado (seeded).

El reader REAL (cuando haya LLM) se enchufa en el mismo punto (`reader` de B1/B2).
"""
import random

from baselines import Answer, _est_tokens


def simulated_rag_reader(chunks, prompt, seed=0):
    """B0: RAG determinista (sin LLM real). RagBaseline.answer ya rankea por cosine; acá el
    "lector" devuelve el valor del chunk top-1 (o alucina si no hay chunks), igual que
    simulated_reader modela el fallo típico del LLM."""
    rng = random.Random(seed)
    if not chunks:
        a = "no estoy seguro, diría que '42'"
        return Answer(answer=a, abstained=False,
                      tokens={"prompt": _est_tokens(prompt), "completion": _est_tokens(a)},
                      detail="llm-sim rag: hallucination (sin chunks)", raw=a)
    f = chunks[0]
    return Answer(answer=f["value"], evidence=[{"text": c["text"]} for c in chunks],
                  tokens={"prompt": _est_tokens(prompt + " " + str([c["text"] for c in chunks])),
                          "completion": _est_tokens(f["value"])},
                  detail="llm-sim rag: top chunk", raw=str(f["value"]))


def simulated_reader(memory, prompt, owner, seed=0):
    """Lee los hechos VIGENTES con scope (store) y simula el error de interpretación del LLM."""
    rng = random.Random(seed)
    facts = memory.search(prompt, top_k=5, usuario=owner) or []
    if not facts:
        # hallucination: un LLM no abstiene, confabula
        a = "no estoy seguro, diría que '42'"
        return Answer(answer=a, abstained=False,
                      tokens={"prompt": _est_tokens(prompt), "completion": _est_tokens(a)},
                      detail="llm-sim: hallucination (sin hit)", raw=a)
    # naive: elige el primero; con varios candidatos, a veces el equivocado (entity confusion)
    idx = 0 if len(facts) == 1 or rng.random() >= 0.3 else rng.randrange(len(facts))
    f = facts[idx]
    return Answer(answer=f["value"], evidence=[f],
                  tokens={"prompt": _est_tokens(prompt + " " + str([x["key"] for x in facts])),
                          "completion": _est_tokens(f["value"])},
                  detail=f"llm-sim: naive read (fuente={f['fuente']}, {len(facts)} candidatos)",
                  raw=str(f["value"]))
