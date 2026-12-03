#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""baselines.py — contrato de los 4 baselines de la batería (esqueleto, §7 del diseño).

Cada baseline expone la misma interfaz para que el harness los corra bajo el MISMO protocolo y
las MISMAS métricas (comparabilidad real). La escalera de ablación está en docs/benchmark_battery.md §1:

  B0 rag               : chunks + embedding + cosine + LLM (sin store/gate/verificador).
  B1 simple_versioning : store versionado real, pero el LECTOR es el LLM (sin gate, sin verificador).
  B2 no_gating         : store + verificador, pero el GATE lo hace el LLM (sin hcma_recall).
  B3 hcma_full         : store + gate + verificador + gobernanza.

Este archivo define el CONTRATO y los stubs. La implementación real va por fases (B1 y B3 primero).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

BASELINE_IDS = ("rag", "simple_versioning", "no_gating", "hcma_full")


@dataclass
class Answer:
    """Resultado de un baseline para un prompt. El harness junta estos y delega el scoring."""
    answer: str
    evidence: list[dict] = field(default_factory=list)   # hechos citados con procedencia
    trace: list[dict] = field(default_factory=list)       # etapas con t0/t1/tokens/cost
    tokens: dict[str, int] = field(default_factory=dict)  # {"prompt": n, "completion": n}
    abstained: bool = False


@runtime_checkable
class Baseline(Protocol):
    id: str  # uno de BASELINE_IDS

    def load(self, scenario: dict) -> None: ...
    def answer(self, prompt: str) -> Answer: ...
    def teardown(self) -> None: ...


class RagBaseline:
    """B0 — RAG convencional: chunks embebidos + cosine top-k + LLM libre (sin HCMA)."""
    id = "rag"

    def load(self, scenario: dict) -> None:
        # setup.facts -> chunks -> embeddings (modelo pineado)
        raise NotImplementedError("B0 pendiente (fase posterior)")

    def answer(self, prompt: str) -> Answer:
        raise NotImplementedError

    def teardown(self) -> None:
        pass


class SimpleVersioningBaseline:
    """B1 — store versionado real, pero el LECTOR es el LLM (metadatos crudos, él decide)."""
    id = "simple_versioning"

    def load(self, scenario: dict) -> None:
        # import sqlite_memory; cargar setup en HCMAMemorySQLite
        raise NotImplementedError("B1: primera fase de implementación")

    def answer(self, prompt: str) -> Answer:
        raise NotImplementedError

    def teardown(self) -> None:
        pass


class NoGatingBaseline:
    """B2 — store + verificador, pero el GATE (¿existe el hecho? ¿qué entidad?) lo hace el LLM."""
    id = "no_gating"

    def load(self, scenario: dict) -> None:
        raise NotImplementedError("B2 pendiente")

    def answer(self, prompt: str) -> Answer:
        raise NotImplementedError

    def teardown(self) -> None:
        pass


class HcmaFullBaseline:
    """B3 — HCMA completo: store + gate determinista (hcma_recall) + verificador + gobernanza."""
    id = "hcma_full"

    def load(self, scenario: dict) -> None:
        # import sqlite_memory, hcma_recall; cargar setup; gate determinista activo
        raise NotImplementedError("B3: primera fase de implementación")

    def answer(self, prompt: str) -> Answer:
        raise NotImplementedError

    def teardown(self) -> None:
        pass


BASELINES: dict[str, type[Baseline]] = {
    "rag": RagBaseline,
    "simple_versioning": SimpleVersioningBaseline,
    "no_gating": NoGatingBaseline,
    "hcma_full": HcmaFullBaseline,
}
