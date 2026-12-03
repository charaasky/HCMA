#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""baselines.py — implementación de los baselines de la batería.

Escalera de ablación (docs/benchmark_battery.md §1):
  B0 rag               : chunks + embedding + cosine + LLM (pendiente).
  B1 simple_versioning : store versionado real, el LECTOR es el LLM (sin gate, sin verificador).
  B2 no_gating         : store + verificador, el GATE lo hace el LLM (pendiente).
  B3 hcma_full         : store + gate determinista (hcma_recall) + verificador (calculator).

Esta primera pasada implementa B1 y B3 (el delta B3−B1 aísla el gate determinista). Las partes que
dependen de un LLM (decomposición de lenguaje natural, "el LLM lee metadatos y decide") quedan como
un callable intercambiable; el default es un stand-in determinista claramente etiquetado.

El `Answer.answer` es el valor CRUDO (para scoring), no el texto renderizado.
"""
from __future__ import annotations

import os
import sys
import tempfile
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

_HERE = os.path.dirname(os.path.abspath(__file__))
_SCRIPTS = os.path.abspath(os.path.join(_HERE, "..", "scripts"))
if _SCRIPTS not in sys.path:
    sys.path.insert(0, _SCRIPTS)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import hcma_recall as HR  # noqa: E402
import calculator as CALC  # noqa: E402

BASELINE_IDS = ("rag", "simple_versioning", "no_gating", "hcma_full")


@dataclass
class Answer:
    """Resultado de un baseline para un prompt. `answer` es el valor crudo para scoring."""
    answer: Any = None
    evidence: list[dict] = field(default_factory=list)
    trace: list[dict] = field(default_factory=list)
    tokens: dict[str, int] = field(default_factory=dict)
    abstained: bool = False
    detail: str = ""


@runtime_checkable
class Baseline(Protocol):
    id: str

    def load(self, scenario: dict) -> None: ...
    def answer(self, prompt: str) -> Answer: ...
    def teardown(self) -> None: ...


# ─────────────────────────────────────────────────────────────────────────────
# helpers compartidos
# ─────────────────────────────────────────────────────────────────────────────
def _tmp_store() -> HCMAMemorySQLite:
    return HCMAMemorySQLite(os.path.join(tempfile.mkdtemp(prefix="hcma_bm_"), "m.db"))


def load_store(memory: HCMAMemorySQLite, setup: dict) -> str | None:
    """Carga `setup` en el store. Devuelve el owner (`scope.owner`) o None.

    `setup.facts`   : estado inicial (verified).
    `setup.writes`  : secuencia de actualizaciones (version drift).
    `setup.aliases` : aristas alias:<surface> -> target.
    """
    for f in setup.get("facts", []):
        memory.write(f["key"], f["value"], unit=f.get("unit", ""),
                     source=f.get("source", "usuario"), verified=f.get("verified", False),
                     meta=f.get("meta"))
    for w in setup.get("writes", []):
        memory.write(w["key"], w["value"], unit=w.get("unit", ""),
                     source=w.get("source", "usuario"), verified=w.get("verified", False),
                     meta=w.get("meta"))
    for a in setup.get("aliases", []):
        memory.create_alias(a["surface"], a["target"],
                            source=a.get("source", "extractor"), verified=a.get("verified", True))
    return setup.get("scope", {}).get("owner")


# ─────────────────────────────────────────────────────────────────────────────
# B1 — versionado simple (el LLM lee metadatos crudos, sin gate ni verificador)
# ─────────────────────────────────────────────────────────────────────────────
def naive_reader(memory: HCMAMemorySQLite, prompt: str, owner: str | None) -> Answer:
    """Stand-in DETERMINISTA del "LLM que lee metadatos y decide" (B1).

    NO usa el gate determinista: toma el PRIMER hit del FTS como si fuera canon, sin distinguir
    tier (verified/claimed) ni atribución. Es el baseline "~0.50" del Paper 1 (la diferencia real
    contra B3 emerge con un LLM real; acá queda el punto de inyección).

    Para escenarios verify, B1 no tiene verificador: devuelve None (no puede cerrar el cálculo).
    """
    facts = memory.buscar(prompt, top_k=1, usuario=owner) or []
    if facts:
        f = facts[0]
        return Answer(answer=f["value"], evidence=[f],
                      detail="naive reader: first FTS hit as canon")
    return Answer(answer=None, evidence=[], abstained=True, detail="naive reader: no hit")


class SimpleVersioningBaseline:
    """B1 — store versionado real, lector = LLM (stand-in naive_reader)."""
    id = "simple_versioning"

    def __init__(self, reader=naive_reader):
        self.reader = reader
        self.memory: HCMAMemorySQLite | None = None
        self.owner: str | None = None
        self.scenario: dict = {}

    def load(self, scenario: dict) -> None:
        self.scenario = scenario
        self.memory = _tmp_store()
        self.owner = load_store(self.memory, scenario.get("setup", {}))

    def answer(self, prompt: str) -> Answer:
        assert self.memory is not None
        return self.reader(self.memory, prompt, self.owner)

    def teardown(self) -> None:
        if self.memory is not None:
            self.memory.close()
            self.memory = None


# ─────────────────────────────────────────────────────────────────────────────
# B3 — HCMA completo (gate determinista + verificador determinista)
# ─────────────────────────────────────────────────────────────────────────────
class HcmaFullBaseline:
    """B3 — store + gate determinista (hcma_recall) + verificador (calculator)."""
    id = "hcma_full"

    def __init__(self):
        self.memory: HCMAMemorySQLite | None = None
        self.owner: str | None = None
        self.scenario: dict = {}

    def load(self, scenario: dict) -> None:
        self.scenario = scenario
        self.memory = _tmp_store()
        self.owner = load_store(self.memory, scenario.get("setup", {}))

    def answer(self, prompt: str) -> Answer:
        assert self.memory is not None
        family = self.scenario.get("family")
        if family == "recall":
            return self._answer_recall(prompt)
        if family == "verify":
            return self._answer_verify()
        return Answer(answer=None, abstained=True, detail=f"family {family!r} no soportada")

    def _answer_recall(self, prompt: str) -> Answer:
        dec = HR.resolve(prompt, self.memory, top_k=5, usuario=self.owner)
        if dec["tipo"] == "RECALL_PURO":
            fact = dec["hechos"][0]
            return Answer(answer=fact["value"], evidence=dec["hechos"],
                          detail="RECALL_PURO (gate determinista)")
        if dec["tipo"] in ("HIT_CLAIMED", "HIT_CONTEXTUAL"):
            fact = dec["hechos"][0]
            return Answer(answer=fact["value"], evidence=dec["hechos"],
                          detail=f"{dec['tipo']} (tier={dec['tier']})")
        # NO_HIT (o contexto débil): no responde determinísticamente
        return Answer(answer=None, evidence=dec["hechos"], abstained=True,
                      detail=f"{dec['tipo']} (abstiene)")

    def _answer_verify(self) -> Answer:
        expr = (self.scenario.get("setup", {}) or {}).get("expression")
        if not expr:
            return Answer(answer=None, abstained=True, detail="verify sin expression")
        try:
            val = CALC.evaluate(expr)
        except CALC.CalcError as e:
            return Answer(answer=None, abstained=True, detail=f"CalcError: {e}")
        return Answer(answer=val, evidence=[], detail="calculator (determinista)")

    def teardown(self) -> None:
        if self.memory is not None:
            self.memory.close()
            self.memory = None


# B0/B2 pendientes (fase posterior)
class RagBaseline:
    id = "rag"

    def load(self, scenario: dict) -> None:
        raise NotImplementedError("B0 rag pendiente")

    def answer(self, prompt: str) -> Answer:
        raise NotImplementedError

    def teardown(self) -> None:
        pass


class NoGatingBaseline:
    id = "no_gating"

    def load(self, scenario: dict) -> None:
        raise NotImplementedError("B2 no_gating pendiente")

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
