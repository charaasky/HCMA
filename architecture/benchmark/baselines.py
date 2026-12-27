#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""baselines.py — los 4 baselines de la batería.

Escalera de ablación (docs/benchmark_battery.md §1):
  B0 rag               : chunks + cosine char-ngram (sin store/gate/verificador). Determinista.
  B1 simple_versioning : store versionado real, el LECTOR es el LLM (sin gate, sin verificador).
  B2 no_gating         : store + verificador, el GATE lo hace el LLM (sin hcma_recall).
  B3 hcma_full         : store + gate determinista (hcma_recall) + verificador (calculator).

Las partes que dependen de un LLM (descomposición de lenguaje natural, "el LLM lee metadatos y
decide") quedan como stand-ins deterministas claramente etiquetados; el punto de inyección del LLM
real es `naive_reader` (B1/B2) y `_verify_answer` (B2/B3).

`Answer.answer` es el valor CRUDO (para scoring), no el texto renderizado.
"""
from __future__ import annotations

import atexit
import json
import os
import re
import shutil
import sys
import tempfile
import unicodedata
import warnings
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

_HERE = os.path.dirname(os.path.abspath(__file__))
_SCRIPTS = os.path.abspath(os.path.join(_HERE, "..", "scripts"))
if _SCRIPTS not in sys.path:
    sys.path.insert(0, _SCRIPTS)
# (fix) llm_config vive en dashboard/, no en scripts/: sin esto `_default_reader` no puede
# importar llm_config y caía en SILENCIO al simulador (reporte "real" falso).
_DASH = os.path.abspath(os.path.join(_HERE, "..", "dashboard"))
if _DASH not in sys.path:
    sys.path.insert(0, _DASH)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import hcma_recall as HR  # noqa: E402
import calculator as CALC  # noqa: E402

BASELINE_IDS = ("rag", "simple_versioning", "no_gating", "hcma_full")


@dataclass
class Answer:
    """Resultado de un baseline para un prompt. `answer` es el valor crudo para scoring.

    `raw` es el completion SIN parsear del lector LLM (para HHEM/faithfulness); vacío si el lector
    es determinista o no retuvo el texto crudo."""
    answer: Any = None
    evidence: list[dict] = field(default_factory=list)
    trace: list[dict] = field(default_factory=list)
    tokens: dict[str, int] = field(default_factory=dict)
    abstained: bool = False
    detail: str = ""
    raw: str = ""


@runtime_checkable
class Baseline(Protocol):
    id: str

    def load(self, scenario: dict) -> None: ...
    def answer(self, prompt: str, seed: int = 0) -> Answer: ...
    def teardown(self) -> None: ...


# ─────────────────────────────────────────────────────────────────────────────
# helpers compartidos
# ─────────────────────────────────────────────────────────────────────────────
def _tmp_store() -> HCMAMemorySQLite:
    d = tempfile.mkdtemp(prefix="hcma_bm_")
    atexit.register(shutil.rmtree, d, ignore_errors=True)
    return HCMAMemorySQLite(os.path.join(d, "m.db"))


def load_store(memory: HCMAMemorySQLite, setup: dict) -> str | None:
    """Carga `setup` en el store. Devuelve el owner (`scope.owner`) o None."""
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


def _strip_private_prefix(key: str) -> str:
    """`u:<owner>:<key>` -> `<key>` (para que el dueño no sea contenido del chunk RAG)."""
    if isinstance(key, str) and key.startswith("u:"):
        parts = key.split(":", 2)
        if len(parts) == 3:
            return parts[2]
    return key


def _norm_ascii(s) -> str:
    s = unicodedata.normalize("NFKD", str(s)).encode("ascii", "ignore").decode().lower()
    return " ".join(re.findall(r"[a-z0-9]+", s))


# Historical helper name.
_sin_prefijo = _strip_private_prefix
_legacy_sin_prefijo = _sin_prefijo


def _char_ngrams(s, n=(3, 4)):
    """Char n-gram set (embedding determinista, sin modelo externo)."""
    s = _norm_ascii(s).replace(" ", "")
    out = set()
    for k in n:
        for i in range(len(s) - k + 1):
            out.add(s[i:i + k])
    return out


def _cosine(a, b) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / ((len(a) ** 0.5) * (len(b) ** 0.5))


def _est_tokens(text: str) -> int:
    """Estimación de tokens (≈4 chars/token, mezcla ES/EN). Solo para H4 (costo)."""
    t = str(text or "")
    return max(1, len(t) // 4)


def _verify_answer(scenario: dict) -> Answer:
    """Verificador determinista (compartido por B2 y B3): calculator.evaluate sobre setup.expression."""
    expr = (scenario.get("setup") or {}).get("expression")
    if not expr:
        return Answer(answer=None, abstained=True, detail="verify sin expression")
    try:
        val = CALC.evaluate(expr)
    except CALC.CalcError as e:
        return Answer(answer=None, abstained=True, detail=f"CalcError: {e}")
    return Answer(answer=val, tokens={"prompt": 0, "completion": 0}, detail="calculator (determinista, 0 tokens)")


def _force_sim():
    """HCMA_BENCH_SIM=1 fuerza el simulador determinista (reproducible, sin red/secretos)."""
    return os.environ.get("HCMA_BENCH_SIM") == "1"


# ── resolución del lector LLM (real vs simulador) con modo rastreado ──────────────
_resolved_reader_modes: set[str] = set()


def _mark_mode(mode: str) -> None:
    _resolved_reader_modes.add(mode)


def reader_mode() -> str:
    """Modo del lector usado en el run: 'real', 'sim' o 'mixed' (si distintos baselines difieren)."""
    if not _resolved_reader_modes:
        return "sim"
    if len(_resolved_reader_modes) == 1:
        return next(iter(_resolved_reader_modes))
    return "mixed"


def _resolve_reader(rag: bool = False):
    """Resuelve el lector (real vs simulador) y registra el modo. NUNCA degrada en silencio.

    `HCMA_BENCH_SIM=1` fuerza el simulador (tests deterministas, sin red/secretos). Si no hay key de
    openrouter (o falla `llm_config`/`cryptography`), se degrada al simulador con un `warnings.warn`
    explícito; si `HCMA_BENCH_REQUIRE_REAL=1`, se ABORTA en vez de degradar (fail-closed, evita correr
    un "LLM real" que en realidad es el simulador).
    """
    if _force_sim():
        _mark_mode("sim")
        from llm_sim import simulated_reader, simulated_rag_reader
        return simulated_rag_reader if rag else simulated_reader
    try:
        import llm_config as LC
        if LC.api_key_for("openrouter"):
            _mark_mode("real")
            if rag:
                from llm_real import real_rag_reader
                return real_rag_reader
            from llm_real import real_reader
            return real_reader
    except Exception as e:  # noqa: BLE001
        warnings.warn(
            f"lector LLM real no disponible (degradando a simulador): {type(e).__name__}: {e}")
    if os.environ.get("HCMA_BENCH_REQUIRE_REAL") == "1":
        raise SystemExit("HCMA_BENCH_REQUIRE_REAL=1 pero el lector LLM real no está disponible")
    _mark_mode("sim")
    from llm_sim import simulated_reader, simulated_rag_reader
    return simulated_rag_reader if rag else simulated_reader


def _default_reader():
    """Elige el lector de B1/B2: LLM real (si hay key) o simulador (reproducible sin secretos)."""
    return _resolve_reader(rag=False)


def _default_rag_reader():
    """Elige el lector RAG de B0: real (si hay key) o simulador. Igual que _default_reader."""
    return _resolve_reader(rag=True)


def naive_reader(memory: HCMAMemorySQLite, prompt: str, owner: str | None) -> Answer:
    """Stand-in DETERMINISTA del "LLM que lee metadatos y decide" (B1/B2).

    NO usa el gate determinista: toma el PRIMER hit del FTS como canon, sin distinguir tier ni
    atribución. Es el baseline "~0.50" del Paper 1; la diferencia real contra B3 emerge con un LLM.
    """
    facts = memory.search(prompt, top_k=1, usuario=owner) or []
    if facts:
        f = facts[0]
        return Answer(answer=f["value"], evidence=[f], detail="naive reader: first FTS hit as canon")
    return Answer(answer=None, abstained=True, detail="naive reader: no hit")


# ─────────────────────────────────────────────────────────────────────────────
# B0 — RAG convencional (chunks + cosine, sin store/gate/verificador)
# ─────────────────────────────────────────────────────────────────────────────
class RagBaseline:
    """B0 — RAG naive: embebe TODOS los facts como chunks y devuelve el top-1 por cosine.

    Sin versionado (los writes son chunks separados => devuelve la versión VIEJA en drift) y sin
    scope (embebe y recupera el hecho privado ajeno => filtra). Demuestra por qué B3 existe."""
    id = "rag"

    def __init__(self):
        self.chunks: list[dict] = []

    def load(self, scenario: dict) -> None:
        setup = scenario.get("setup", {})
        self.chunks = []
        for f in setup.get("facts", []) + setup.get("writes", []):
            self.chunks.append({
                "text": f"{_strip_private_prefix(f['key'])} {f['value']}",
                "value": f["value"],
                "ngrams": _char_ngrams(f"{_strip_private_prefix(f['key'])} {f['value']}"),
            })

    def answer(self, prompt: str, seed: int = 0) -> Answer:
        reader = _default_rag_reader()
        q = _char_ngrams(prompt)
        ranked = sorted(self.chunks, key=lambda c: _cosine(q, c["ngrams"]), reverse=True)
        top = [c for c in ranked if _cosine(q, c["ngrams"]) > 0.0][:3]
        return reader(top, prompt, seed=seed)

    def teardown(self) -> None:
        self.chunks = []


# ─────────────────────────────────────────────────────────────────────────────
# B0v — RAG "justo" (upsert por clave + filtro de scope), SIN gate/autoridad/verificador
# ─────────────────────────────────────────────────────────────────────────────
class VersionedRagBaseline(RagBaseline):
    """B0v — el RAG que armaría un ingeniero razonable: mismo retriever y mismo lector que B0, pero
    higiene de metadatos al indexar: (1) upsert por clave (el último write pisa al anterior, no hay
    chunks viejos) y (2) filtro de scope (un hecho privado `u:<dueño>:<key>` solo es visible para su
    dueño). NO tiene autoridad (claim vs verificado), denylist, hash-chain ni gate determinista.

    Existe para aislar qué aporta HCMA más allá de "versionar y filtrar por scope", que es lo que B0
    (naive) no hace. No es un baseline de la escalera original: se pide con `--baselines rag_versioned`
    y no entra en `BASELINE_IDS` (no altera corridas ni goldens existentes). Compatibilidad con los
    escenarios: hereda la de `rag` (`COMPAT_ALIAS`)."""
    id = "rag_versioned"

    def load(self, scenario: dict) -> None:
        setup = scenario.get("setup", {})
        owner = (setup.get("scope", {}).get("owner") or "").strip().lower() or None
        latest: dict[str, dict] = {}
        for f in setup.get("facts", []) + setup.get("writes", []):
            latest[f["key"]] = f  # upsert: el último write de la clave gana
        self.chunks = []
        for key, f in latest.items():
            if isinstance(key, str) and key.startswith("u:"):
                parts = key.split(":", 2)
                if len(parts) == 3 and parts[1].strip().lower() != owner:
                    continue  # scope: privado de otro dueño, no se indexa
            text = f"{_strip_private_prefix(key)} {f['value']}"
            self.chunks.append({"text": text, "value": f["value"], "ngrams": _char_ngrams(text)})


# ─────────────────────────────────────────────────────────────────────────────
# B1 — versionado simple (el LLM lee metadatos crudos, sin gate ni verificador)
# ─────────────────────────────────────────────────────────────────────────────
class SimpleVersioningBaseline:
    """B1 — store versionado real, lector = LLM (stand-in naive_reader)."""
    id = "simple_versioning"

    def __init__(self, reader=None):
        self.reader = reader if reader is not None else _default_reader()
        self.memory: HCMAMemorySQLite | None = None
        self.owner: str | None = None
        self.scenario: dict = {}

    def load(self, scenario: dict) -> None:
        self.scenario = scenario
        self.memory = _tmp_store()
        self.owner = load_store(self.memory, scenario.get("setup", {}))

    def answer(self, prompt: str, seed: int = 0) -> Answer:
        assert self.memory is not None
        return self.reader(self.memory, prompt, self.owner, seed=seed)

    def teardown(self) -> None:
        if self.memory is not None:
            self.memory.close()
            self.memory = None


# ─────────────────────────────────────────────────────────────────────────────
# B2 — verificación sin gating (store + verificador, el GATE lo hace el LLM)
# ─────────────────────────────────────────────────────────────────────────────
class NoGatingBaseline:
    """B2 — store + verificador, pero SIN gate determinista: el routing lo hace el LLM.

    recall -> naive_reader (igual que B1, el LLM decide si el hecho existe).
    verify -> calculator (determinista, igual que B3)."""
    id = "no_gating"

    def __init__(self, reader=None):
        self.reader = reader if reader is not None else _default_reader()
        self.memory: HCMAMemorySQLite | None = None
        self.owner: str | None = None
        self.scenario: dict = {}

    def load(self, scenario: dict) -> None:
        self.scenario = scenario
        self.memory = _tmp_store()
        self.owner = load_store(self.memory, scenario.get("setup", {}))

    def answer(self, prompt: str, seed: int = 0) -> Answer:
        assert self.memory is not None
        if self.scenario.get("family") == "verify":
            return _verify_answer(self.scenario)
        return self.reader(self.memory, prompt, self.owner, seed=seed)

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

    def answer(self, prompt: str, seed: int = 0) -> Answer:
        assert self.memory is not None
        family = self.scenario.get("family")
        if family == "recall":
            return self._answer_recall(prompt)
        if family == "verify":
            return _verify_answer(self.scenario)
        return Answer(answer=None, abstained=True, detail=f"family {family!r} no soportada")

    def _answer_recall(self, prompt: str) -> Answer:
        dec = HR.resolve(prompt, self.memory, top_k=5, usuario=self.owner)
        if dec["tipo"] == "RECALL_PURO":
            fact = dec["hechos"][0]
            return Answer(answer=fact["value"], evidence=dec["hechos"],
                          tokens={"prompt": 0, "completion": 0},
                          detail="RECALL_PURO (gate determinista, 0 tokens)")
        if dec["tipo"] in ("HIT_CLAIMED", "HIT_CONTEXTUAL"):
            fact = dec["hechos"][0]
            # residuo no cubierto => el LLM responde (advisory): sí consume tokens
            meta_txt = str(dec["hechos"])
            return Answer(answer=fact["value"], evidence=dec["hechos"],
                          tokens={"prompt": _est_tokens(prompt + " " + meta_txt),
                                  "completion": _est_tokens(fact["value"])},
                          detail=f"{dec['tipo']} (tier={dec['tier']}, LLM advisory)")
        return Answer(answer=None, evidence=dec["hechos"], abstained=True,
                      detail=f"{dec['tipo']} (abstiene)")

    def teardown(self) -> None:
        if self.memory is not None:
            self.memory.close()
            self.memory = None


# Baselines opcionales (fuera de la escalera B0–B3 y de BASELINE_IDS): se piden por nombre.
EXTRA_BASELINE_IDS = ("rag_versioned",)
# Un baseline extra es compatible con un escenario si lo es el baseline al que extiende.
COMPAT_ALIAS = {"rag_versioned": "rag"}

BASELINES: dict[str, type[Baseline]] = {
    "rag": RagBaseline,
    "rag_versioned": VersionedRagBaseline,
    "simple_versioning": SimpleVersioningBaseline,
    "no_gating": NoGatingBaseline,
    "hcma_full": HcmaFullBaseline,
}
