# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""RecallGate — deterministic memory-first recall gate + Fact type."""
from dataclasses import dataclass, field
from typing import Any, Optional

from ._core.hcma_recall import resolve as _resolve


@dataclass
class Fact:
    """A governed fact (canonical fields, as returned by the store)."""
    key: str
    value: Any
    version: Optional[int] = None
    verified: bool = False
    authority: bool = False
    stale: bool = False
    fuente: str = "base"
    meta: dict = field(default_factory=dict)


class RecallGate:
    """Deterministic memory-first recall. The LLM never decides whether a fact exists."""

    def __init__(self, memory, top_k=5):
        self.memory = memory
        self.top_k = top_k

    def resolve(self, query, usuario=None):
        return _resolve(query, self.memory, top_k=self.top_k, usuario=usuario)

    __call__ = resolve
