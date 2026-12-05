# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""RecallGate — deterministic memory-first recall gate + Fact type."""
import os
import sys
from dataclasses import dataclass, field
from typing import Any, Optional

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SCRIPTS = os.path.join(_REPO, "architecture", "scripts")
if _SCRIPTS not in sys.path:
    sys.path.insert(0, _SCRIPTS)

from hcma_recall import resolve as _resolve  # noqa: E402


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
