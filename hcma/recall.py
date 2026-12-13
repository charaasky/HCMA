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


import functools as _user_compat_functools


def _accept_legacy_user_keyword(function):
    """Keep accepting the historical usuario keyword at the Python boundary."""
    @_user_compat_functools.wraps(function)
    def wrapper(*args, **kwargs):
        if "usuario" in kwargs:
            if "user" in kwargs:
                raise TypeError(f"{function.__name__} received both usuario and user")
            kwargs["user"] = kwargs.pop("usuario")
        return function(*args, **kwargs)
    return wrapper


class RecallGate:
    """Deterministic memory-first recall. The LLM never decides whether a fact exists."""

    def __init__(self, memory, top_k=5):
        self.memory = memory
        self.top_k = top_k

    @_accept_legacy_user_keyword
    def resolve(self, query, user=None):
        return _resolve(query, self.memory, top_k=self.top_k, usuario=user)

    __call__ = resolve
