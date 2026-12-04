#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Test provider-agnostic `_decompose_calculation` routing.

The LLM only decomposes a calculation into JSON; execution belongs to the
deterministic AST calculator and does not depend on the provider. Verify routing
to the Google, Anthropic, and OpenAI-compatible forwarders, plus fail-closed
handling when the provider does not return JSON.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
sys.path.insert(0, HERE)
sys.path.insert(0, SCRIPTS)

import llm_gateway as LG  # noqa: E402

_SPEC = ('{"es_calculo": true, "inputs": {"a": 2, "b": 3}, '
         '"formulas": [{"name": "suma", "expr": "a+b", "unit": ""}]}')


def main():
    ok = True

    def check(name, cond, detail=""):
        nonlocal ok
        ok &= cond
        print(f"  [{'OK' if cond else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""))

    via = []

    def mock_google(base, key, body):
        via.append("google")
        return {"candidates": [{"content": {"parts": [{"text": _SPEC}]}}], "usageMetadata": {}}

    def mock_anthropic(base, key, body):
        via.append("anthropic")
        return {"content": [{"type": "text", "text": _SPEC}], "usage": {}}

    def mock_openai(base, key, body):
        via.append("openai")
        return {"choices": [{"message": {"role": "assistant", "content": _SPEC}}], "usage": {}}

    LG._forward_google = mock_google
    LG._forward_anthropic = mock_anthropic
    LG._forward_openai = mock_openai

    # 1) Google
    LG._conn = lambda: ("https://generativelanguage.googleapis.com", "k", "google")
    d = LG._decompose_calculation("cuanto es 2+3", "test-model")
    check("google -> _forward_google + parses JSON",
          via == ["google"] and isinstance(d, dict) and d.get("es_calculo") is True,
          f"via={via} d={d}")

    # 2) Anthropic
    via.clear()
    LG._conn = lambda: ("https://api.anthropic.com", "k", "anthropic")
    d = LG._decompose_calculation("cuanto es 2+3", "test-model")
    check("anthropic -> _forward_anthropic + parses JSON",
          via == ["anthropic"] and isinstance(d, dict) and d.get("es_calculo") is True,
          f"via={via} d={d}")

    # 3) OpenAI-compatible (OpenRouter uses this route)
    via.clear()
    LG._conn = lambda: ("https://openrouter.ai/api/v1", "k", "openrouter")
    d = LG._decompose_calculation("cuanto es 2+3", "test-model")
    check("openrouter -> _forward_openai + parses JSON",
          via == ["openai"] and isinstance(d, dict) and d.get("es_calculo") is True,
          f"via={via} d={d}")

    # 4) no JSON -> None (fail-closed, do not invent a specification)
    LG._conn = lambda: ("https://openrouter.ai/api/v1", "k", "openrouter")
    LG._forward_openai = lambda *a, **k: {"choices": [{"message": {"content": "no soy json"}}], "usage": {}}
    d = LG._decompose_calculation("que es la entropia", "test-model")
    check("no-JSON -> None", d is None, f"d={d}")

    print("\nRESULT:", "✔ provider-agnostic decomposition OK" if ok else "✘ failures detected")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
