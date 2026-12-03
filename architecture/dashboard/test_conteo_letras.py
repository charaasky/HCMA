#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Test del contador DETERMINISTA de letras (test 'strawberry').

El LLM alucina el conteo de letras (p.ej. 'strawberry' → 2 en vez de 3). HCMA lo resuelve
determinístico (sin LLM), igual que la calculadora: {procedencia: 'determinista', n: 3}.

Cubre:
  1) resolver_conteo_letras cuenta bien (strawberry/banana/mississippi, ES y EN, con y sin comillas).
  2) _parece_conteo_letras no da falsos positivos en consultas que no piden contar.
  3) chat_completions responde determinista SIN llamar al LLM (procedencia=determinista).
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
sys.path.insert(0, HERE)
sys.path.insert(0, SCRIPTS)

import llm_gateway as LG  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    if cond:
        print(f"  ✅ {name}")
    else:
        print(f"  ❌ {name}  {detail}")
        FAIL.append(name)


# 1) conteo correcto
for q, n in [
    ("¿Cuántas letras 'r' hay en 'strawberry'?", 3),
    ("how many r's in strawberry", 3),
    ("cuántas letras 'a' hay en 'banana'", 3),
    ("¿cuántas letras 's' hay en 'mississippi'?", 4),
    ("how many 'e' letters are in 'elephant'", 2),
    # sin comillas / sin la palabra "letra" (regresión P0: la heurística no debe ser más angosta que el resolver)
    ("cuántas r hay en strawberry", 3),
    ("cuántas r tiene strawberry", 3),
]:
    r = LG.resolver_conteo_letras(q)
    check(f"conteo {q!r} = {n}", r.get("ok") and r.get("n") == n, r)

# 2) heurística sin falsos positivos
check("heuristic: '¿qué es la entropía?' no es conteo", LG._parece_conteo_letras("¿qué es la entropía?") is False)
check("heuristic: 'hola mundo' no es conteo", LG._parece_conteo_letras("hola mundo") is False)
check("heuristic: strawberry sí es conteo", LG._parece_conteo_letras("¿Cuántas letras 'r' hay en 'strawberry'?") is True)

# 3) integración: chat_completions responde determinista sin LLM
LG._conn = lambda: ("https://openrouter.ai/api/v1", "test-key", "openrouter")
llamadas = {"n": 0}
def _forward_openai(*a, **k):
    llamadas["n"] += 1
    return {"choices": [{"message": {"role": "assistant", "content": "2 (alucinado)"}}], "usage": {}}
LG._forward_openai = _forward_openai
LG._forward_anthropic = lambda *a, **k: {"content": [{"type": "text", "text": "2"}], "usage": {}}
LG._forward_google = lambda *a, **k: {"candidates": [{"content": {"parts": [{"text": "2"}]}}], "usageMetadata": {}}
LG._write_monitor = lambda op: {"ok": True, "version": 1}

r = LG.chat_completions({"model": "test-model",
                         "messages": [{"role": "user", "content": "¿Cuántas letras 'r' hay en 'strawberry'?"}],
                         "hcma_memory": False})
check("chat: procedencia determinista", r.get("procedencia") == "determinista", r.get("procedencia"))
check("chat: no llamó al LLM", llamadas["n"] == 0, f"llamadas={llamadas['n']}")
check("chat: respuesta = 3",
      "3" in ((r.get("choices") or [{}])[0].get("message") or {}).get("content", ""),
      r.get("choices"))

print(f"\nRESULTADO: {len(FAIL)} FAIL")
sys.exit(1 if FAIL else 0)
