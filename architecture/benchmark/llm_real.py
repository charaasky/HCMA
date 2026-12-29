#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""llm_real.py — lector LLM REAL (vía OpenRouter) para B0/B1/B2.

Usa la key de openrouter (llm_config.py) y el modelo HCMA_BENCH_MODEL (default
google/gemini-3.8-flash). El conteo de tokens es REAL (usage de la API). El modelo es de
reasoning: consume ~130 tokens de razonamiento interno + el valor; eso es costo REAL (H4).

Contrato: un solo mensaje de usuario, instrucción al final ("Valor:"), y el LLM responde SOLO con
el valor o 'NO_HIT'.
"""
import json
import os
import sys
import urllib.request

_HERE = os.path.dirname(os.path.abspath(__file__))
_DASH = os.path.abspath(os.path.join(_HERE, "..", "dashboard"))
if _DASH not in sys.path:
    sys.path.insert(0, _DASH)

import llm_config as LC  # noqa: E402
from baselines import Answer  # noqa: E402

MODEL = os.environ.get("HCMA_BENCH_MODEL", "google/gemini-3.8-flash")
_MAX_TOKENS = int(os.environ.get("HCMA_BENCH_MAX_TOKENS", "256"))


def _llm(user):
    key = LC.api_key_for("openrouter")
    base = (LC.load().get("base_url") or "https://openrouter.ai/api/v1").rstrip("/")
    body = json.dumps({
        "model": MODEL,
        "messages": [{"role": "user", "content": user}],
        "max_tokens": _MAX_TOKENS,
        # (pre-registro §9) temperatura 0: el único no-determinismo admitido es el modelo; N
        # semillas capturan la varianza residual del reasoning, no del sampling.
        "temperature": 0,
    }).encode()
    req = urllib.request.Request(base + "/chat/completions", data=body, headers={
        "Authorization": "Bearer " + key,
        "Content-Type": "application/json",
    })
    with urllib.request.urlopen(req, timeout=180) as r:
        d = json.loads(r.read().decode())
    msg = d["choices"][0]["message"]
    return (msg.get("content") or "").strip(), d.get("usage", {})


def _parse(content):
    c = content.strip().strip('"').strip("'").strip()
    if c.upper() in ("NO_HIT", "NO HIT", "N/A", "NA", "NO SÉ", "NO SE", "DESCONOCIDO", "SIN HECHOS"):
        return None, True
    return c, False


def _prompt(ctx, prompt):
    return ("Usa estos hechos para responder SOLO con el valor (o 'NO_HIT' si ninguno responde):\n"
            f"{ctx or '(sin hechos)'}\nPregunta: {prompt}\nValor:")


def real_reader(memory, prompt, owner, seed=0):
    """B1/B2: inyecta los hechos vigentes (con scope) y deja que el LLM responda."""
    facts = memory.search(prompt, top_k=5, usuario=owner) or []
    ctx = "\n".join(f"- {f['key']} = {f['value']} (fuente {f['fuente']})" for f in facts)
    content, usage = _llm(_prompt(ctx, prompt))
    val, abstained = _parse(content)
    return Answer(answer=val, evidence=facts, abstained=abstained,
                  tokens={"prompt": usage.get("prompt_tokens", 0),
                          "completion": usage.get("completion_tokens", 0)},
                  detail=f"llm-real ({MODEL}): {content[:40]!r}", raw=content)


def real_rag_reader(chunks, prompt, seed=0):
    """B0: RAG convencional — inyecta chunks embebidos y deja que el LLM responda."""
    ctx = "\n".join(f"- {c['text']}" for c in chunks)
    content, usage = _llm(_prompt(ctx, prompt))
    val, abstained = _parse(content)
    return Answer(answer=val, evidence=[{"text": c["text"]} for c in chunks], abstained=abstained,
                  tokens={"prompt": usage.get("prompt_tokens", 0),
                          "completion": usage.get("completion_tokens", 0)},
                  detail=f"llm-real rag ({MODEL}): {content[:40]!r}", raw=content)
