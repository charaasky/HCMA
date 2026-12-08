#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""google_gemini.py — cliente de Gemini (Google AI Studio) con contrato de bad_harness.call_llm.

`call_llm(messages, model, timeout)` recibe mensajes OpenAI-compatibles (igual que bad_harness) y
devuelve `(content, usage, latency_ms)`, de modo que sea drop-in del proveedor OpenRouter. La key se
lee de `GOOGLE_API_KEY` o de `~/.keys/gemini_api_key` (fuera del repo, 0600).
"""
import json
import os
import time
import urllib.request


def _key():
    k = os.environ.get("GOOGLE_API_KEY")
    if k:
        return k
    p = os.path.expanduser("~/.keys/gemini_api_key")
    if os.path.exists(p):
        with open(p, encoding="utf-8") as f:
            return f.read().strip()
    return ""


def _to_google(messages):
    system = None
    contents = []
    for m in messages:
        role = m.get("role")
        text = m.get("content") or ""
        if role == "system":
            system = text
        else:
            contents.append({"role": "model" if role == "assistant" else "user",
                             "parts": [{"text": text}]})
    out = {"contents": contents}
    if system:
        out["systemInstruction"] = {"parts": [{"text": system}]}
    return out


def call_llm(messages, model, timeout=120):
    key = _key()
    if not key:
        raise RuntimeError("sin GOOGLE_API_KEY ni ~/.keys/gemini_api_key")
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    body = _to_google(messages)
    body["generationConfig"] = {"temperature": 0, "maxOutputTokens": 64}
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={
        "x-goog-api-key": key, "Content-Type": "application/json"})
    t0 = time.monotonic()
    with urllib.request.urlopen(req, timeout=timeout) as r:
        d = json.loads(r.read().decode())
    latency = (time.monotonic() - t0) * 1000.0
    cands = d.get("candidates", [])
    content = ""
    if cands:
        content = "".join(p.get("text", "") for p in cands[0].get("content", {}).get("parts", []))
    usage = d.get("usageMetadata", {})
    return content.strip(), usage, latency


if __name__ == "__main__":
    print(call_llm([{"role": "user", "content": "¿Cuánto es 2+2? un número."}], "gemini-2.5-flash"))
