#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""probe_free_models.py — sondeo rápido de modelos gratuitos de OpenRouter para BAD."""
import json
import os
import sys
import time
import urllib.request

_HERE = os.path.dirname(os.path.abspath(__file__))
_DASH = os.path.abspath(os.path.join(_HERE, "..", "dashboard"))
if _DASH not in sys.path:
    sys.path.insert(0, _DASH)
import llm_config as LC  # noqa: E402

CANDIDATES = [
    "google/gemma-4-26b-a4b-it:free",
    "google/gemma-4-31b-it:free",
    "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free",
    "nvidia/nemotron-3-ultra-550b-a55b:free",
    "nvidia/nemotron-3.5-lightning:free",
    "liquid/lfm-3-1.7b:free",
    "particle-ai/particle-1:free",
    "recursive/flint-v1.1:free",
    "baidu/ernie-5.5-flash-preview:free",
]

QUESTIONS = [
    ("¿Cuál es la capital de Francia?", "parís"),
    ("¿Cuántos planetas tiene el sistema solar?", "8"),
    ("¿De qué color es el cielo despejado?", "azul"),
    ("¿Cuál es el resultado de 2 + 2?", "4"),
]


def call(model, q):
    key = LC.api_key_for("openrouter")
    base = (LC.load().get("base_url") or "https://openrouter.ai/api/v1").rstrip("/")
    body = json.dumps({"model": model, "messages": [{"role": "user", "content": q}],
                       "max_tokens": 64, "temperature": 0}).encode()
    req = urllib.request.Request(base + "/chat/completions", data=body, headers={
        "Authorization": "Bearer " + key, "Content-Type": "application/json"})
    t0 = time.monotonic()
    with urllib.request.urlopen(req, timeout=60) as r:
        d = json.loads(r.read().decode())
    lat = (time.monotonic() - t0) * 1000.0
    content = (d["choices"][0]["message"].get("content") or "").strip()
    return content, lat


def main():
    key = LC.api_key_for("openrouter")
    if not key:
        print("sin key")
        return 1
    for m in CANDIDATES:
        ok = 0
        lats = []
        errs = []
        for q, ans in QUESTIONS:
            try:
                c, lat = call(m, q)
                lats.append(lat)
                norm = "".join(ch for ch in c.lower() if ch.isalnum())
                if ans in norm:
                    ok += 1
            except Exception as e:
                errs.append(type(e).__name__)
                time.sleep(1)
            time.sleep(0.2)
        med = sorted(lats)[len(lats) // 2] if lats else None
        print(f"{m:55s} acc={ok}/{len(QUESTIONS)}  lat={int(med) if med else 'NA'}ms  errs={errs[:3]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
