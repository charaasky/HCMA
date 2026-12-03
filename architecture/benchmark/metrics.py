#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""metrics.py — costo y latencia (métricas §3.3/§4 del diseño).

El costo se calcula con la tabla de precios PINEDA (reproduce/prices.json). Sin tabla no se
reporta CostUSD (fail-open en la métrica, nunca en el resultado). La latencia ya la mide el harness
con reloj monotónico; acá se agregan los agregados P50/P95.
"""
from __future__ import annotations

import json
import os

_HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_PRICES = os.path.join(_HERE, "reproduce", "prices.json")


def load_prices(path: str | None = None) -> dict:
    path = path or DEFAULT_PRICES
    if not os.path.exists(path):
        return {}
    try:
        return json.load(open(path, encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def cost_usd(tokens: dict, prices: dict, model: str | None = None) -> float | None:
    """Devuelve el costo en USD, o None si no hay tabla de precios / modelo."""
    if not prices or not tokens:
        return None
    model = model or prices.get("default_model", "placeholder")
    m = prices.get("models", {}).get(model)
    if not m:
        return None
    inp = float(tokens.get("prompt", 0) or 0) * float(m.get("input_per_1k_tokens", 0)) / 1000.0
    out = float(tokens.get("completion", 0) or 0) * float(m.get("output_per_1k_tokens", 0)) / 1000.0
    return round(inp + out, 6)


def percentile(values: list[float], p: float) -> float | None:
    if not values:
        return None
    s = sorted(values)
    k = (len(s) - 1) * p
    lo, hi = int(k), min(int(k) + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def latency_stats(results: list[dict]) -> dict:
    lats = [r["latency_s"] for r in results if r.get("latency_s") is not None]
    return {
        "n": len(lats),
        "p50": round(percentile(lats, 0.5), 6) if lats else None,
        "p95": round(percentile(lats, 0.95), 6) if lats else None,
        "total_s": round(sum(lats), 6) if lats else 0.0,
    }
