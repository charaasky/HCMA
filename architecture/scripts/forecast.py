#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""forecast.py — forecasting de series temporales de HCMA (stdlib only).

Un forecast es una SEÑAL advisory (tier='observed'), NUNCA un hecho verificado: no decide nada
por sí solo; lo consume un detector/humano. Se mantiene el invariante memory-first.

Backends:
  - baseline (naive / media_movil / ewma): siempre disponible, stdlib.
  - timesfm (opcional): import lazy; si `timesfm` no está instalado o no hay pesos, devuelve
    (None, motivo) sin romper. Es un drop-in para benchmark cuando exista GPU/CPU suficiente.

Fuente: telemetry.db::calls (ts, call_type, prompt_tokens, completion_tokens, latency_ms,
cost_usd). La serie más densa es la de EVENTOS DE DETECCIÓN (call_type evasion/contaminacion).
"""
import math
import os
import sqlite3
from datetime import datetime, timezone

_SEG = {"seg": 1, "min": 60, "hora": 3600, "dia": 86400}


def _parse_ts(ts):
    """'2026-11-28T20:46:27Z' -> epoch float (UTC)."""
    if isinstance(ts, (int, float)):
        return float(ts)
    s = str(ts).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    return datetime.fromisoformat(s).timestamp()


def _metric_value(row, metrica):
    if metrica == "conteo":
        return 1.0
    if metrica == "costo":
        return float(row["cost_usd"] or 0.0)
    if metrica == "tokens":
        return float(row["prompt_tokens"] or 0.0) + float(row["completion_tokens"] or 0.0)
    if metrica == "latencia":
        return float(row["latency_ms"] or 0.0)
    raise ValueError(f"metrica desconocida: {metrica}")


def agregar(db_path, metrica="conteo", call_types=None, granularidad="hora"):
    """Agrega telemetry.db::calls en buckets uniformes, rellenando huecos con 0.

    Devuelve (buckets, valores): listas paralelas de epoch (inicio de bucket) y valor.
    call_types: None (todas) o secuencia de tipos ('evasion', 'contaminacion', 'llm', ...)."""
    if not os.path.exists(db_path):
        return [], []
    step = _SEG.get(granularidad, 3600)
    c = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    c.row_factory = sqlite3.Row
    try:
        # Rango COMPLETO (independiente del filtro): así una serie filtrada (p.ej. solo 'evasion')
        # cubre todo el timeline con buckets vacíos en 0, necesario para tasa/forecast.
        rng = c.execute("SELECT MIN(ts) AS lo, MAX(ts) AS hi FROM calls").fetchone()
        if rng is None or rng["lo"] is None:
            return [], []
        q = "SELECT ts, call_type, prompt_tokens, completion_tokens, latency_ms, cost_usd FROM calls"
        params = []
        if call_types:
            q += " WHERE call_type IN (%s)" % ",".join("?" * len(call_types))
            params = list(call_types)
        q += " ORDER BY ts"
        rows = c.execute(q, params).fetchall()
    finally:
        c.close()
    if not rows:
        return [], []
    t0 = _parse_ts(rng["lo"])
    t1 = _parse_ts(rng["hi"])
    # bucket índice = floor((ts - t0) / step)
    n = int((t1 - t0) // step) + 1
    vals = [0.0] * n
    for r in rows:
        idx = int((_parse_ts(r["ts"]) - t0) // step)
        if 0 <= idx < n:
            vals[idx] += _metric_value(r, metrica)
    buckets = [t0 + i * step for i in range(n)]
    return buckets, vals


# ── Baselines (stdlib) ──────────────────────────────────────────────────────
def forecast_naive(vals):
    """Último valor observado (el baseline más simple)."""
    return float(vals[-1]) if vals else 0.0


def forecast_media_movil(vals, window=3):
    """Media de los últimos `window` buckets."""
    w = vals[-window:] if len(vals) >= window else vals
    return sum(w) / len(w) if w else 0.0


def forecast_ewma(vals, alpha=0.3):
    """EWMA sobre toda la serie; el forecast es el último nivel suavizado."""
    if not vals:
        return 0.0
    s = float(vals[0])
    for v in vals[1:]:
        s = alpha * float(v) + (1 - alpha) * s
    return s


# ── TimesFM (opcional, lazy) ────────────────────────────────────────────────
def forecast_timesfm(vals, horizonte=1):
    """Forecast zero-shot con TimesFM (arXiv:2310.10688). Devuelve (valor, None) o (None, motivo).

    NO se importa al cargar el módulo: solo si está instalado (`pip install timesfm`) y hay pesos.
    En un host sin GPU es CPU-only (TimesFM-1.0 ~200M params, factible pero lento)."""
    try:
        import timesfm  # noqa: F401
    except Exception as e:
        return None, f"timesfm no instalado ({e.__class__.__name__}); pip install timesfm + pesos HF"
    if not vals:
        return None, "serie vacía"
    try:
        # TimesFM espera un dataframe con columnas 'unique_id', 'ds', 'y' y frecuencia.
        # Sin pandas/torch no se puede construir el input; se delega a un helper que NO
        # es stdlib. Devolvemos 'no disponible' en este entorno sin dependencias.
        return None, "requiere pandas+torch (no stdlib): ejecutar en host con GPU/CPU"
    except Exception as e:
        return None, f"timesfm falló: {e.__class__.__name__}: {e}"


# ── Evaluación ──────────────────────────────────────────────────────────────
def _error(actual, predicho):
    return [abs(a - p) for a, p in zip(actual, predicho)]


def evaluate(actual, predicho):
    """Métricas de error (MAE, MAPE, RMSE) entre listas paralelas."""
    if len(actual) != len(predicho) or not actual:
        return {"mae": None, "mape": None, "rmse": None, "n": 0}
    err = _error(actual, predicho)
    mae = sum(err) / len(err)
    rmse = math.sqrt(sum(e * e for e in err) / len(err))
    mape_parts = []
    for a, p in zip(actual, predicho):
        if a != 0:
            mape_parts.append(abs(a - p) / abs(a))
    mape = (sum(mape_parts) / len(mape_parts) * 100.0) if mape_parts else None
    return {"mae": round(mae, 4), "mape": round(mape, 2) if mape is not None else None,
            "rmse": round(rmse, 4), "n": len(actual)}


def predecir(db_path, metrica="conteo", call_types=None, granularidad="hora",
             metodo="ewma", holdout=3, window=3, alpha=0.3):
    """Benchmark one-step-ahead: usa los primeros N-holdout buckets como historia y pronostica
    los últimos `holdout` de forma rodante. Devuelve {serie, actual, predicho, error, metodo}."""
    buckets, vals = agregar(db_path, metrica=metrica, call_types=call_types,
                            granularidad=granularidad)
    if len(vals) < holdout + 1:
        return {"serie": vals, "actual": [], "predicho": [], "error": None,
                "metodo": metodo, "nota": f"serie muy corta ({len(vals)} buckets < holdout+1)"}
    predicho = []
    for i in range(len(vals) - holdout, len(vals)):
        hist = vals[:i]
        if metodo == "naive":
            predicho.append(forecast_naive(hist))
        elif metodo == "media_movil":
            predicho.append(forecast_media_movil(hist, window=window))
        elif metodo == "ewma":
            predicho.append(forecast_ewma(hist, alpha=alpha))
        else:
            raise ValueError(f"metodo desconocido: {metodo}")
    actual = vals[len(vals) - holdout:]
    return {"serie": vals, "actual": actual, "predicho": predicho,
            "error": evaluate(actual, predicho), "metodo": metodo, "nota": None}


def forecast_signal(db_path, metrica="conteo", call_types=None, granularidad="hora",
                    metodo="ewma", alpha=0.3):
    """Señal ADVISORY de drift: último valor vs forecast de la línea de base.

    drift > 0 => el valor real supera lo esperado (p.ej. más eventos de detección que la
    baseline). Es una SEÑAL (tier observed), NO un veredicto: la consume un detector/humano.
    Devuelve dict o None (serie muy corta)."""
    buckets, vals = agregar(db_path, metrica=metrica, call_types=call_types,
                            granularidad=granularidad)
    if len(vals) < 2:
        return None
    actual = vals[-1]
    hist = vals[:-1]
    if metodo == "media_movil":
        forecast = forecast_media_movil(hist)
    elif metodo == "naive":
        forecast = forecast_naive(hist)
    else:
        forecast = forecast_ewma(hist, alpha=alpha)
    return {
        "metrica": metrica,
        "call_types": list(call_types) if call_types else None,
        "granularidad": granularidad,
        "metodo": metodo,
        "ultimo_valor": round(actual, 4),
        "forecast": round(forecast, 4),
        "drift": round(actual - forecast, 4),
        "n_buckets": len(vals),
        "tier": "observed",
    }
