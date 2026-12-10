#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_forecast_compare.py — benchmark de forecasting sobre la telemetría REAL de HCMA.

Compara los baselines (naive / media móvil / EWMA) sobre la serie temporal de eventos de
detección (evasion/contaminacion) y, si `timesfm` estuviera instalado, lo incluye. Decide con
holdout (últimos N buckets) cuál método tiene menor error.

NO reemplaza nada automáticamente: reporta y deja la decisión al operador. Exit 0 = OK.

Uso:
    HCMA_TELEMETRY=/path/telemetry.db python3 test_forecast_compare.py
"""
import os
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import forecast as FC  # noqa: E402

DB = os.environ.get("HCMA_TELEMETRY",
                    os.path.join(SCRIPTS, "..", "dashboard", "telemetry.db"))

DETECCION = ("evasion", "contaminacion")


def main():
    print(f"DB: {DB}")
    if not os.path.exists(DB):
        print("SKIP: no existe telemetry.db (sin telemetría REAL que comparar; benchmark, no gate)")
        sys.exit(0)

    print("\n=== 1) Serie de eventos de detección (por hora) ===")
    buckets, vals = FC.agregar(DB, metrica="conteo", call_types=DETECCION, granularidad="hora")
    if not vals:
        print("SKIP: telemetry.db sin eventos de detección (evasion/contaminacion); no hay serie")
        sys.exit(0)
    print(f"  buckets: {len(vals)} · total eventos: {sum(vals):.0f} · "
          f"min/max por bucket: {min(vals):.0f}/{max(vals):.0f}")

    print("\n=== 2) Holdout one-step-ahead (últimos 3 buckets) ===")
    resultados = {}
    for metodo in ("naive", "media_movil", "ewma"):
        r = FC.predecir(DB, metrica="conteo", call_types=DETECCION, granularidad="hora",
                        metodo=metodo, holdout=3)
        resultados[metodo] = r
        err = r["error"] or {}
        print(f"  {metodo:12s} actual={r['actual']} predicho={[round(p,2) for p in r['predicho']]} "
              f"MAE={err.get('mae')} MAPE={err.get('mape')}% RMSE={err.get('rmse')}")

    print("\n=== 3) TimesFM (opcional) ===")
    if len(vals) >= 2:
        val, motivo = FC.forecast_timesfm(vals, horizonte=1)
        if val is None:
            print(f"  ⏭  no disponible acá: {motivo}")
        else:
            print(f"  timesfm forecast: {val}")

    print("\n=== 4) Veredicto ===")
    validos = {m: r["error"]["mae"] for m, r in resultados.items()
               if r["error"] and r["error"]["mae"] is not None}
    if validos:
        mejor = min(validos, key=validos.get)
        for m, mae in sorted(validos.items(), key=lambda kv: kv[1]):
            print(f"  {m:12s} MAE={mae}")
        print(f"  → mejor baseline: {mejor} (MAE={validos[mejor]})")
        print("  TimesFM no se pudo evaluar en este entorno (sin pesos/GPU): NO hay reemplazo aún.")
    else:
        print("  sin datos suficientes para comparar")
    sys.exit(0)


if __name__ == "__main__":
    main()
