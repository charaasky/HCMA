#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_forecast.py — tests deterministas del módulo forecast (stdlib).

Verifica: agregación de telemetry, baselines (naive/media_movil/ewma), evaluación de error y
degradación graciosa de TimesFM (no instalado -> (None, motivo)). Exit 0 = OK, 1 = FAIL.
"""
import os
import sys
import tempfile

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import sqlite3
import forecast as FC  # noqa: E402

FAIL = []


def check(nombre, cond, detalle=""):
    print(("  ✅ " if cond else "  ❌ ") + nombre + (("  " + str(detalle)) if detalle else ""))
    if not cond:
        FAIL.append(nombre)


def _tmp_db(rows):
    db = os.path.join(tempfile.mkdtemp(), "telemetry.db")
    c = sqlite3.connect(db)
    c.execute("""CREATE TABLE calls (id INTEGER PRIMARY KEY, ts TEXT, model TEXT,
                 call_type TEXT, prompt_tokens INTEGER, completion_tokens INTEGER,
                 latency_ms REAL, cost_usd REAL, cached INTEGER, note TEXT)""")
    for ts, ct, pt, cpt, lat, cost in rows:
        c.execute("INSERT INTO calls(ts,model,call_type,prompt_tokens,completion_tokens,"
                  "latency_ms,cost_usd,cached,note) VALUES(?,?,?,?,?,?,?,0,'')",
                  (ts, "m", ct, pt, cpt, lat, cost))
    c.commit()
    c.close()
    return db


def test_agregar():
    # 3 horas, 2 eventos/hora en las primeras dos
    db = _tmp_db([
        ("2026-01-01T00:00:00Z", "evasion", 0, 10, 0, 0.5),
        ("2026-01-01T00:30:00Z", "evasion", 0, 10, 0, 0.5),
        ("2026-01-01T01:15:00Z", "llm", 100, 100, 500, 0.25),
        ("2026-01-01T02:00:00Z", "llm", 50, 50, 300, 0.10),
    ])
    b, v = FC.agregar(db, metrica="conteo", call_types=("evasion",), granularidad="hora")
    check("agregar conteo evasion -> [2,0,0]", v == [2.0, 0.0, 0.0], str(v))

    b, v = FC.agregar(db, metrica="costo", granularidad="hora")
    check("agregar costo total -> [1.0,0.25,0.10]", v == [1.0, 0.25, 0.10], str(v))

    b, v = FC.agregar(db, metrica="tokens", call_types=("llm",), granularidad="hora")
    check("agregar tokens llm -> [0,200,100]", v == [0.0, 200.0, 100.0], str(v))


def test_baselines():
    vals = [2.0, 4.0, 6.0, 8.0]
    check("naive = último", FC.forecast_naive(vals) == 8.0)
    check("media_movil(3) = (4+6+8)/3 = 6", FC.forecast_media_movil(vals, window=3) == 6.0)
    # ewma alpha=0.5 sobre [2,4,6,8]: 2 -> 3 -> 4.5 -> 6.25
    check("ewma(0.5) = 6.25", abs(FC.forecast_ewma(vals, alpha=0.5) - 6.25) < 1e-9)


def test_evaluate():
    e = FC.evaluate([10.0, 20.0], [12.0, 18.0])
    check("evaluate MAE=2.0", e["mae"] == 2.0, str(e))
    check("evaluate RMSE=2.0", e["rmse"] == 2.0, str(e))
    # MAPE = (|10-12|/10 + |20-18|/20)/2 *100 = (0.2+0.1)/2*100 = 15
    check("evaluate MAPE=15%", e["mape"] == 15.0, str(e))


def test_timesfm_degradacion():
    val, motivo = FC.forecast_timesfm([1.0, 2.0, 3.0])
    check("timesfm no instalado -> (None, motivo)", val is None and isinstance(motivo, str), str(motivo))


if __name__ == "__main__":
    test_agregar()
    test_baselines()
    test_evaluate()
    test_timesfm_degradacion()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
