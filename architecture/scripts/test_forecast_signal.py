#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_forecast_signal.py — señal de forecast cableada al monitor (op + trigger anti-promoción).

Verifica: (1) forecast_signal calcula drift; (2) op escribir_forecast persiste observed
(verified=0/authority=0, fuente forecast:<metodo>); (3) el trigger DB bloquea la promoción a
verified; (4) la op está en GOVERNANCE_OPS (humano) y NO en AGENT_OPS. Exit 0 = OK, 1 = FAIL.
"""
import os
import sys
import tempfile
import sqlite3

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import forecast as FC  # noqa: E402
import monitor_multiplex as MM  # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402
from monitor_facade import MonitorFacade  # noqa: E402

FAIL = []


def check(nombre, cond, detalle=""):
    print(("  ✅ " if cond else "  ❌ ") + nombre + (("  " + str(detalle)) if detalle else ""))
    if not cond:
        FAIL.append(nombre)


def _tmp_telemetry(rows):
    db = os.path.join(tempfile.mkdtemp(), "telemetry.db")
    c = sqlite3.connect(db)
    c.execute("""CREATE TABLE calls (id INTEGER PRIMARY KEY, ts TEXT, model TEXT,
                 call_type TEXT, prompt_tokens INTEGER, completion_tokens INTEGER,
                 latency_ms REAL, cost_usd REAL, cached INTEGER, note TEXT)""")
    for ts, ct, cost in rows:
        c.execute("INSERT INTO calls(ts,model,call_type,prompt_tokens,completion_tokens,"
                  "latency_ms,cost_usd,cached,note) VALUES(?,?,?,0,10,0,?,0,'')", (ts, "m", ct, cost))
    c.commit()
    c.close()
    return db


def test_forecast_signal():
    # 4 horas: 2, 4, 6, 10 eventos de detección (el último es un pico)
    rows = []
    for h, n in enumerate((2, 4, 6, 10)):
        for _ in range(n):
            rows.append((f"2026-01-01T0{h}:00:00Z", "evasion", 0.0))
    db = _tmp_telemetry(rows)
    sig = FC.forecast_signal(db, metrica="conteo", call_types=("evasion",),
                             granularidad="hora", metodo="ewma")
    check("forecast_signal devuelve drift > 0 (pico sobre baseline)",
          sig is not None and sig["drift"] > 0 and sig["ultimo_valor"] == 10.0, str(sig))
    check("forecast_signal tier observed", sig is not None and sig["tier"] == "observed", str(sig))


def test_escribir_forecast():
    m = HCMAMemorySQLite(os.path.join(tempfile.mkdtemp(), "hcma.db"))
    mf = MonitorFacade(m)
    r = mf.request({"tipo": "escribir_forecast", "key": "forecast:drift:deteccion",
                  "value": {"actual": 10.0, "forecast": 6.0, "drift": 4.0}, "metodo": "ewma"})
    check("escribir_forecast ok + tier observed", r.get("ok") and r.get("tier") == "observed", str(r))
    f = m.current_raw("forecast:drift:deteccion")  # observed (authority=0) => current() no lo ve
    check("fact observed (verified=0 authority=0 source=forecast:ewma)",
          f is not None and not f["verified"] and not f["authority"]
          and f["fuente"] == "forecast:ewma", str(f))
    # promoción a verified debe ser bloqueada por el trigger DB
    try:
        m.write("forecast:drift:deteccion", {"drift": 99.0}, source="ingeniero", verified=True)
        check("promoción de forecast a verified BLOQUEADA", False, "no debería haber escrito")
    except Exception:
        check("promoción de forecast a verified BLOQUEADA", True)


def test_key_invalida():
    m = HCMAMemorySQLite(os.path.join(tempfile.mkdtemp(), "hcma.db"))
    mf = MonitorFacade(m)
    r = mf.request({"tipo": "escribir_forecast", "key": "noforecast:x", "value": 1})
    check("key sin prefijo forecast: rechazada", r.get("ok") is False, str(r))


def test_allowlist():
    check("escribir_forecast en GOVERNANCE_OPS (humano)", "escribir_forecast" in MM.GOVERNANCE_OPS)
    check("escribir_forecast NO en AGENT_OPS (agente no confiable)",
          "escribir_forecast" not in MM.AGENT_OPS)


if __name__ == "__main__":
    test_forecast_signal()
    test_escribir_forecast()
    test_key_invalida()
    test_allowlist()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
