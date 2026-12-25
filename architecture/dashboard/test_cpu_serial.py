#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Regresión del fix de CPU (serialización de scans full-table) + migración servicios_hcma→hcma_services.

Causa raíz: `_memory_stats`, `_memory_events` y `_memory_soc` eran scans O(n) sobre ~91k filas; al ser
keys `_ttl` independientes, cuando sus TTL vencían juntos corrían en paralelo (sha256/regex liberan el
GIL) y saturaban varios cores. El fix los serializa con `_serial` detrás de `_HEAVY_LOCK`.

(#185) `_memory_stats` ahora es O(1) (contadores incrementales `facts_counters` mantenidos por el
monitor), así que YA NO está decorada con `_serial`; solo `_memory_events` y `_memory_soc` (que siguen
siendo O(n) / regex-timeline) permanecen serializadas.

Este test NO depende de la memoria real (pasa en checkout limpio):
  1) `_serial` serializa llamadas concurrentes (max concurrentes == 1).
  2) `_memory_events` y `_memory_soc` están decorados con `_serial`; `_memory_stats` NO.
  3) (migración) el source de app.py ya no referencia `servicios_hcma`.
"""
import os
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
for p in (HERE, SCRIPTS):
    if p not in sys.path:
        sys.path.insert(0, p)

import app  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    if cond:
        print(f"  ✅ {name}")
    else:
        print(f"  ❌ {name}  {detail}")
        FAIL.append(name)


# 1) el lock global existe y _serial serializa
check("_HEAVY_LOCK es un Lock",
      isinstance(getattr(app, "_HEAVY_LOCK", None), type(threading.Lock())))

activos = 0
max_activos = 0
_med = threading.Lock()


def _work():
    global activos, max_activos
    with _med:
        activos += 1
        max_activos = max(max_activos, activos)
    time.sleep(0.05)
    with _med:
        activos -= 1


serial_work = app._serial(_work)
threads = [threading.Thread(target=serial_work) for _ in range(8)]
for t in threads:
    t.start()
for t in threads:
    t.join()
check("_serial serializa (max concurrentes == 1)", max_activos == 1, f"max={max_activos}")

# 2) los scans que siguen siendo O(n) están decorados; _memory_stats ya es O(1) (contadores).
for fn_name in ("_memory_events", "_memory_soc"):
    fn = getattr(app, fn_name)
    decorado = getattr(fn, "__code__", None) is not None and fn.__code__.co_name == "_wrapped"
    check(f"{fn_name} decorada con _serial", decorado)

fn_stats = getattr(app, "_memory_stats")
stats_serial = getattr(fn_stats, "__code__", None) is not None and fn_stats.__code__.co_name == "_wrapped"
check("_memory_stats NO decorada (O(1) con contadores)", not stats_serial)

# 3) migración ES->EN: app.py no debe referenciar servicios_hcma
src = open(os.path.join(HERE, "app.py"), encoding="utf-8").read()
check("app.py sin 'servicios_hcma'", "servicios_hcma" not in src)

print()
if FAIL:
    print(f"FALLÓ: {len(FAIL)} chequeos -> {FAIL}")
    sys.exit(1)
print("OK: test_cpu_serial")
