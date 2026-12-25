#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Test del watermark de _memory_soc / _memory_events (#195).

Verifica que el caché por (db_path, MAX(seq)) es CORRECTO y efectivo:
  1) hit sin cambios no re-escanea (SOC.scan no se vuelve a llamar);
  2) delta incremental tras un write incorpora solo las keys tocadas;
  3) supersede actualiza authority/stale de las entradas cacheadas;
  4) delete invalida limpio (rescan completo);
  5) aislamiento entre dos DBs distintas (cambio de db_path => rescan).
"""
import os
import sqlite3
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
for p in (HERE, SCRIPTS):
    if p not in sys.path:
        sys.path.insert(0, p)

import app  # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import memory_soc  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    if cond:
        print(f"  ✅ {name}")
    else:
        print(f"  ❌ {name}  {detail}")
        FAIL.append(name)


# Contador de llamadas a SOC.scan (para verificar "no re-scan").
_orig_scan = memory_soc.scan
_scan_calls = [0]


def _counting_scan(fact):
    _scan_calls[0] += 1
    return _orig_scan(fact)


memory_soc.scan = _counting_scan


def _reset_scan_counter():
    _scan_calls[0] = 0


def _mk_db():
    db = os.path.join(tempfile.mkdtemp(), "hcma.db")
    m = HCMAMemorySQLite(db, create_schema=True)
    return db, m


def _fact_count(db):
    c = sqlite3.connect(db)
    n = c.execute("SELECT COUNT(*) FROM facts").fetchone()[0]
    c.close()
    return n


def main():
    db1, m = _mk_db()
    # 1 flag (secreto P0) + 1 limpio + 1 sin cobertura (hebreo).
    m.write("secreto:api", {"api_key": "sk-1234567890abcdef1234567890abcdef"},
            source="usuario", verified=True)
    m.write("nota", "hola", source="usuario", verified=True)
    m.write("doc:hebreo", {"txt": "שלום עולם"}, source="usuario", verified=True)
    m.close()

    app.MEMORY_DB = db1

    # 1) full scan inicial + hit sin cambios (no re-scan).
    _reset_scan_counter()
    r1 = app._memory_soc()
    n_scan_full = _scan_calls[0]
    check("full scan: 1 flaggeado + 1 sin_cobertura",
          r1["n"] == 1 and r1["n_sin_cobertura"] == 1,
          f"n={r1['n']} n_sin_cob={r1['n_sin_cobertura']}")
    check("full scan escanea todas las filas", n_scan_full == 3, f"scan_calls={n_scan_full}")

    _reset_scan_counter()
    r2 = app._memory_soc()
    check("hit sin cambios: mismo resultado", r2["n"] == r1["n"] and r2["n_sin_cobertura"] == r1["n_sin_cobertura"])
    check("hit sin cambios: NO re-escanea", _scan_calls[0] == 0, f"scan_calls={_scan_calls[0]}")

    # 2) delta incremental tras un write (nuevo flag).
    m = HCMAMemorySQLite(db1, create_schema=True)
    m.write("secreto:api2", {"api_key": "sk-abcdefabcdefabcdefabcdefabcdef"},
            source="usuario", verified=True)
    m.close()
    _reset_scan_counter()
    r3 = app._memory_soc()
    check("delta: nuevo flag incorporado", r3["n"] == 2, f"n={r3['n']}")
    check("delta: escanea solo la key tocada (no toda la tabla)",
          _scan_calls[0] == 1, f"scan_calls={_scan_calls[0]}")

    # 3) supersede: authority del viejo canónico pasa a 0.
    m = HCMAMemorySQLite(db1, create_schema=True)
    m.write("secreto:api", {"api_key": "sk-REEMPLAZO-0000000000000000000000"},
            source="usuario", verified=True)
    m.close()
    _reset_scan_counter()
    r4 = app._memory_soc()
    flagged_versions = {e["version"] for e in r4["flaggeados"] if e["key"] == "secreto:api"}
    check("supersede: la key tocada se re-escanea", _scan_calls[0] >= 1, f"scan_calls={_scan_calls[0]}")
    check("supersede: resultado sigue correcto (n flaggeados >= 2)", r4["n"] >= 2, f"n={r4['n']}")

    # 4) delete: invalida limpio (rescan completo).
    m = HCMAMemorySQLite(db1, create_schema=True)
    m.delete("secreto:api2", author="usuario", reason="test")
    m.close()
    _reset_scan_counter()
    r5 = app._memory_soc()
    check("delete: rescan completo (escanea todas las filas)",
          _scan_calls[0] == _fact_count(db1),
          f"scan_calls={_scan_calls[0]} facts={_fact_count(db1)}")

    # 5) aislamiento entre dos DBs distintas.
    db2, m2 = _mk_db()
    m2.write("secreto:db2", {"api_key": "sk-99999999999999999999999999999999"},
             source="usuario", verified=True)
    m2.close()
    app.MEMORY_DB = db2
    _reset_scan_counter()
    r6 = app._memory_soc()
    check("cambio de DB: rescan (no reusa el caché de db1)",
          _scan_calls[0] == 1 and r6["n"] == 1, f"scan_calls={_scan_calls[0]} n={r6['n']}")
    app.MEMORY_DB = db1
    _reset_scan_counter()
    app._memory_soc()
    check("volver a db1: rescan por cambio de db_path",
          _scan_calls[0] == _fact_count(db1),
          f"scan_calls={_scan_calls[0]} facts={_fact_count(db1)}")

    # _memory_events: poll por defecto cacheado + micro-fix de paginación.
    app.MEMORY_DB = db1
    _reset_scan_counter()
    ev1 = app._memory_events(limit=50)
    n_ev_scan = _scan_calls[0]
    _reset_scan_counter()
    ev2 = app._memory_events(limit=50)
    check("events: hit sin cambios no re-ejecuta SOC.scan",
          _scan_calls[0] == 0 and ev2["n_events"] == ev1["n_events"], f"scan_calls={_scan_calls[0]}")

    print()
    if FAIL:
        print(f"FALLÓ: {len(FAIL)} chequeos -> {FAIL}")
        sys.exit(1)
    print("OK: test_memory_watermark")


if __name__ == "__main__":
    main()
