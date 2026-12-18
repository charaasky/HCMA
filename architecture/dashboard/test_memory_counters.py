#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Test de los contadores incrementales de `_memory_stats` (#185).

Verifica que la tabla `facts_counters` (mantenida por triggers en el write path del monitor) coincide
SIEMPRE con el conteo real de `facts`/`facts_log`, a través de INSERT (write), UPDATE (supersede/
retract/invalidate) y DELETE, y que el backfill de una DB existente (sin la tabla) es correcto.

Esto permite que `_memory_stats()` del dashboard lea en O(1) en vez de re-escanear las tablas.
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

from sqlite_memory import HCMAMemorySQLite  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    if cond:
        print(f"  ✅ {name}")
    else:
        print(f"  ❌ {name}  {detail}")
        FAIL.append(name)


def _counters(m):
    return tuple(m.conn.execute(
        "SELECT n_facts, n_authority, n_stale, n_verified, n_log "
        "FROM facts_counters WHERE id=1").fetchone())


def _actual(m):
    c = m.conn
    n_facts, n_auth, n_stale, n_ver = c.execute(
        "SELECT COUNT(*), COALESCE(SUM(authority),0), COALESCE(SUM(stale),0), "
        "COALESCE(SUM(verified),0) FROM facts").fetchone()
    n_log = c.execute("SELECT COUNT(*) FROM facts_log").fetchone()[0]
    return (n_facts, n_auth, n_stale, n_ver, n_log)


def _assert_sync(m, label):
    c, a = _counters(m), _actual(m)
    check(f"contadores == real ({label})", c == a, f"contadores={c} real={a}")


def main():
    db = os.path.join(tempfile.mkdtemp(), "hcma.db")
    m = HCMAMemorySQLite(db, create_schema=True)

    # 1) writes verificados (authority=1) y claimed (0/0)
    m.write("perra:nombre", "Luna", source="usuario", verified=True)
    m.write("perra:color", "negra", source="usuario", verified=True)
    m.write("perra:apodo", "lunita", source="chat:test", verified=False,
            meta={"usuario": "u1"})
    _assert_sync(m, "3 writes")

    # 2) supersede: reescribir una clave verificada => autoridad vieja pasa a authority=0,
    #    la nueva entra authority=1 (n_authority no cambia, n_facts +1).
    m.write("perra:nombre", "Luna R.", source="usuario", verified=True)
    _assert_sync(m, "supersede verified")

    # 3) retract: marca stale + no-authority (UPDATE OF stale, authority).
    m.retract("perra:color", "test retract", author="usuario")
    _assert_sync(m, "retract")

    # 4) delete: soft-delete (stale=1, authority=0) + tombstone.
    m.write("doc:pdf:abc", {"titulo": "x"}, source="usuario", verified=True)
    m.delete("doc:pdf:abc", author="usuario", reason="test")
    _assert_sync(m, "delete")

    # 4b) write rechazado por sentinel => ROLLBACK sin tocar los contadores.
    rejected = False
    try:
        m.write("clave:x", "desconocido", source="usuario", verified=True)
    except ValueError:
        rejected = True
    check("write sentinel rechazado (ValueError)", rejected)
    _assert_sync(m, "sentinel rechazado no altera contadores")

    # 4c) pending_unverified_count() (SQL puro) == len(pending_unverified()) (misma semántica).
    n_count = m.pending_unverified_count()
    n_len = len(m.pending_unverified())
    check("pending_unverified_count == len(pending_unverified())",
          n_count == n_len, f"count={n_count} len={n_len}")

    # 5) backfill de una DB existente: DROP de la tabla de contadores y re-apertura => el backfill
    #    la recrea y la puebla con el conteo real.
    m.close()
    raw = sqlite3.connect(db)
    raw.execute("DROP TABLE facts_counters")
    raw.commit()
    raw.close()
    m2 = HCMAMemorySQLite(db, create_schema=True)
    _assert_sync(m2, "backfill tras re-apertura")
    m2.close()

    print()
    if FAIL:
        print(f"FALLÓ: {len(FAIL)} chequeos -> {FAIL}")
        sys.exit(1)
    print("OK: test_memory_counters")


if __name__ == "__main__":
    main()
