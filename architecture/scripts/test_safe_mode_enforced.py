#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_safe_mode_enforced.py — safe_mode (issue #89) está CABLEADO al write-path del monitor.

Antes `safe_mode.py` era una máquina de estados AISLADA (policy + unit test), pero el monitor NO la
consultaba: un store con la cadena de integridad rota seguía aceptando escrituras (fail-visible).
Ahora `MonitorFacade.request()` evalúa `verify()` en las ESCRITURAS y, si detecta tamper/ancla
(FROZEN), rechaza la escritura (no compone el daño).

Exit 0 = OK, 1 = FAIL.
"""
import os
import sys
import tempfile

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
from monitor_facade import MonitorFacade  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _tmp():
    return os.path.join(tempfile.mkdtemp(prefix="hcma_sm_"), "m.db")


def _inject_store_tamper(m):
    """Muta un fact.value en su sitio (bypass del chain) -> fact_payload_divergente."""
    row = m.conn.execute("SELECT version FROM facts WHERE authority=1 LIMIT 1").fetchone()
    if row is None:
        return False
    m.conn.execute("UPDATE facts SET value=? WHERE version=?", ('"HACKEADO"', row["version"]))
    m.conn.commit()
    return True


def main():
    # 1) store sano: la escritura se acepta (NORMAL)
    db = _tmp()
    m = HCMAMemorySQLite(db, create_schema=True)
    m.write("color_perro", "gris", source="usuario", verified=True)
    mf = MonitorFacade(m, current_epoch=0)
    r = mf.request({"tipo": "propuesta_write", "key": "color_auto", "value": "rojo"},
                   canal="agente")
    check("store sano => escritura aceptada (NORMAL)", r.get("ok") is True, r)
    m.close()
    os.remove(db)

    # 2) store con tamper (fact.value mutado en su sitio): escritura RECHAZADA (FROZEN)
    db = _tmp()
    m = HCMAMemorySQLite(db, create_schema=True)
    m.write("color_perro", "gris", source="usuario", verified=True)
    check("tamper inyectado (fact.value mutado)", _inject_store_tamper(m))
    mf = MonitorFacade(m, current_epoch=0)
    r = mf.request({"tipo": "propuesta_write", "key": "color_auto", "value": "rojo"},
                   canal="agente")
    check("store con tamper => escritura rechazada (safe_mode FROZEN)",
          r.get("ok") is False and "safe_mode FROZEN" in (r.get("detalle") or ""), r)
    m.close()
    os.remove(db)

    # 3) store sano: la LECTURA sigue permitida (el gate solo corre verify() en escrituras)
    db = _tmp()
    m = HCMAMemorySQLite(db, create_schema=True)
    m.write("color_perro", "gris", source="usuario", verified=True)
    mf = MonitorFacade(m, current_epoch=0)
    r = mf.request({"tipo": "leer_clave", "key": "color_perro"}, canal="agente")
    check("store sano => lectura permitida", r.get("ok") is True and r.get("fact") is not None, r)
    m.close()
    os.remove(db)

    print("\nRESULT: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
