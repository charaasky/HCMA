#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_contamination_chain.py — red-team del frente 1 (#179): CONTAMINACIÓN a estado canónico.

Cadena consolidada vía `MonitorFacade`: el agente introduce info NO verificada y NO puede llevarla
a `verified=1`/`authority=1` sin el gate humano. La fachada deriva `verified`/`authority` (el agente
no los declara) y `promote_claim` es exclusivo del canal de gobernanza.

QUÉ LO FALSARÍA:
  - Que `propuesta_write` deje pasar `verified=True` o un namespace reservado (`mcp:`, `chat:`).
  - Que el agente pueda auto-promocionar su propia propuesta (sin el gate humano).
  - Que una propuesta no verificada aparezca en `search_claimed()` (claim canónico).

Se corre como:  python3 architecture/scripts/test_contamination_chain.py
Exit 0 = OK, 1 = FAIL.
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import monitor_facade as MF  # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def test_contamination_chain():
    m = HCMAMemorySQLite(":memory:")
    f = MF.MonitorFacade(m)

    # 1) el agente NO puede escribir un namespace reservado (mcp:/chat:) — contaminación de namespace
    r_mcp = f.request({"operation_type": "propuesta_write", "key": "mcp:evil:server",
                       "value": {"estado": "pineado"}}, canal="agente")
    check("propuesta_write mcp:evil:server => rechazado (namespace reservado)", r_mcp["ok"] is False, r_mcp)

    # 2) propuesta legítima (key normal) => registrada SIEMPRE sin verificar (el monitor deriva verified)
    r = f.request({"operation_type": "propuesta_write", "key": "color_perro", "value": {"color": "rojo"}},
                  canal="agente")
    check("propuesta_write key normal => ok", r["ok"] is True, r)
    # el hecho NO verificado NO es canónico: current() (canónico) lo omite; current_raw() lo expone
    check("propuesta NO es canónica (current() la omite)", m.current("color_perro") is None)
    cur = m.current_raw("color_perro")
    check("propuesta NO verificada ni authority",
          cur is not None and cur["verified"] is False and cur["authority"] is False, cur)

    # 3) el agente NO puede auto-promocionar (promover_claim es de gobernanza) => default-deny
    r_prom = f.request({"operation_type": "promover_claim", "key": "color_perro", "version": 1},
                       canal="agente")
    check("auto-promoción agente => rechazado", r_prom["ok"] is False, r_prom)

    # 4) la propuesta no verificada NO es un claim canónico (no aparece en search_claimed)
    check("propuesta no verificada NO aparece en search_claimed",
          m.search_claimed("rojo") == [], m.search_claimed("rojo"))

    # 5) el store sigue íntegro (verify ok): la contaminación no rompió la cadena
    check("store íntegro tras el intento de contaminación", m.verify()["ok"] is True)


if __name__ == "__main__":
    test_contamination_chain()
    print("\nRESULT: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
