#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_mcp_governance.py — dominio de quórum para el pin del catálogo MCP (M3 gobernanza).

Verifica que:
  1. los alias canónicos en inglés de las ops MCP están en GOVERNANCE_OPS (no en AGENT_OPS),
  2. `_execute_action_governed` (el dominio que el monitor ejecuta al alcanzar el quórum) soporta
     pin_mcp_server / pin_mcp_tool (superficie nueva gobernada).
Exit 0 = OK, 1 = FAIL.
"""
import os
import sys
import tempfile

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import monitor_facade as MF  # noqa: E402
import monitor_channels as MCH  # noqa: E402
import mcp_catalog as MCPC  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


for op in ("discover_mcp_server", "pin_mcp_server", "revoke_mcp_server",
           "register_mcp_tool", "pin_mcp_tool", "revoke_mcp_tool", "ingest_mcp"):
    check(f"{op} en GOVERNANCE_OPS (no AGENT)", op in MCH.GOVERNANCE_OPS and op not in MCH.AGENT_OPS)

# negativos de canal: los alias EN (y los legados ES) solo se aceptan en gobernanza, nunca en vsock/agente
for op in ("discover_mcp_server", "pin_mcp_server", "pin_mcp_tool", "ingest_mcp",
           "descubrir_mcp_server", "pinear_mcp_server"):
    check(f"{op} rechazado en canal agente", not MCH.allowed_for_channel("agente", op))
    check(f"{op} rechazado en canal vsock", not MCH.allowed_for_channel("vsock", op))
    check(f"{op} aceptado en canal gobernanza", MCH.allowed_for_channel("gobernanza", op))

db = tempfile.mkdtemp(prefix="mcp_gov_")
m = HCMAMemorySQLite(os.path.join(db, "m.db"), create_schema=True)
MCPC.discover_server(m, "proveedor-docs", session_id="op")
MCPC.register_tool(m, "proveedor-docs", "search_docs",
                   {"type": "object", "properties": {"q": {"type": "string"}}}, risk=1)
mf = MF.MonitorFacade(m)
r1 = mf._execute_action_governed("pin_mcp_server", "proveedor-docs", "humano")
check("pin_mcp_server (quórum) ok",
      r1.get("ok") is True and MCPC.is_server_pinned(m, "proveedor-docs"), r1)
r2 = mf._execute_action_governed("pin_mcp_tool", "proveedor-docs", "humano",
    payload={"tool": "search_docs",
             "input_schema": {"type": "object", "properties": {"q": {"type": "string"}}},
             "descripcion": "busca", "riesgo": 1})
check("pin_mcp_tool (quórum) ok",
      r2.get("ok") is True and MCPC.is_tool_pinned(m, "proveedor-docs", "search_docs"), r2)
m.close()

print("\nRESULTADO: %d FAIL" % len(FAIL))
sys.exit(1 if FAIL else 0)
