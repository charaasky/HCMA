#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_tool_lifecycle_e2e.py — round-trip agente → dashboard de solicitud de herramienta.

Cubre el camino que el unitario no cubre: el AGENTE solicita por la fachada (`solicitar_herramienta`),
la solicitud queda visible para el DASHBOARD (estado `solicitada` → el botón «aprobar instalación»
aparece), y el HUMANO la aprueba/cablea hasta `cableada` (consumible). Además verifica la
SEPARACIÓN DE ALLOWLIST: el agente NO puede aprobar/cablear (son ops de gobernanza), solo solicitar.

Exit 0 = OK, 1 = FAIL.
"""
import os
import sys
import tempfile

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import tool_lifecycle as HR                     # noqa: E402
import monitor_facade as MF                  # noqa: E402
import monitor_multiplex as MM                # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    if cond:
        print(f"  ✅ {name}")
    else:
        print(f"  ❌ {name}  {detail}")
        FAIL.append(name)


def _dashboard_view(m):
    """Lo que el dashboard muestra en la pestaña Herramientas (loadHerramientas)."""
    out = []
    for h in HR.list_tools(m):
        out.append({"id": h.get("id"), "estado": h.get("estado"),
                    "origen": h.get("origen", ""), "hash": h.get("hash_scan", "")})
    return out


def _approve_button_visible(dashboard_view, tool_id):
    """El botón «aprobar instalación» aparece sii la fila está en estado `solicitada`."""
    for row in dashboard_view:
        if row["id"] == tool_id:
            return row["estado"] == HR.REQUESTED
    return False


print("[1] ALLOWLIST: separación agente vs humano (gobernanza)")
check("1a. solicitar_herramienta es op de AGENTE (NO en gobernanza)",
      "solicitar_herramienta" not in MM.GOVERNANCE_OPS)
check("1b. aprobar_instalacion_herramienta es op HUMANA (en gobernanza)",
      "aprobar_instalacion_herramienta" in MM.GOVERNANCE_OPS)
check("1c. aprobar_cableado_herramienta es op HUMANA (en gobernanza)",
      "aprobar_cableado_herramienta" in MM.GOVERNANCE_OPS)
check("1d. escanear_instalar_herramienta es op HUMANA (en gobernanza)",
      "escanear_instalar_herramienta" in MM.GOVERNANCE_OPS)

print("\n[2] Round-trip agente → dashboard → humano")
m = HCMAMemorySQLite(":memory:")
f = MF.MonitorFacade(m)

# 2a. AGENTE solicita (por la fachada, con su session_id)
r = f.request({"tipo": "solicitar_herramienta", "tool_id": "kicad",
             "origen": "repo_privado", "motivo": "necesito diseñar PCB"},
            session_id="agente-1")
check("2a. agente solicita → ok", r.get("ok") is True, str(r))
check("2b. estado solicitada", HR.status(m, "kicad") == HR.REQUESTED)

# 2c. DASHBOARD lee: la solicitud aparece y el botón «aprobar instalación» es visible
dashboard_view = _dashboard_view(m)
check("2c. dashboard ve la solicitud", any(x["id"] == "kicad" for x in dashboard_view), str(dashboard_view))
check("2d. botón «aprobar instalación» visible (estado solicitada)",
      _approve_button_visible(dashboard_view, "kicad"))

# 2e. HUMANO aprueba instalación (gobernanza)
r = f.request({"tipo": "aprobar_instalacion_herramienta", "tool_id": "kicad"})
check("2e. humano aprueba instalación → ok", r.get("ok") is True, str(r))
check("2f. estado aprobada_instalacion", HR.status(m, "kicad") == HR.INSTALLATION_APPROVED)
check("2g. botón «aprobar instalación» ya NO visible",
      not _approve_button_visible(_dashboard_view(m), "kicad"))

# 2h. SISTEMA escanea y marca instalada (hash computado determinista)
tmp = tempfile.mkdtemp(prefix="hcma_e2e_tool_")
with open(os.path.join(tmp, "artefacto.bin"), "w") as fh:
    fh.write("binario de prueba")
r = f.request({"tipo": "escanear_instalar_herramienta", "tool_id": "kicad",
             "path": tmp, "origen": "repo_privado"})
check("2h. escanear + marcar instalada → ok", r.get("ok") is True, str(r))
check("2i. estado instalada (con hash)", HR.status(m, "kicad") == HR.INSTALLED
      and bool(_dashboard_view(m)[0]["hash"]))

# 2j. HUMANO cablea (queda consumible)
r = f.request({"tipo": "aprobar_cableado_herramienta", "tool_id": "kicad"})
check("2j. humano cablea → ok", r.get("ok") is True, str(r))
check("2k. cableada (consumible por el agente)", HR.is_wired(m, "kicad"))

print("\n[3] El agente NO puede auto-aprobar (op de gobernanza no es suya)")
# La fachada en proceso NO distingue agente/humano (eso lo hace el socket); la garantía real es
# que `aprobar_instalacion_herramienta` está en GOVERNANCE_OPS y NO se sirve en el socket del agente.
check("3a. aprobar_instalacion_herramienta es SOLO de gobernanza (no del agente)",
      "aprobar_instalacion_herramienta" in MM.GOVERNANCE_OPS)

print(f"\nRESULT: {len(FAIL)} FAIL")
sys.exit(1 if FAIL else 0)
