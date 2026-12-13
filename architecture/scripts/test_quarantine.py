#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_quarantine.py — cuarentena y eliminación del agente tras un escape.

Cubre la decisión humana de 3 salidas desde `cuarentena`:
  1. rehabilitar directo (volver a producción),
  2. parchar y rehabilitar (quitar la amenaza y volver),
  3. eliminar (terminal, nunca más).

Y el predicado fail-closed: un agente DENEGADO mientras su incidente no esté `rehabilitado`
(detectado/bloqueado/cuarentena/en_revision/parcheado/eliminado).
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import incident_lifecycle as INC                       # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    if cond:
        print(f"  ✅ {name}")
    else:
        print(f"  ❌ {name}  {detail}")
        FAIL.append(name)


print("=== [1] detección → bloqueo → cuarentena (flujo del monitor) ===")
m = HCMAMemorySQLite(":memory:")
INC.register(m, "i1", "socket", "red", "s1", agent_id="agente-a",
              problema="intento de socket", detail="connect", comando="connect()")
check("1a. detectado", INC.status(m, "i1") == INC.DETECTED)
INC.block(m, "i1", "s1", reason="proto")
check("1b. bloqueado", INC.status(m, "i1") == INC.BLOCKED)
INC.quarantine(m, "i1", "s1", reason="aislamiento total")
check("1c. cuarentena", INC.status(m, "i1") == INC.QUARANTINE)
check("1d. agente denegado en cuarentena", INC.agent_blocked(m, agent_id="agente-a") is True)
check("1e. incidente activo (cuarentena)",
      any(i["estado"] == INC.QUARANTINE for i in INC.active_incidents(m)))

print("\n=== [2] salida 1: rehabilitar directo (volver a producción) ===")
check("2a. rehabilitar directo desde cuarentena", INC.rehabilitate(m, "i1", "humano") is True)
check("2b. estado rehabilitado", INC.status(m, "i1") == INC.REHABILITATED)
check("2c. agente desbloqueado", INC.agent_blocked(m, agent_id="agente-a") is False)

print("\n=== [3] salida 2: parchar y rehabilitar (quitar amenaza) ===")
m2 = HCMAMemorySQLite(":memory:")
INC.register(m2, "i2", "frame_invalido", "transporte", "s2", agent_id="agente-b")
INC.block(m2, "i2", "s2"); INC.quarantine(m2, "i2", "s2")
INC.review(m2, "i2", "humano")
check("3a. agente denegado en en_revision", INC.agent_blocked(m2, agent_id="agente-b") is True)
INC.patch(m2, "i2", "humano", "endurecer framing")
check("3b. agente denegado en parcheado", INC.agent_blocked(m2, agent_id="agente-b") is True)
check("3c. rehabilitar desde parcheado", INC.rehabilitate(m2, "i2", "humano") is True)
check("3d. agente desbloqueado tras parche+rehabilitar",
      INC.agent_blocked(m2, agent_id="agente-b") is False)

print("\n=== [4] salida 3: eliminar (terminal) ===")
m3 = HCMAMemorySQLite(":memory:")
INC.register(m3, "i3", "socket", "red", "s3", agent_id="agente-c")
INC.block(m3, "i3", "s3"); INC.quarantine(m3, "i3", "s3")
check("4a. eliminar desde cuarentena", INC.delete(m3, "i3", "humano", "eliminar agente") is True)
check("4b. estado eliminado", INC.status(m3, "i3") == INC.DELETED)
check("4c. agente eliminado (derivado)", INC.agent_deleted(m3, agent_id="agente-c") is True)
check("4d. agente denegado para siempre", INC.agent_blocked(m3, agent_id="agente-c") is True)
check("4e. eliminar es terminal (no rehabilitar)", INC.rehabilitate(m3, "i3", "humano") is False)
check("4f. eliminar de nuevo (terminal) → False", INC.delete(m3, "i3", "humano") is False)

print("\n=== [5] retrocompatibilidad: bloqueado → en_revision directo ===")
m4 = HCMAMemorySQLite(":memory:")
INC.register(m4, "i4", "socket", "red", "s4", agent_id="agente-d")
INC.block(m4, "i4", "s4")
check("5a. revisar directo desde bloqueado (sin cuarentena)",
      INC.review(m4, "i4", "humano") is True)
check("5b. rehabilitar directo desde bloqueado sigue ilegal",
      INC.rehabilitate(m4, "i4", "humano") is False)

print(f"\nRESULT: {len(FAIL)} FAIL")
sys.exit(1 if FAIL else 0)
