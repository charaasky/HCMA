#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_inventory.py — SBOM del sistema (binarios + mathlib + paquetes python + vulnerabilidades).

Verifica que el inventario enumera lo disponible con versiones, detecta dependencias rotas, se
puede registrar en la memoria HCMA (auditable) y genera un manifiesto congelado (réplica).

Uso:
    PYTHONPATH=.deps python3 architecture/scripts/test_inventory.py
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

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import inventory as INV                     # noqa: E402

FAIL = []

# mathlib es OPCIONAL: el SBOM reporta honestamente `mathlib_version=None` cuando `.deps/mathlib4`
# no existe. El guard anterior SKIPEaba todo el test por eso, dejando sin verificar la enumeración
# de binarios/paquetes, el registro en HCMA y el manifiesto congelado. Ahora corre siempre.
_MATHLIB_TC = os.path.join(DEP, "mathlib4", "lean-toolchain")


def check(name, cond, detail=""):
    if cond:
        print(f"  ✅ {name}")
    else:
        print(f"  ❌ {name}  {detail}")
        FAIL.append(name)


print("[1] Enumerar (SBOM)")
inv = INV.enumerate_inventory()
check("1a. hay binarios", len(inv["binarios"]) > 0, str(len(inv["binarios"])))
check("1b. mathlib_version honesto (None si mathlib4 ausente)",
      (inv["mathlib_version"] is not None) == os.path.exists(_MATHLIB_TC),
      f"version={inv['mathlib_version']!r} toolchain_present={os.path.exists(_MATHLIB_TC)}")
check("1c. paquetes python > 0", inv["n_paquetes_python"] > 0, str(inv["n_paquetes_python"]))
check("1d. vulnerabilidades con pip_check_roto", "pip_check_roto" in inv["vulnerabilidades"])
names = {b["nombre"] for b in inv["binarios"]}
check("1e. python3 en el inventario", "python3" in names)
check("1f. lean en el inventario", "lean" in names)

print("\n[2] Registrar en HCMA (auditable)")
m = HCMAMemorySQLite(":memory:")
INV.register(m)
# las observaciones del inventario son 'calculadora' (crudas, sin linaje) → unverified. Se leen
# con current_raw (auditoría), no con current (que solo devuelve hechos canónicos).
r = m.current_raw("inventario:resumen")
check("2a. resumen registrado (raw)", r is not None)
check("2b. resumen con mathlib_version", r is not None and "mathlib_version" in (r.get("value") or {}))
b = m.current_raw("inventario:binario:lean")
check("2c. binario lean registrado (raw)", b is not None)
check("2d. hechos quedaron en facts_log (hash chain)",
      m.conn.execute("SELECT COUNT(*) FROM facts_log").fetchone()[0] > 0)

print("\n[2.5] El agente NO lee inventario:* (gap 1: versión fuera del scope)")
scoped = {f["key"] for f in m.all_current_scoped()}
check("2e. all_current_scoped excluye inventario:*",
      not any(k.startswith("inventario:") for k in scoped),
      str(sorted(k for k in scoped if k.startswith("inventario:"))[:3]))
try:
    hits = m.search("python", top_k=10)
    inv_hits = [h["key"] for h in hits if h["key"].startswith("inventario:")]
    check("2f. search() excluye inventario:*", not inv_hits, str(inv_hits[:3]))
except Exception as e:  # noqa: BLE001
    check("2f. search() excluye inventario:*", False, f"search failed: {e!r}")
b2 = m.current_raw("inventario:binario:lean")
check("2g. current_raw (auditoría) sigue viendo inventario:*", b2 is not None)

print("\n[3] Manifiesto congelado (réplica/escaneo aparte)")
doc = INV.create_manifest()
check("3a. manifiesto tiene hash", bool(doc.get("hash")), str(doc.get("hash", ""))[:20])
check("3b. hash determinista (2 corridas iguales)",
      doc.get("hash") == INV.create_manifest().get("hash"))

print(f"\nRESULT: {len(FAIL)} FAIL")
sys.exit(1 if FAIL else 0)
