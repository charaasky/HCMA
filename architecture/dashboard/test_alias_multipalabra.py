#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_alias_multipalabra.py — hop 1 de alias con surfaces MULTI-PALABRA.

Regresión del gap: `resolve_alias` buscaba solo palabras sueltas, así que "san martin" (multi-palabra)
no resolvía la arista `alias:san_martin` (devuelve None). Ahora genera n-gramas contiguos (1..4) como
surfaces candidatas, con la MISMA normalización que `create_alias` (`_norm_slug`). Exit 0 = OK, 1 = FAIL.
"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
for p in (HERE, SCRIPTS):
    if p not in sys.path:
        sys.path.insert(0, p)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import memory_context as MC  # noqa: E402

FAIL = []


def check(nombre, cond, detalle=""):
    print(("  ✅ " if cond else "  ❌ ") + nombre + (("  " + str(detalle)) if detalle else ""))
    if not cond:
        FAIL.append(nombre)


def main():
    db = os.path.join(tempfile.mkdtemp(), "h.db")
    m = HCMAMemorySQLite(db)
    m.write("caballo_san_martin:color", "blanco", source="usuario", verified=True)
    m.write("caballo_san_martin:nombre", "Blanco", source="usuario", verified=True)
    m.write("caballo_delaware:color", "gris", source="usuario", verified=True)
    m.write("caballo_trump:color", "negro", source="usuario", verified=True)
    m.create_alias("san martin", "caballo_san_martin", source="usuario", verified=True)
    m.create_alias("delaware", "caballo_delaware", source="usuario", verified=True)
    m.create_alias("trump", "caballo_trump", source="usuario", verified=True)
    MC.MEMORY_DB = db

    r = MC.resolve_alias("color del caballo de san martin", None, usuario="admin")
    check("multi-palabra 'san martin' resuelve a su entidad",
          r is not None and r.get("entidad") == "caballo_san_martin", str((r or {}).get("entidad")))
    check("bloque de entidad trae SOLO los hechos de esa entidad",
          r is not None and [f["key"] for f in r["facts"]] == ["caballo_san_martin:color", "caballo_san_martin:nombre"],
          str([f["key"] for f in (r or {}).get("facts", [])]))

    r = MC.resolve_alias("color del caballo de delaware", None, usuario="admin")
    check("una palabra 'delaware' sigue resolviendo",
          r is not None and r.get("entidad") == "caballo_delaware")
    check("no trae el color de san martin", r is not None and
          all(f["key"] == "caballo_delaware:color" for f in r["facts"]), str([f["key"] for f in (r or {}).get("facts", [])]))

    # 'jose de san martin' (4 palabras, con stopword) también debe resolver
    m.create_alias("jose de san martin", "caballo_san_martin", source="usuario", verified=True)
    r = MC.resolve_alias("color del caballo de jose de san martin", None, usuario="admin")
    check("multi-palabra larga 'jose de san martin' resuelve",
          r is not None and r.get("entidad") == "caballo_san_martin", str((r or {}).get("entidad")))

    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
