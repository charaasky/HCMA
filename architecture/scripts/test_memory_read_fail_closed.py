#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_memory_read_fail_closed.py — un store corrupto NO debe leerse como "no hay memoria".

Auditoría (punto 4): `search()`/`search_claimed()` devolvían `[]` ante un fallo de lectura y
`resolve()` lo convertía en `NO_HIT` (fail-open: una base corrupta se lee como "no sé"). Ahora el
gate usa `strict=True`: un fallo de lectura levanta `MemoryReadError` y `resolve()` devuelve
`STORE_UNAVAILABLE` (fail-closed: NUNCA NO_HIT). Los caminos advisory (`strict=False`) siguen
degradando a `[]` (logueado) a propósito.
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sqlite_memory import HCMAMemorySQLite, MemoryReadError  # noqa: E402
import hcma_recall as HR  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(f"  [{'OK' if cond else 'FAIL'}] {name}" + (f"  {detail}" if not cond else ""))
    if not cond:
        FAIL.append(name)


def _corrupt(path):
    """Sobreescribe el archivo con basura no-SQLite: la lectura falla en la primera query."""
    with open(path, "wb") as f:
        f.write(b"esto no es una base sqlite, es basura para el test" * 64)


def main():
    d = tempfile.mkdtemp()
    db = os.path.join(d, "m.db")
    m = HCMAMemorySQLite(db)
    m.write("color_perro", "gris", source="usuario", verified=True)
    m.close()

    # sano: search strict=True devuelve hits y resolve() decide normalmente
    m2 = HCMAMemorySQLite(db, create_schema=False, read_only=True)
    r = m2.search("color", top_k=5, strict=True)
    check("search strict sano devuelve hits", len(r) > 0, str(r))
    dec = HR.resolve("de qué color es mi perro", m2)
    check("resolve sano => RECALL_PURO/HIT_CONTEXTUAL",
          dec["tipo"] in ("RECALL_PURO", "HIT_CONTEXTUAL"), dec["tipo"])
    m2.close()

    # corrupto: search strict=True levanta MemoryReadError; resolve() => DEGRADED (no NO_HIT)
    _corrupt(db)
    m3 = HCMAMemorySQLite(db, create_schema=False, read_only=True)
    try:
        m3.search("color", top_k=5, strict=True)
        check("search strict corrupto levanta MemoryReadError", False, "no levantó")
    except MemoryReadError:
        check("search strict corrupto levanta MemoryReadError", True)
    dec3 = HR.resolve("de qué color es mi perro", m3)
    check("resolve corrupto => STORE_UNAVAILABLE (no NO_HIT)", dec3["tipo"] == "STORE_UNAVAILABLE", dec3["tipo"])
    check("resolve corrupto lleva error", bool(dec3["evidencia"].get("error")), str(dec3["evidencia"]))
    # advisory (strict=False) sigue fail-open ([] logueado), para no romper la inyección de contexto
    r_adv = m3.search("color", top_k=5, strict=False)
    check("search advisory (strict=False) devuelve [] (fail-open)", r_adv == [], str(r_adv))
    m3.close()

    print("\nRESULTADO:", "OK" if not FAIL else f"FALLOS: {FAIL}")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
