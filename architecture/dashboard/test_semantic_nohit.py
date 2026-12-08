#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_semantic_nohit.py — tests del módulo B (recuperación semántica opcional para NO_HIT).

Cubre: `all_current_scoped` (scope: público vs privado propio vs ajeno), `semantic_block` (bloque
advisory con marca semántica), y `retrieve_semantic` (off / sparse / modo desconocido). El modo
`hybrid` se testea aparte con el venv (torch) cuando está disponible.

Uso:  python3 architecture/dashboard/test_semantic_nohit.py
"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
sys.path.insert(0, HERE)
sys.path.insert(0, SCRIPTS)

import memory_context as MC  # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402

FAIL = []


def check(cond, label):
    print(("  ✅ " if cond else "  ❌ ") + label)
    if not cond:
        FAIL.append(label)


def main():
    fd, db = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    m = HCMAMemorySQLite(db, create_schema=True)
    m.write("color_perro", "gris", source="usuario", verified=True)
    m.write("ciudad", "buenos aires", source="usuario", verified=True)
    m.write("u:bob:color_gato", "negro", source="usuario", verified=True)
    m.write("u:alice:pin", "1234", source="usuario", verified=True)
    m.close()

    MC.MEMORY_DB = db

    print("== test_semantic_nohit (módulo B) ==")

    # all_current_scoped: scope
    m = HCMAMemorySQLite(db, create_schema=False, read_only=True)
    pubs = {f["key"] for f in m.all_current_scoped(usuario=None)}
    check(pubs == {"color_perro", "ciudad"}, "all_current_scoped: sin usuario => solo público")
    bobs = {f["key"] for f in m.all_current_scoped(usuario="bob")}
    check(bobs == {"color_perro", "ciudad", "u:bob:color_gato"},
          "all_current_scoped: bob => público + privado propio (no el de alice)")
    m.close()

    # semantic_block
    b = MC.semantic_block([{"key": "color_perro", "value": "gris", "fuente": "usuario"}])
    check(isinstance(b, str) and "SEMANTICALLY" in b and "color_perro" in b,
          "semantic_block: bloque con hecho + marca semántica")
    check(MC.semantic_block([]) == "", "semantic_block: vacío => ''")

    # retrieve_semantic off / desconocido
    check(MC.retrieve_semantic("de qué color es mi perro", modo="off") == [],
          "retrieve_semantic off => []")
    check(MC.retrieve_semantic("x", modo="nope") == [], "retrieve_semantic modo desconocido => []")

    # retrieve_semantic sparse (bm25, cero deps)
    got = MC.retrieve_semantic("de qué color es mi perro", top_k=3, usuario="bob", modo="sparse")
    check(any(f["key"] == "color_perro" for f in got), "retrieve_semantic sparse: encuentra color_perro")

    # sparse respeta scope: alice no ve el pin de bob... (no hay pin de bob, hay de alice)
    got_bob = MC.retrieve_semantic("cuál es mi pin", top_k=3, usuario="bob", modo="sparse")
    check(not any(f["key"].endswith("pin") for f in got_bob),
          "retrieve_semantic sparse: bob NO ve el pin privado de alice")

    # hybrid con el servicio dense caído => degrada a sparse (fail-graceful)
    MC._DENSE_URL = "http://127.0.0.1:1"  # puerto cerrado => _dense_remote devuelve []
    got_hyb = MC.retrieve_semantic("de qué color es mi perro", top_k=3, usuario="bob", modo="hybrid")
    check(any(f["key"] == "color_perro" for f in got_hyb),
          "retrieve_semantic hybrid (dense caído) => degrada a sparse")

    os.remove(db)
    print(f"\nRESULT: {len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
