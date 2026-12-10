#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_memory_context_silent.py — regresión de los fallos SILENCIOSOS de memory_context (#40).

memory_context implementa "memory-first" y tenía 19 bloques `except Exception` que devolvían
[]/None/NO_HIT sin loguear: si la base no abría o la búsqueda fallaba, el chat seguía "sin
memoria" y el usuario no podía distinguir "no hay hechos" de "la memoria no respondió".

Este test verifica dos cosas:
  1. retrieve() ahora LLAMA al método correcto (buscar) y devuelve hechos reales.
  2. Un fallo de apertura/búsqueda se LOGUEA en stderr (visible en journal), no se traga.

Exit 0 = OK, 1 = FAIL.
"""
import contextlib
import io
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
sys.path.insert(0, HERE)
sys.path.insert(0, SCRIPTS)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import memory_context as MC  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _captured_stderr(fn):
    buf = io.StringIO()
    with contextlib.redirect_stderr(buf):
        fn()
    return buf.getvalue()


def main():
    # 1) retrieve() funciona: llama a buscar (antes llamaba a m.search, que no existe).
    fd, db = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    m = HCMAMemorySQLite(db, create_schema=True)
    m.write("color_perro", "gris", source="usuario", verified=True)
    m.close()
    MC.MEMORY_DB = db
    facts = MC.retrieve("color del perro", top_k=5)
    check("retrieve() devuelve hechos reales (m.buscar)", len(facts) == 1 and facts[0]["key"] == "color_perro",
          facts)
    os.unlink(db)

    # 2) un fallo de APERTURA se LOGUEA, no se traga en silencio. Se usa un DIRECTORIO
    # (no un archivo corrupto) porque sqlite3.connect falla en el open (disk I/O error),
    # lo que dispara el bloque except de memory_context (no el except interno de buscar).
    d = tempfile.mkdtemp(prefix="mc_bad_")
    MC.MEMORY_DB = d
    out = []
    err = _captured_stderr(lambda: out.append(MC.retrieve("luna")))
    check("fallo de apertura devuelve [] (degradación sin crash)", out == [[]], out)
    check("fallo de apertura se LOGUEA en stderr (no silencioso)",
          "memory-first STORE_UNAVAILABLE" in err, err[:200])
    os.rmdir(d)

    # 3) un archivo CORRUPTO (falla de búsqueda, no de apertura) también se LOGUEA ahora:
    #    sqlite_memory.buscar loguea su propio except en vez de devolver [] en silencio.
    fd, badfile = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    with open(badfile, "w") as f:
        f.write("esto no es una base sqlite")
    MC.MEMORY_DB = badfile
    out2 = []
    err2 = _captured_stderr(lambda: out2.append(MC.retrieve("luna")))
    check("búsqueda corrupta devuelve [] (degradación sin crash)", out2 == [[]], out2)
    check("búsqueda corrupta se LOGUEA (sqlite_memory.buscar)",
          "[sqlite_memory] ERROR read" in err2, err2[:200])
    os.unlink(badfile)

    print(f"\nRESULT: {len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
