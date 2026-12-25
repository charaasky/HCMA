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
import dense_retrieval_service as D  # noqa: E402  (no importa torch en load; firma + rebuild)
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
    alices = {f["key"] for f in m.all_current_scoped(usuario="alice")}
    check(alices == {"color_perro", "ciudad", "u:alice:pin"},
          "all_current_scoped: alice => público + privado propio (no el de bob)")
    m.close()

    # semantic_block
    b = MC.semantic_block([{"key": "color_perro", "value": "gris", "fuente": "usuario"}])
    check(isinstance(b, str) and "SEMANTICALLY" in b and "color_perro" in b,
          "semantic_block: bloque con hecho + marca semántica")
    check("advisory" in b and "source:" in b,
          "semantic_block: advisory + atribuido (source) — nunca hecho canónico")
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

    # modo 'char': n-gramas de caracteres (cero deps) + cache invalidado por MAX(seq) (#254).
    got_char = MC.retrieve_semantic("color perro", top_k=3, usuario="bob", modo="char")
    check(any(f["key"] == "color_perro" for f in got_char),
          "retrieve_semantic char: encuentra color_perro")
    got_char_pin = MC.retrieve_semantic("cuál es mi pin", top_k=3, usuario="bob", modo="char")
    check(not any(f["key"].endswith("pin") for f in got_char_pin),
          "retrieve_semantic char: bob NO ve el pin privado de alice")
    # El cache del modo char se invalida por MAX(seq) de facts_log: tras una escritura, una nueva
    # consulta ve el hecho nuevo (no sirve el índice cacheados del seq anterior).
    mcw = HCMAMemorySQLite(db, create_schema=False)
    mcw.write("ciudad_nueva", "madrid", source="usuario", verified=True)
    mcw.close()
    got_char2 = MC.retrieve_semantic("ciudad nueva", top_k=3, usuario="bob", modo="char")
    check(any(f["key"] == "ciudad_nueva" for f in got_char2),
          "retrieve_semantic char: cache invalidado tras write (ve el hecho nuevo)")

    # hybrid con el servicio dense caído => degrada a sparse (fail-graceful)
    MC._DENSE_SOCK = "/nonexistent.sock"  # socket inexistente => _dense_remote devuelve []
    got_hyb = MC.retrieve_semantic("de qué color es mi perro", top_k=3, usuario="bob", modo="hybrid")
    check(any(f["key"] == "color_perro" for f in got_hyb),
          "retrieve_semantic hybrid (dense caído) => degrada a sparse")

    # Revocación (concern #2): un hecho borrado por gobernanza no debe aparecer en la fuente
    # del índice dense (`all_current_scoped`), ni el tombstone `revocado:<key>`. Si el retriever
    # construye desde esta query, el contenido retirado no se recupera.
    mw = HCMAMemorySQLite(db, create_schema=False)
    mw.write("temporal", "contenido que será revocado", source="usuario", verified=True)
    check(any(f["key"] == "temporal" for f in mw.all_current_scoped(usuario=None)),
          "revocación: hecho presente antes de revocar")
    mw.delete("temporal", author="alice", reason="otro", category="otro")
    despues = {f["key"] for f in mw.all_current_scoped(usuario=None)}
    check("temporal" not in despues and "revocado:temporal" not in despues,
          "revocación: hecho retirado + tombstone excluidos del índice dense")
    mw.close()

    # ── Firma del cache dense (facts_log seq) ──
    # El bug de revocación estaba en el CACHE del servicio dense, no en all_current_scoped. Acá
    # se prueba la SEÑAL que invalida el cache: MAX(seq) de facts_log cambia con delete() y con
    # restore() (no solo MAX(version) de facts, que NO cambia en restore). La decisión de rebuild
    # (memoria → disco → encode) vive en `_get_index` y se testea end-to-end en test_dense_service.
    D.DB = db
    v0 = D._store_version()
    check(v0 >= 1, "dense _store_version: facts_log tiene seq tras escribir")
    mw = HCMAMemorySQLite(db, create_schema=False)
    mw.delete("ciudad", author="alice", reason="otro", category="otro")
    v1 = D._store_version()
    check(v1 > v0, "dense _store_version: delete() incrementa MAX(seq)")
    mw.restore("ciudad", author="alice", reason="revertir")
    v2 = D._store_version()
    check(v2 > v1, "dense _store_version: restore() incrementa MAX(seq) (invalida cache)")
    mw.close()

    os.remove(db)
    print(f"\nRESULT: {len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
