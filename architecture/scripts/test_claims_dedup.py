#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_claims_dedup.py — paso 0: identidad del claim = (key, autor).

Regresión del bug: el dedup de claims comparaba solo contra el verified, así que cada
re-extracción del historial creaba una fila nueva; y el stale era global por key, así que un
usuario pisaba el claim de otro. Exit 0 = OK, 1 = FAIL.
"""
import os
import sys
import tempfile
import threading

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _tmp():
    return os.path.join(tempfile.mkdtemp(), "hcma.db")


def _claim(m, key, value, user):
    return m.write(key, value, source="chat:usuario", meta={"usuario": user})


def test_reextraccion_idempotente():
    m = HCMAMemorySQLite(_tmp())
    vs = [_claim(m, "perra:nombre", "luna", "mauro") for _ in range(3)]
    check("re-extracción idéntica devuelve la misma versión", len(set(vs)) == 1, str(vs))
    n = m.conn.execute("SELECT COUNT(*) FROM facts WHERE key='perra:nombre'").fetchone()[0]
    check("re-extracción idéntica => 1 sola fila", n == 1, "filas=%d" % n)


def test_changed_value_same_author():
    m = HCMAMemorySQLite(_tmp())
    v1 = _claim(m, "perra:color", "negra", "mauro")
    v2 = _claim(m, "perra:color", "negra y blanca", "mauro")
    check("valor distinto del mismo autor => versión nueva", v2 != v1)
    check("la versión anterior del mismo autor queda stale", m.get_version("perra:color", v1)["stale"] is True)


def test_two_authors_do_not_overwrite_each_other():
    m = HCMAMemorySQLite(_tmp())
    _claim(m, "perra:color", "negra", "mauro")
    _claim(m, "perra:color", "marrón", "ana")
    vig = m.conn.execute("SELECT json_extract(meta,'$.usuario') u, value FROM facts "
                         "WHERE key='perra:color' AND stale=0 ORDER BY version").fetchall()
    check("dos autores => ambos vigentes", [r["u"] for r in vig] == ["mauro", "ana"], str([tuple(r) for r in vig]))


def test_concurrent_claims_do_not_overwrite_each_other():
    path = _tmp()
    HCMAMemorySQLite(path).close()
    def w(u, val):
        mm = HCMAMemorySQLite(path)
        try:
            _claim(mm, "auto:color", val, u)
        finally:
            mm.close()
    ts = [threading.Thread(target=w, args=("mauro", "rojo")), threading.Thread(target=w, args=("ana", "azul"))]
    [t.start() for t in ts]
    [t.join() for t in ts]
    m = HCMAMemorySQLite(path)
    n = m.conn.execute("SELECT COUNT(*) FROM facts WHERE key='auto:color' AND stale=0").fetchone()[0]
    check("escrituras simultáneas de 2 autores => ambas vigentes", n == 2, "vigentes=%d" % n)


def test_does_not_overwrite_verified():
    m = HCMAMemorySQLite(_tmp())
    m.write("perra:nombre", "luna", source="usuario", verified=True)
    v = _claim(m, "perra:nombre", "luna", "mauro")
    check("claim igual al verified => no crea fila (devuelve el verified)",
          m.conn.execute("SELECT COUNT(*) FROM facts WHERE key='perra:nombre'").fetchone()[0] == 1, "v=%s" % v)


if __name__ == "__main__":
    test_reextraccion_idempotente()
    test_changed_value_same_author()
    test_two_authors_do_not_overwrite_each_other()
    test_concurrent_claims_do_not_overwrite_each_other()
    test_does_not_overwrite_verified()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
