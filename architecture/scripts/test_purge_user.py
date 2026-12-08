#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_purge_user.py — borrado de cuenta: privados SIEMPRE, públicos a elección.

Regla (dictamen del usuario):
  - Al borrar la cuenta, los PRIVADOS `u:<dueño>:*` se borran siempre (no los consulta nadie más).
  - Los PÚBLICOS con autoría `meta.usuario == owner` se borran SOLO si `delete_public=True`
    (elección del usuario: sus públicos pudieron ser reutilizados por otros).
"""
import os
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(f"  [{'OK' if cond else 'FAIL'}] {name}" + (f"  {detail}" if not cond else ""))
    if not cond:
        FAIL.append(name)


def main():
    m = HCMAMemorySQLite(":memory:")
    # alice: privado verified + privado claimed + público claimed + respuesta
    m.write("u:alice:privado:pin", "1234", source="usuario", verified=True)
    m.write("u:alice:privado:nota", "nota alice", source="chat:usuario", verified=False,
            meta={"usuario": "alice", "tipo": "claimed"})
    m.write("publico:dato_alice", "dato de alice", source="chat:usuario", verified=False,
            meta={"usuario": "alice", "tipo": "claimed"})
    m.write("resp:alice:abc", "respuesta", source="llm:x", verified=False,
            meta={"usuario": "alice", "tipo": "respuesta"})
    # bob: privado + público (no deben tocarse); verificados para poder chequear con current()
    m.write("u:bob:privado:pin", "9999", source="usuario", verified=True)
    m.write("publico:dato_bob", "dato de bob", source="usuario", verified=True,
            meta={"usuario": "bob", "tipo": "claimed"})

    # 1) borrar alice SIN sus públicos
    b1 = m.purge_user("alice", delete_public=False)
    check("privado verified de alice borrado", "u:alice:privado:pin" in b1, b1)
    check("privado claimed de alice borrado", "u:alice:privado:nota" in b1, b1)
    check("público de alice NO borrado (delete_public=False)", "publico:dato_alice" not in b1)
    check("respuesta de alice NO borrada (pública, delete_public=False)", "resp:alice:abc" not in b1)
    check("bob intacto (privado)", m.current("u:bob:privado:pin") is not None)
    check("bob intacto (público)", m.current("publico:dato_bob") is not None)

    # 2) borrar alice CON sus públicos
    b2 = m.purge_user("alice", delete_public=True)
    check("público de alice borrado (delete_public=True)", "publico:dato_alice" in b2, b2)
    check("respuesta de alice borrada (delete_public=True)", "resp:alice:abc" in b2)
    check("bob sigue intacto (público)", m.current("publico:dato_bob") is not None)

    # 3) cascada por herencia: el público de alice derivado por bob se invalida al borrar el público
    m2 = HCMAMemorySQLite(":memory:")
    v_pub = m2.write("publico:origen", "secreto", source="chat:usuario", verified=False,
                     meta={"usuario": "alice", "tipo": "claimed"})
    m2.write("u:bob:derivado", "secreto reutilizado", source="usuario", verified=True,
             derived_from={"publico:origen": v_pub})
    m2.purge_user("alice", delete_public=True)
    bob_der = m2.get_version("u:bob:derivado", 2)
    check("público de alice borrado → derivado de bob invalidado (cascada)",
          bob_der is not None and bob_der["stale"] is True, bob_der)

    print(f"\nRESULTADO: {'OK' if not FAIL else str(len(FAIL)) + ' FAIL'}")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
