#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_deletion_route.py — política de borrado: dueño sin quorum, tercero con quorum.

Regla (dictamen del usuario):
  - Un usuario borra SUS datos (key privada `u:<dueño>:*` y `author == dueño`) → 'direct', sin quorum.
  - Un TERCERO borra (material ofensivo / orden judicial / otro no contemplado por el productor) →
    'quorum' multi-firma.
  - Mono-usuario (n_users_active <= 1): no hay co-validador → 'direct' (fallback práctico).
  - Público (sin dueño) → 'quorum' (salvo mono-usuario).
"""
import os
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import sqlite_memory as SM  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(f"  [{'OK' if cond else 'FAIL'}] {name}" + (f"  {detail}" if not cond else ""))
    if not cond:
        FAIL.append(name)


def main():
    # dueño crudo borra su privado → direct
    check("dueño (raw) borra su privado → direct",
          SM.deletion_route("u:bob:banco:pin", "bob", n_users_active=5) == "direct")

    # dueño con caracteres raros (espacios/unicode → ~sha256) borra su privado → direct
    raro = "bob garcía"
    key_raro = "u:" + SM.canonical_owner_id(raro) + ":banco:pin"
    check("dueño (unicode → ~sha256) borra su privado → direct",
          SM.deletion_route(key_raro, raro, n_users_active=5) == "direct")

    # tercero (admin) borra privado ajeno → quorum
    check("admin borra privado ajeno → quorum",
          SM.deletion_route("u:bob:banco:pin", "admin", n_users_active=5) == "quorum")

    # otro usuario borra privado ajeno → quorum
    check("otro usuario borra privado ajeno → quorum",
          SM.deletion_route("u:bob:banco:pin", "alice", n_users_active=5) == "quorum")

    # público (sin dueño) → quorum en multi-usuario
    check("público (sin dueño) → quorum",
          SM.deletion_route("publico:nota", "bob", n_users_active=5) == "quorum")

    # mono-usuario: no hay co-validador → direct (aunque sea tercero)
    check("mono-usuario tercero → direct (sin co-validador)",
          SM.deletion_route("u:bob:banco:pin", "admin", n_users_active=1) == "direct")

    # autor vacío → no es dueño → quorum (multi-usuario)
    check("autor vacío → quorum",
          SM.deletion_route("u:bob:banco:pin", "", n_users_active=5) == "quorum")

    print(f"\nRESULTADO: {'OK' if not FAIL else str(len(FAIL)) + ' FAIL'}")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
