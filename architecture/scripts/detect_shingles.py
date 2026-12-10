#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""detect_shingles.py — detecta tombstones históricos con shingles (4-gramas hasheados).

Los shingles ya NO se escriben (`delete()` usa `value_hash = HMAC-SHA256` con la clave del monitor),
pero cadenas viejas los conservan en `facts`/`facts_log` y pueden filtrar valores de baja entropía
(PIN/DNI/teléfono) por fuerza bruta. Este script es READ-ONLY: lista las keys con shingles para
planificar la migración CORTE (corte firmado de la cadena). No muta nada.

Uso:
  python3 detect_shingles.py <store.db>
Exit: 0 = sin shingles · 1 = hay shingles · 2 = uso/archivo inválido.
"""
import json
import os
import sqlite3
import sys


def _tombstone(key):
    return key.startswith("revocado:") or (key.startswith("u:") and ":revocado:" in key)


def detect(db):
    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    hits = []
    try:
        for r in conn.execute("SELECT key, version, value FROM facts"):
            if not _tombstone(r["key"]):
                continue
            try:
                val = json.loads(r["value"]) if isinstance(r["value"], str) else r["value"]
            except Exception:
                continue
            if isinstance(val, dict) and "shingles" in val:
                hits.append((r["key"], r["version"], len(val.get("shingles") or [])))
    finally:
        conn.close()
    return hits


def main():
    if len(sys.argv) != 2:
        print("uso: detect_shingles.py <store.db>", file=sys.stderr)
        return 2
    db = sys.argv[1]
    if not os.path.exists(db):
        print(f"no existe {db}", file=sys.stderr)
        return 2
    hits = detect(db)
    if not hits:
        print("OK: sin shingles históricos (los tombstones usan HMAC).")
        return 0
    print(f"{len(hits)} tombstone(s) con shingles (filtran 4-gramas de valores de baja entropía):")
    for key, version, n in hits:
        print(f"  {key}  (version {version}, {n} shingles)")
    print("Migración: CORTE firmado (ver architecture/setup/README.md) para cortar la cadena sin shingles.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
