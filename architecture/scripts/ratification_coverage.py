#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""ratification_coverage.py — gate de PRESENCIA de ratificación del spec Lean.

Chequea que las declaraciones con significado (opaque/axiom/inductive/structure/def) tengan una
ratificación humana VIGENTE: un hecho `spec_ratificacion:<nombre>` con `estado=ratificado` y
`hash_lean` igual al hash de la declaración en el manifiesto (dictamen Fable 5.2, 3A).

Es un gate de COBERTURA (presencia + vigencia), NO de fidelidad: no prueba que el formal sea
correcto, prueba que un humano ratificó ESTA versión. Los corolarios `[derivado]` quedan exentos
(cubiertos por el hash-del-cuerpo de su `def`).

Es un chequeo HOST-side (lee el store vivo, no un ledger commiteado): el store es runtime y
gitignored, así que no corre en git-CI sin un store de respaldo.

Uso:
  python3 architecture/scripts/ratification_coverage.py --db /ruta/memoria.db
  python3 architecture/scripts/ratification_coverage.py --db <db> --include-sustantivos
"""
import argparse
import os
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import lean_spec_audit as LSA  # noqa: E402


def mandatory(manifest, include_sustantivos=False):
    """Declaraciones mandatorias: las con significado (opaque/axiom/inductive/structure/def) y,
    opcionalmente, los teoremas sustantivos (no `derivado`)."""
    out = []
    for d in manifest["declaraciones"]:
        if d["kind"] in ("opaque", "axiom", "inductive", "structure", "def"):
            out.append(d)
        elif include_sustantivos and d["kind"] == "theorem" and not d.get("derivado"):
            out.append(d)
    return out


def check_coverage(manifest, memory, include_sustantivos=False):
    """Devuelve {ok, total, missing, stale}. `memory` expone `.current(key)`."""
    missing, stale = [], []
    mando = mandatory(manifest, include_sustantivos)
    for d in mando:
        f = memory.current("spec_ratificacion:" + d["nombre"])
        if f is None:
            missing.append(d["nombre"])
            continue
        val = f.get("value") if isinstance(f.get("value"), dict) else {}
        if val.get("estado") != "ratificado":
            missing.append(f"{d['nombre']} (estado={val.get('estado')})")
            continue
        if val.get("hash_lean") != d["hash"]:
            stale.append(d["nombre"])
    return {"ok": not missing and not stale, "total": len(mando),
            "missing": missing, "stale": stale}


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--db", required=True, help="ruta del store (memoria.db)")
    ap.add_argument("--manifest", default=LSA.default_manifest_path())
    ap.add_argument("--include-sustantivos", action="store_true",
                    help="incluir los teoremas sustantivos (no derivados) en el set mandatorio")
    a = ap.parse_args(argv)

    if not os.path.exists(a.db):
        print(f"ERROR: no existe el store {a.db}", file=sys.stderr)
        return 2
    from sqlite_memory import HCMAMemorySQLite
    manifest = LSA.load_manifest(a.manifest)
    m = HCMAMemorySQLite(a.db, create_schema=False, read_only=True)
    try:
        r = check_coverage(manifest, m, include_sustantivos=a.include_sustantivos)
    finally:
        m.close()

    vigentes = r["total"] - len(r["missing"]) - len(r["stale"])
    print(f"Ratificación: {vigentes}/{r['total']} vigentes "
          f"({len(r['missing'])} faltan, {len(r['stale'])} stale)")
    for n in r["missing"]:
        print(f"  FALTA: {n}")
    for n in r["stale"]:
        print(f"  STALE (hash viejo): {n}")
    if r["ok"]:
        print(f"OK: {r['total']} declaraciones con significado ratificadas y vigentes.")
        return 0
    print(f"FAIL: {len(r['missing'])} sin ratificar y/o {len(r['stale'])} stale.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
