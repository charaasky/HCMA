#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_ratification_coverage.py — el gate de presencia detecta falta y stale.

Verifica `ratification_coverage.check_coverage`: (1) sin ratificar → todo falta; (2) todas
ratificadas y vigentes → OK; (3) una con hash viejo → stale. Usa un store temporal (no el real).
"""
import os
import sys
import tempfile

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import lean_spec_audit as LSA  # noqa: E402
import ratification_coverage as RC  # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + detail) if detail else ""))
    if not cond:
        FAIL.append(name)


def _tmp():
    fd, p = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    return p


def main():
    manifest = LSA.load_manifest()
    mando = RC.mandatory(manifest)
    # 64 = 55 previas + 9 def/inductive nuevas de la clausura de lineage (#103): retract, edgeMem,
    # Reach, retractWhere, allStaled, allUnchanged, allStaledReach, retractSubtree, promoteAppend.
    check("set mandatorio = 64 con significado", len(mando) == 64, str(len(mando)))

    db = _tmp()
    m = HCMAMemorySQLite(db, create_schema=True)
    try:
        # 1) sin ratificar => todo falta
        r0 = RC.check_coverage(manifest, m)
        check("sin ratificar: gate FALLA (missing)",
              r0["ok"] is False and len(r0["missing"]) == len(mando),
              f"missing={len(r0['missing'])} total={r0['total']}")

        # 2) ratificar todas => OK
        for d in mando:
            m.ratify_spec(d["nombre"], "ratificado", hash_lean=d["hash"], idioma="es")
        r1 = RC.check_coverage(manifest, m)
        check("todas ratificadas y vigentes: gate OK",
              r1["ok"] is True, f"missing={r1['missing']} stale={r1['stale']}")

        # 3) una con hash viejo => stale
        d0 = mando[0]
        m.ratify_spec(d0["nombre"], "ratificado", hash_lean="0" * 64, idioma="es")
        r2 = RC.check_coverage(manifest, m)
        check("hash viejo: gate FALLA (stale)",
              r2["ok"] is False and d0["nombre"] in r2["stale"], str(r2["stale"][:3]))

        # 4) estado distinto de 'ratificado' => falta
        d1 = mando[1]
        m.ratify_spec(d1["nombre"], "ambiguo", hash_lean=mando[1]["hash"], idioma="es")
        r3 = RC.check_coverage(manifest, m)
        check("estado 'ambiguo' no satisface el gate (missing)",
              r3["ok"] is False and any(x.startswith(d1["nombre"]) for x in r3["missing"]))
    finally:
        m.close()
        os.remove(db)

    print(f"\nRESULT: {len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
