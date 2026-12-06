#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Regresión #126 — el gate de recall NO debe elegir un solo hecho en silencio.

Antes `_desempate()` devolvía UN único fact cuando varios cubrían la key por completo
(H3 de la auditoría): p. ej. 'presupuesto marketing ventas' devolvía solo `ventas`, y
'color del gato o del perro' solo `gato`. Ahora, ante cobertura plena múltiple, se devuelven
TODOS los hechos (orden determinista) y la evidencia marca `ambiguo: True`.
"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
sys.path.insert(0, HERE)
sys.path.insert(0, SCRIPTS)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import hcma_recall as R  # noqa: E402


def _tmp():
    fd, p = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    return p


def _check(label, cond, detail=""):
    print(f"  [{'OK' if cond else 'FAIL'}] {label}" + (f"  {detail}" if not cond else ""))
    return cond


def main():
    ok = True

    # ── Ambigüedad HIT_CONTEXTUAL (compound query, residuo ≠ ∅) ──
    # Dos hechos cubren la key por completo y el residuo de cada uno es el otro token.
    db = _tmp()
    m = HCMAMemorySQLite(db, create_schema=True)
    m.write("presupuesto:marketing", "5000", source="ingeniero", verified=True)
    m.write("presupuesto:ventas", "3000", source="ingeniero", verified=True)

    d = R.resolve("presupuesto marketing ventas", m, top_k=5)
    keys = sorted(f["key"] for f in d.get("hechos", []))
    ok &= _check(
        "compound query devuelve TODOS los hits plenos (no uno)",
        d["tipo"] == "HIT_CONTEXTUAL"
        and len(d["hechos"]) == 2
        and keys == ["presupuesto:marketing", "presupuesto:ventas"],
        f"tipo={d['tipo']} hechos={keys} ev={d.get('evidencia')}",
    )
    ok &= _check(
        "evidencia marca ambigüedad",
        d.get("evidencia", {}).get("ambiguo") is True,
        str(d.get("evidencia")),
    )
    m.close()
    os.remove(db)

    # ── Ambigüedad RECALL_PURO (dos keys con mismos tokens, residuo ∅) ──
    # 'perra:color' y 'color:perra' tienen el mismo conjunto de tokens de key; ante
    # 'color de la perra' ambas son respuesta determinista completa → se rinden TODAS.
    db2 = _tmp()
    m2 = HCMAMemorySQLite(db2, create_schema=True)
    m2.write("perra:color", "gris", source="usuario", verified=True)
    m2.write("color:perra", "gris", source="usuario", verified=True)

    d2 = R.resolve("color de la perra", m2, top_k=5)
    keys2 = sorted(f["key"] for f in d2.get("hechos", []))
    ok &= _check(
        "RECALL_PURO con dos keys idénticas devuelve ambas (no una)",
        d2["tipo"] == "RECALL_PURO"
        and len(d2["hechos"]) == 2
        and keys2 == ["color:perra", "perra:color"],
        f"tipo={d2['tipo']} hechos={keys2} ev={d2.get('evidencia')}",
    )
    ok &= _check(
        "RECALL_PURO ambiguo marca ambiguo",
        d2.get("evidencia", {}).get("ambiguo") is True,
        str(d2.get("evidencia")),
    )

    # ── No-regresión: hit único sigue rindiendo UN solo hecho y sin ambigüedad ──
    db3 = _tmp()
    m3 = HCMAMemorySQLite(db3, create_schema=True)
    m3.write("color_perro", "gris", source="usuario", verified=True)
    d3 = R.resolve("de qué color es mi perro", m3, top_k=5)
    ok &= _check(
        "hit único sigue RECALL_PURO con 1 hecho y ambiguo=False",
        d3["tipo"] == "RECALL_PURO"
        and len(d3["hechos"]) == 1
        and d3.get("evidencia", {}).get("ambiguo") is False,
        f"tipo={d3['tipo']} hechos={[f['key'] for f in d3['hechos']]} ev={d3.get('evidencia')}",
    )
    m3.close()
    os.remove(db3)

    print("\nRESULT:", "✔ all cases pass" if ok else "✘ there are failures")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
