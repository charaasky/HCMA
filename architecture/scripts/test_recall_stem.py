#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_recall_stem.py — etapa 2: el FTS y el gate comparten el stem (candidatos ⊇ gate).

Regresión del bug real: el usuario contó "mi perra Luna era toda negra…", el extractor guardó
`perro:color`, y "como era mi perra?" no lo encontró: el gate une perra/perro (stem 'perr') pero el
FTS buscaba "perra" exacto, así que el candidato nunca llegaba al gate. Exit 0 = OK, 1 = FAIL.
"""
import os
import sys
import tempfile

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from sqlite_memory import HCMAMemorySQLite, stem_token  # noqa: E402
import hcma_recall as HR  # noqa: E402

FAIL = []


def check(nombre, cond, detalle=""):
    print(("  ✅ " if cond else "  ❌ ") + nombre + (("  " + str(detalle)) if detalle else ""))
    if not cond:
        FAIL.append(nombre)


def _m():
    return HCMAMemorySQLite(os.path.join(tempfile.mkdtemp(), "hcma.db"))


def test_caso_real():
    m = _m()
    # exactamente lo que quedó en el store real
    m.write("perro:nombre", "luna", source="chat:usuario", meta={"usuario": "admin"})
    m.write("perro:color", "negra con punta de cola blanca", source="chat:usuario", meta={"usuario": "admin"})
    keys = {f["key"] for f in m.buscar_claimed("como era mi perra?", top_k=10)}
    check("FTS: 'como era mi perra?' trae perro:color (antes no)", "perro:color" in keys, str(keys))
    d = HR.resolve("de que color era mi perra?", m)
    check("gate: 'de que color era mi perra?' => perro:color",
          [f["key"] for f in d.get("hechos", [])] == ["perro:color"], "%s %s" % (d.get("tipo"), d.get("hechos")))
    d = HR.resolve("como era mi perra?", m)
    check("gate: 'como era mi perra?' recupera los hechos de la perra como contexto",
          {f["key"] for f in d.get("hechos", [])} >= {"perro:color", "perro:nombre"}, str([f["key"] for f in d.get("hechos", [])]))


def test_misma_funcion():
    check("el gate usa EXACTAMENTE stem_token del store", HR._stem("perras") == stem_token("perras") == "perr")


def test_invariante_candidatos_cubren_gate():
    """Para cada par (palabra consultada, token de key) que el gate considera iguales (mismo stem),
    el FTS debe devolver el hecho como candidato."""
    palabras = ["perra", "perro", "perras", "perros", "gata", "gatos", "casa", "casas", "sol", "sola",
                "auto", "autos", "color", "colores", "mesa", "mesas"]
    m = _m()
    for i, w in enumerate(palabras):
        m.write("k%d:%s" % (i, w), "v%d" % i, source="chat:usuario", meta={"usuario": "u"})
    fallas = []
    for q in palabras:
        keys = {f["key"] for f in m.buscar_claimed(q, top_k=50)}
        for i, w in enumerate(palabras):
            if stem_token(w) == stem_token(q) and ("k%d:%s" % (i, w)) not in keys:
                fallas.append((q, w))
    check("invariante: candidatos FTS ⊇ lo que el gate une por stem", not fallas, str(fallas[:5]))


def test_sin_ruido_en_el_gate():
    m = _m()
    m.write("perrera:direccion", "calle 1", source="chat:usuario", meta={"usuario": "u"})
    d = HR.resolve("de que color es mi perra", m)
    check("el prefijo trae 'perrera' como candidato pero el gate NO lo acepta como hit",
          d.get("tipo") not in ("RECALL_PURO", "HIT_CLAIMED"), d.get("tipo"))


if __name__ == "__main__":
    test_caso_real()
    test_misma_funcion()
    test_invariante_candidatos_cubren_gate()
    test_sin_ruido_en_el_gate()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
