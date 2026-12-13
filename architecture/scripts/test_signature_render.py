#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_signature_render.py — test del render LEGIBLE de la ceremonia de firma (P0 potencial hito 3).

Dictamen Fable (fable_gate_egreso_fable.md §3/§5): la pantalla de aprobación debe mostrar el
dominio registrable destacado, el punycode visible y la query completa, SIN truncar, con strings
escapados. El render debe ser TOTAL y del MISMO objeto canónico que se firma.

Se corre como:  python3 architecture/scripts/test_signature_render.py
Exit 0 = OK, 1 = FAIL.
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import signature_render as RF  # noqa: E402
import canonical_intent as IC  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


HTTP = {
    "schema": 1, "tipo": "http", "metodo": "GET", "scheme": "https",
    "host": "example.org", "puerto": 443, "path": "/v1/data",
    "query": [{"clave": "q", "valor": "hola mundo", "tipo": "string", "max_len": 256}],
}


def test_normalize_intent():
    """normalize_intent devuelve el intent canónico (query=[] agregado si falta)."""
    raw = dict(HTTP, query=None)  # sin query => debe normalizar a []
    n = RF.normalize_intent(raw)
    check("normaliza http (query omitido -> [])", n["query"] == [])


def test_render_domain_destacado_y_query():
    """El render destaca el dominio registrable y muestra la query completa."""
    txt = RF.render_intent(HTTP)
    check("destaca dominio registrable", "DOMINIO REGISTRABLE" in txt)
    check("muestra el host", "example.org" in txt)
    check("muestra query completa (valor)", "hola mundo" in txt)
    check("muestra tipo/max de query", "string, máx 256" in txt)


def test_render_without_truncate():
    """Un path/query largo NO se trunca (totalidad)."""
    long_text = "x" * 500
    intent = dict(HTTP, path="/" + long_text)
    txt = RF.render_intent(intent)
    check("path largo no truncado (aparece completo)", long_text in txt)


def test_render_escapes_control_characters():
    """Strings con control/bidi se escapan (no se inyecta crudo)."""
    hostil = {"clave": "q", "valor": "a\u200bb", "tipo": "string", "max_len": 256}
    intent = dict(HTTP, query=[hostil])
    txt = RF.render_intent(intent)
    # el zero-width space U+200B debe aparecer escapado, no crudo
    check("zero-width space escapado (no crudo)", "\u200b" not in txt and "\\u200B" in txt)


def test_render_rejects_field_descriptive():
    """Un intent con campo descriptivo se rechaza (no se renderiza ni se firma)."""
    mal = dict(HTTP, resumen="solo consulta")
    try:
        RF.render_intent(mal)
        check("rechaza campo descriptivo en el render", False)
    except IC.InvalidIntentError:
        check("rechaza campo descriptivo en el render", True)


def test_render_ceremonia_incluye_need_y_tool():
    """La ceremonia completa incluye necesidad y tool (lo que entra al payload firmado)."""
    txt = RF.render_ceremonia("necesidad:abc", "http", HTTP)
    check("ceremonia incluye necesidad", "necesidad:abc" in txt)
    check("ceremonia incluye tool", "http" in txt)


if __name__ == "__main__":
    test_normalize_intent()
    test_render_domain_destacado_y_query()
    test_render_without_truncate()
    test_render_escapes_control_characters()
    test_render_rejects_field_descriptive()
    test_render_ceremonia_incluye_need_y_tool()
    print("\nRESULT: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
