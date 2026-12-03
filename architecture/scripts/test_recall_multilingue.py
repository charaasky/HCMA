#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_recall_multilingue.py — tokenización y recall UNICODE (scripts no-latinos).

Regresión del fix: antes `_norm_tokens`/`_fts_query` usaban `[a-z0-9]` (solo ASCII) y `_strip_accents`
borraba TODA marca combinante (destruía nukta/virama devanagari). Ahora tokeniza corridas de
letras/dígitos/marcas (L/N/M) y solo quita acentos LATINOS (U+0300–U+036F).

Cubre: cirílico, árabe y devanagari (scripts CON espacios). CJK (sin espacios) queda PENDIENTE
(segmentación), se documenta pero no se exige. Exit 0 = OK, 1 = FAIL.
"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from sqlite_memory import HCMAMemorySQLite, word_tokens, _strip_accents  # noqa: E402
import hcma_recall as HR  # noqa: E402

FAIL = []


def check(nombre, cond, detalle=""):
    print(("  ✅ " if cond else "  ❌ ") + nombre + (("  " + str(detalle)) if detalle else ""))
    if not cond:
        FAIL.append(nombre)


def test_tokenizacion():
    check("latin separa por ':' y '_'",
          word_tokens("caballo_san_martin:color") == ["caballo", "san", "martin", "color"],
          str(word_tokens("caballo_san_martin:color")))
    check("cirílico: palabras", word_tokens("лошадь наполеона") == ["лошадь", "наполеона"])
    check("árabe: palabras", word_tokens("حصان واشنطن") == ["حصان", "واشنطن"])
    check("devanagari: matras NO parten la palabra", word_tokens("घोड़ा") == ["घोड़ा"],
          str(word_tokens("घोड़ा")))


def test_quitar_acentos():
    check("acento latino se quita", _strip_accents("josé") == "jose", repr(_strip_accents("josé")))
    check("devanagari nukta se preserva", "ड़" in _strip_accents("घोड़ा"),
          repr(_strip_accents("घोड़ा")))
    check("devanagari virama se preserva", _strip_accents("क्या") == "क्या",
          repr(_strip_accents("क्या")))


def _store(entidad, color, surface):
    m = HCMAMemorySQLite(os.path.join(tempfile.mkdtemp(), "h.db"))
    m.write(f"{entidad}:color", color, source="usuario", verified=True)
    m.create_alias(surface, entidad, source="usuario", verified=True)
    return m


def test_gate_multilingue():
    casos = [
        ("cirílico", "лошадь_наполеона", "серый", "наполеон", "какого цвета лошадь наполеона"),
        ("árabe", "حصان_واشنطن", "بني", "واشنطن", "ما لون حصان واشنطن"),
        ("devanagari", "बोलिवार_का_घोड़ा", "काला", "बोलिवार", "बोलिवार के घोड़े का रंग क्या है"),
    ]
    for idioma, ent, color, surf, q in casos:
        m = _store(ent, color, surf)
        d = HR.resolve(q, m, top_k=5, usuario=None)
        keys = [f["key"] for f in d.get("hechos", [])]
        check(f"{idioma}: el gate encuentra el hecho de la entidad",
              f"{ent}:color" in keys, f"tipo={d['tipo']} keys={keys}")


def test_latin_regresion():
    m = _store("caballo_jose_de_san_martin", "blanco", "jose de san martin")
    d = HR.resolve("de que color era el caballo de jose de san martin", m, top_k=5, usuario=None)
    check("latin (regresión) sigue RECALL_PURO", d["tipo"] == "RECALL_PURO", d["tipo"])


if __name__ == "__main__":
    test_tokenizacion()
    test_quitar_acentos()
    test_gate_multilingue()
    test_latin_regresion()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
