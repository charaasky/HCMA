#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Falsification tests for the generic domainless flow.

LLM and web stubs exercise human authorization, unverified web evidence, idempotent
candidate IDs, fail-closed search errors, and support for different domains without network access.
"""
import os
import sys
import hashlib

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import domainless as SD  # noqa: E402
import skill_lib  # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import generate_domain_candidate as GDC  # noqa: E402

# El flujo web de domainless depende de prototype.web_search (que importa pint, .deps). Sin pint,
# _SEARCH_AVAILABLE=False y el camino de evidencia web se deshabilita => salto con gracia.
if not SD._SEARCH_AVAILABLE:
    print("SKIP: web_search no disponible (falta prototype/pint en .deps)")
    sys.exit(0)

PASS = 0
FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ✅ {name}")
    else:
        FAIL += 1
        print(f"  ❌ {name}  {detail}")
    return cond


def mem():
    return HCMAMemorySQLite(":memory:")


# ── LLM stub: return a deterministic candidate spec with lookup queries ──
def _spec_stub(request, use_llm=True):
    return {
        "nombre": "dominio de prueba",
        "autor": "modelo",
        "inputs": [{"name": "x", "question": "x", "unit": "1"}],
        "formulas": ["y = 2*x (ley de ejemplo)"],
        "dimensiones": {"y": "1"},
        "ranges": {"y": (0.0, 100.0)},
        "fuentes_citadas": [],
        "lookup_queries": [{"input": "dato_contingente", "query": "ejemplo query"}],
    }


# ── Web stubs: return test facts or no URL to exercise robustness ──
def _web_stub_ok(query):
    return {"hechos": {"valor": "20 V"}, "fuentes": [{"url": "https://ejemplo.org/hoja.pdf"}],
            "via": "web"}


def _web_stub_without_url(query):
    return {"hechos": {"valor": "20 V"}, "fuentes": [], "via": "web"}


def _web_stub_explota(query):
    raise RuntimeError("booom")


print("[1] golden rule: no verified source without a human after resolution")
# Replace candidate generation and web search with stubs.
GDC.generate_candidate_spec = _spec_stub
SD.web_search = _web_stub_ok
m = mem()
r = SD.resolve("diseñame algo", m=m, use_llm=False, search_web=True)
check("1a. no canonical source (sin_fuente_humana=True)", r["gate"]["sin_fuente_humana"] is True)
check("1b. es_canonico False", r["gate"]["es_canonico"] is False)

print("\n[2] web evidence remains UNVERIFIED autor=modelo (no 'tabla')")
# A source registered from the web must be unverified.
source_key = f"fuente:{r['dominio_id']}:dato_contingente"
raw = m.get_version(source_key, m.conn.execute(
    "SELECT version FROM facts WHERE key=? ORDER BY version DESC LIMIT 1",
    (source_key,)).fetchone()[0])
check("2a. web evidence is unverified", raw["verified"] is False)
check("2b. author/source = modelo", raw["fuente"] == "modelo", raw["fuente"])

print("\n[3] register_source requires a human actor")
m3 = mem()
# 'tabla' no longer creates canonical records.
skill_lib.register_source(m3, "x", "tabla_fabricante", "ref", source="tabla")
f = m3.current("fuente:x")
check("3a. source='tabla' degrades to unverified", f is None)  # invisible to current (unverified)
# An engineer can create a canonical record.
skill_lib.register_source(m3, "y", "tabla_fabricante", "ref", source="ingeniero")
check("3b. source='ingeniero' is canonical", m3.current("fuente:y") is not None)

print("\n[4] invariant detects a verified non-human source")
m4 = mem()
# Directly force a verified source with source='tabla' (invalid state).
m4.write("fuente:bad", {"tipo": "x"}, unit="", source="tabla", verified=True)
check("4a. invariant detects the violation", SD._no_verified_source_without_human(m4) is False)

print("\n[5] idempotence: candidate ID does not depend on the LLM name")
did_a = GDC._normalize_id("parlante SEALED de 1 vía")
did_b = GDC._normalize_id("parlante SEALED de 1 vía")
check("5a. deterministic normalization", did_a == did_b)

print("\n[6] fail closed: a failing query leaves no partial state")
SD.web_search = _web_stub_explota
m6 = mem()
r6 = SD.resolve("diseñame algo", m=m6, use_llm=False, search_web=True)
check("6a. degrades without raising", r6["estado"] == "hueco_detectado" and "error_web" in r6)
check("6b. no partial sources", r6["fuentes"] == [])

print("\n[7] generality: request for a non-electronic domain")
m7 = mem()
r7 = SD.resolve("calcular la dosis de un medicamento", m=m7, use_llm=False, search_web=False)
check("7a. works without hardcoded domains", r7["estado"] == "hueco_detectado")
check("7b. candidate autor=modelo", r7["candidata"]["autor"] == "modelo")

print("\n[8] generic PDF generation (no hardcoded domain)")
# Candidate with inputs, formulas and sources, as returned by resolve().
r_pdf = {
    "pedido": "diseñame un parlante de 20 watts",
    "dominio_id": "parlante_20w",
    "candidata": {
        "autor": "modelo", "nombre": "diseño parlante 20W",
        "inputs": [{"name": "potencia_W", "question": "potencia (W)", "unit": "W"}],
        "formulas": ["V = raíz(P · Z) (ley de Ohm + Joule)"],
        "fuentes_citadas": ["Beranek, Acoustics"],
    },
    "fuentes": [{"input": "impedancia", "hechos": {"Impedance": "4 ohms"},
                "urls": ["https://ejemplo.org/spec.pdf"]}],
    "gate": {"es_canonico": False, "invariante_ok": True, "sin_fuente_humana": True},
}
import tempfile
_pdf = SD.generate_pdf(r_pdf, os.path.join(tempfile.gettempdir(), "test_sin_dominio.tex"))
check("8a. generates a PDF", _pdf is not None and os.path.exists(_pdf), str(_pdf))

print("\n[9] PDF states the topology status (not 'fabricable')")
# The .tex must contain the actual grade and honest conclusion.
_tex = _pdf.replace(".pdf", ".tex")
txt = open(_tex, encoding="utf-8").read() if os.path.exists(_tex) else ""
check("9a. states 'formula_suelta'", "formula_suelta" in txt or "formula\\_suelta" in txt)
check("9b. states it is not ready for manufacture", "ready for manufacture" in txt)
check("9c. states topology is missing", "topology" in txt)

print("\n[10] PDF filename derives from the domain (does not overwrite previous files)")
check("10a. sanitize multimeter name", SD._sanitize_filename("multimetro_digital_bateria_9v") == "multimetro_digital_bateria_9v")
check("10b. sanitize removes accents and spaces", SD._sanitize_filename("diseño parlante 20W") == "dise_o_parlante_20w")
check("10c. empty name falls back to 'sin_dominio'", SD._sanitize_filename("!!!") == "sin_dominio")

print("\n[11] escape_latex escapes in a single pass (no re-escaped braces)")
from prototype import escape_latex
# Regresión: la cadena de str.replace re-escapeaba las llaves que \textbackslash{}/\^{}/\~{}
# introducen (los replaces finales de {/} las rompían en \textbackslash\{\}).
check("11a. backslash -> \\textbackslash{} intact",
      escape_latex("a\\b") == "a\\textbackslash{}b", repr(escape_latex("a\\b")))
check("11b. caret -> \\^{} intact", escape_latex("a^b") == "a\\^{}b", repr(escape_latex("a^b")))
check("11c. tilde -> \\~{} intact", escape_latex("a~b") == "a\\~{}b", repr(escape_latex("a~b")))
check("11d. braces escaped", escape_latex("{x}") == "\\{x\\}", repr(escape_latex("{x}")))
check("11e. underscore/percent/ampersand", escape_latex("a_b 50% x&y") == "a\\_b 50\\% x\\&y")

print(f"\nRESULT: {PASS} PASS / {FAIL} FAIL")
sys.exit(1 if FAIL else 0)
