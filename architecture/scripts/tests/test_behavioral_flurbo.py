#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Behavioral falsification: a FICTIONAL domain passes through the generic flow.

The test fails if a new request requires adding domain-specific code. A fake LLM
returns the flurbo specification, and domainless.resolve is checked end to end
without hard-coded domain logic. The test checks the detected gap, the unverified
candidate and its formula, and absence of newly created domain-specific files.
"""
import os
import pathlib
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", ".deps")
sys.path.insert(0, DEP)
SCRIPTS = pathlib.Path(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import generate_domain_candidate as GDC  # noqa: E402
import domainless as SD  # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402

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


# ── Fake LLM: returns a specification for a FICTIONAL domain "flurbo" ──
_SPEC_FLURBO = {
    "nombre": "flurbo",
    "autor": "modelo",
    "inputs": [{"name": "insumo", "question": "insumo (unidad flurbo)", "unit": "fl"}],
    "formulas": ["flurbeo = 2 * insumo"],
    "dimensiones": {"flurbeo": "fl"},
    "ranges": {"flurbeo": (-100, 100)},
    "fuentes_citadas": ["manual del flurbo (cita ficticia)"],
    "lookup_queries": [],
}


# Monkeypatch: return the fake specification and disable web search
_orig_gen = GDC.generate_candidate_spec
GDC.generate_candidate_spec = lambda request, use_llm=False, model=None: _SPEC_FLURBO
SD._SEARCH_AVAILABLE = False

print("[1] fictional domain request passes through the generic flow without hard-coding")
m = HCMAMemorySQLite(":memory:")
r = SD.resolve("flurbeame una cosa", m=m, use_llm=True, search_web=False)

check("1a. hueco_detectado state", r["estado"] == "hueco_detectado", r["estado"])
check("1b. dominio_id normalized to 'flurbo'", r["dominio_id"] == "flurbo", r["dominio_id"])
check("1c. candidate includes the flurbo formula",
      "flurbeo" in str(r["candidata"].get("formulas", [])), str(r["candidata"].get("formulas")))
check("1d. candidate author=modelo", r["candidata"]["autor"] == "modelo")
check("1e. candidate registered unverified", m.current("dominio:flurbo:candidata") is None)

print("\n[2] no new flurbo case/request/domain file exists")
new_items = [p.name for p in SCRIPTS.glob("*.py")
          if p.name.lower().startswith(("caso_", "pedir_", "dominio_"))
          and "flurbo" not in p.name.lower()]  # none may contain flurbo
check("2a. no flurbo domain file was created", not any("flurbo" in n for n in
      [p.name for p in SCRIPTS.glob('*.py')]), "flurbo file exists")

print(f"\nRESULT: {PASS} PASS / {FAIL} FAIL")
sys.exit(1 if FAIL else 0)
