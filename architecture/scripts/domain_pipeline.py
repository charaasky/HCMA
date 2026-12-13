#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""domain_pipeline.py — unifies the complete DOMAIN CREATION cycle.

Closes the step that Fable marked as post-paper (fable_pedir_cualquier_cosa, point 5 "Later,
explicitly"): unify

    candidate spec (LLM, autor=modelo)  ──▶  canonical spec (human)  ──▶  impl (code)
                                         ──▶  evaluate (golden tests)  ──▶  ok  ──▶  active

into ONE flow governed by HCMA. Reuses the primitives that already exist, without reimplementing:

    generate_domain_candidate : the LLM drafts WHAT is computed (candidate spec, autor=modelo).
    skill_lib.register_spec  : only a human (engineer/user) ratifies the canonical spec.
    skill_lib.propose_impl   : the deterministic code (HOW) is ALWAYS proposed unverified.
    skill_lib.evaluate         : runs golden tests and derives ok:<impl_hash> (canonical if there is
                                a source/oracle in the lineage of the tests).
    skill_lib.activate         : pointer to the executable impl.

The deontic/epistemic boundary is NOT relaxed: at NO point does an autor=modelo become
authority. The trust gradient goes candidate(unverified) -> spec(canonical, human) ->
ok(computed grade from the lineage).

This module is the deterministic ORCHESTRATOR that chains the pieces. Does NOT call the LLM except in
`proponer_candidata` (which delegates to generate_domain_candidate).

Example usage (offline):
    m = HCMAMemorySQLite(':memory:')
    r = create_domain(m, pedido="doblar", spec_candidata=..., spec_canonica=...,
                      codigo_impl="def calcular(inputs): ...", fuente_tests={...})
    print(r)                        # includes the skill's final grade
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import skill_lib  # noqa: E402
import generate_domain_candidate as GDC  # noqa: E402


def propose_candidate(m, request, spec=None):
    """Step 1: the LLM (external) drafts the candidate spec and registers it UNVERIFIED.

    If `spec` is provided (e.g. by a test stub without network), it uses it; otherwise it calls the
    LLM (use_llm=True). Returns (did, version, spec). It is NOT canonical (autor=modelo)."""
    if spec is None:
        spec = GDC.generate_candidate_spec(request, use_llm=True)
    did, v = GDC.register_candidate(m, spec)
    return did, v, spec


import functools as _api_compat_functools

_LEGACY_API_KEYWORDS = {'spec_canonica': 'canonical_spec', 'spec_candidata': 'candidate_spec'}


def _accept_legacy_api_keywords(function):
    """Accept historical keyword names without changing serialized fields."""
    @_api_compat_functools.wraps(function)
    def wrapper(*args, **kwargs):
        for old, new in _LEGACY_API_KEYWORDS.items():
            if old in kwargs:
                if new in kwargs:
                    raise TypeError(f"{function.__name__} received both {old} and {new}")
                kwargs[new] = kwargs.pop(old)
        return function(*args, **kwargs)
    return wrapper


@_accept_legacy_api_keywords
def ratify_and_evaluate(m, did, canonical_spec, implementation_code, test_source=None):
    """Steps 2-5: human ratifies spec, impl is proposed, evaluated, activated.

    - `spec_canonica`: dict with `tests_dorados` (with optional `fuente` in each test to give
      canonical grade) and `outputs` with tolerance.
    - `codigo_impl`: self-contained Python code (defines `calcular(inputs)`).
    - `fuente_tests`: dict {fuente_id: (tipo, ref)} to register independent oracles that
       the golden tests cite as `fuente`. Without this, the ok stays 'conforme' (not 'canonical').

    Returns a dict with each step and the skill's final grade.
    """
    out = {"did": did, "pasos": {}}

    # Step 2: human ratifies the spec ('ingeniero' source is MANDATORY; 'modelo' fails)
    v_spec = skill_lib.register_spec(m, did, canonical_spec, source="ingeniero")
    out["pasos"]["spec_canonica"] = {"version": v_spec}

    # Step 3 (optional but recommended): register independent sources/oracles
    sources_registradas = {}
    for fid, (kind, ref) in (test_source or {}).items():
        v_source = skill_lib.register_source(m, fid, kind, ref)
        sources_registradas[fid] = v_source
    out["pasos"]["fuentes"] = sources_registradas

    # Step 4: propose the impl (code) — ALWAYS unverified
    v_impl, h = skill_lib.propose_impl(m, did, implementation_code)
    out["pasos"]["impl"] = {"version": v_impl, "impl_hash": h}

    # Step 5: evaluate (runs golden tests) -> ok:<hash>
    res = skill_lib.evaluate(m, did, v_impl)
    out["pasos"]["evaluar"] = res

    if res.get("ok_version") is None:
        # the impl did not pass the tests: it is not activated
        out["grado"] = "desconocido"
        out["activo"] = False
        return out

    # Step 6: activate (pointer to the executable impl)
    skill_lib.activate(m, did, h)
    out["pasos"]["activo"] = {"impl_hash": h}

    # Computed grade of the skill (from the ok's lineage)
    out["grado"] = skill_lib.skill_grade(m, did, h)
    out["activo"] = True
    out["impl_hash"] = h
    return out


@_accept_legacy_api_keywords
def create_domain(m=None, request="", candidate_spec=None, canonical_spec=None,
                 implementation_code="", test_source=None):
    """Generic end-to-end flow: candidate -> human -> impl -> evaluate -> active.

    Does NOT know of any concrete domain: it receives everything as a parameter. The deterministic
    calculation (impl) and the canonical spec (golden tests) are provided by the caller. The only
    concrete example candidate lives in tests, not here.

    Returns a dict with each step and the skill's final grade.
    """
    if m is None:
        m = HCMAMemorySQLite(":memory:")

    did, v, spec = propose_candidate(m, request, spec=candidate_spec)
    result = {"did": did, "candidata_version": v, "candidata": spec}

    if canonical_spec is None:
        canonical_spec = {"nombre": spec["nombre"], "outputs": [], "tests_dorados": []}
    result.update(ratify_and_evaluate(m, did, canonical_spec, implementation_code, test_source))
    return result


# Historical function names remain available.
proponer_candidata = propose_candidate
legacy_proponer_candidata = proponer_candidata
ratificar_y_evaluate = ratify_and_evaluate
legacy_ratificar_y_evaluate = ratificar_y_evaluate
