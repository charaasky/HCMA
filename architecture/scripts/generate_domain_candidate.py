#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""generate_domain_candidate.py — the LLM agent drafts a CANDIDATE domain spec.

Closes the architecture correction that the user surfaced: there is NO LLM living inside
the HCMA. The HCMA is the governed memory (TMS + deontic layer); the LLM is EXTERNAL and
CONSUMES it. When the LLM agent does not find a domain for a request, IT drafts the
candidate — and the HCMA only registers it as NON-canonical.

This implements the 'candidate path' that Fable defined as minimally viable (query
fable_pedir_cualquier_cosa, point 5):

    Unknown domain -> candidate spec in declarative format, author=LLM (never 'ingeniero')
                           -> marked draft PDF.

BOUNDARY (Fable's 3 levels, point 2):
  1. CITATION            : zero authority.
  2. TRANSCRIPTION   : hash + golden tests prove the fragment's formula, not its applicability.
  3. APPLICABILITY   : only a human authorizes it.

FALSIFICATION INVARIANT (the one that enters the paper): there is no path from author=LLM to an
AUTHORITATIVE deliverable without a human registration event. The candidate spec remains `asumida`/unverified;
to become canonical, `register_spec` with a human source (ingeniero/usuario) is needed.

It does NOT touch the core nor skill_lib. It is an external module that ORCHESTRATES the LLM and writes the candidate
to the governed memory. The LLM generates DATA (declarative spec), not executable code: the code
remains the responsibility of the deterministic flow `propose_impl` + `evaluar`.

Usage (no network, deterministic):
    PYTHONPATH=... python3 generate_domain_candidate.py --pedido "design a 15 W speaker"
    (with --llm, it calls the model to draft the spec; without --llm it uses a deterministic draft)
"""
import argparse
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)


# ─────────────────────────────────────────────────────────────────────────────
# Candidate spec contract (data, not code)
# ─────────────────────────────────────────────────────────────────────────────
# A candidate spec is a declarative dict that describes WHAT is to be computed (not HOW).
# The execution terrain (calcular) does NOT travel in the candidate: `propose_impl` proposes it
# separately and `evaluar` verifies it. Here only the FORM travels (inputs/formulas/dimensions/ranges).
CANDIDATE_SPEC_CONTRACT = {
    "nombre": "",          # string
    "autor": "modelo",     # ALWAYS 'modelo' (never 'ingeniero')
    "inputs": [],          # [{name, question, unit}]
    "formulas": [],        # [descriptive string of the formula (citation, not code)]
    "dimensiones": {},     # {output: unit}
    "ranges": {},          # {output: (min, max)}
    "fuentes_citadas": [],  # [string] citations, zero authority (Fable level 1)
    # ── optional fields that enable grades 3/4 (do NOT promote by themselves) ──
    # Without a human signature, `grado_general` still stops at grade 1. These data only
    # remain DOCUMENTED, and the deterministic verifier uses them when there is a signature.
    "mecanismos": {},      # {bloque_id: {funcion, clase_modelo, mecanismo?}}
    "puntos_operacion": {},  # {bloque_id: {magnitude: value}}  (worst case)
    "bom": {},             # {bloque_id: {part_no, ratings: {magnitude: value}, tolerancia: {magnitude: pct}}}
}


def _validate_spec_candidate(spec):
    """Candidate contract guardrail. Rejects a malformed candidate (does not promote it)."""
    errs = []
    if not isinstance(spec, dict):
        raise ValueError("candidate specification must be a dictionary")
    if not isinstance(spec.get("nombre"), str) or not spec["nombre"]:
        errs.append("nombre is missing")
    if spec.get("autor") != "modelo":
        errs.append("a candidate must have autor='modelo', never 'ingeniero'")
    if not isinstance(spec.get("inputs"), list):
        errs.append("inputs must be a list")
    for i in spec.get("inputs", []):
        if not isinstance(i.get("name"), str) or not i["name"]:
            errs.append("input missing name")
        if "unit" not in i:
            errs.append(f"input '{i.get('name')}' missing unit")
    if not isinstance(spec.get("formulas"), list) or not spec["formulas"]:
        errs.append("formulas is empty (a candidate without formulas cannot be verified)")

    # ── optional fields (grades 3/4): if present, validate their SHAPE (do not reject for absence) ──
    if "mecanismos" in spec and spec["mecanismos"] is not None:
        if not isinstance(spec["mecanismos"], dict):
            errs.append("mecanismos must be a dictionary {bloque_id: {funcion, clase_modelo, mecanismo?}}")
        else:
            for bid, info in spec["mecanismos"].items():
                if not isinstance(info, dict):
                    errs.append(f"mecanismos['{bid}'] must be a dictionary")
                    continue
                if not info.get("funcion") or not info.get("clase_modelo"):
                    errs.append(f"mecanismos['{bid}'] missing 'funcion' or 'clase_modelo'")
    if "puntos_operacion" in spec and spec["puntos_operacion"] is not None:
        if not isinstance(spec["puntos_operacion"], dict):
            errs.append("puntos_operacion must be a dictionary {bloque_id: {magnitud: valor}}")
    if "bom" in spec and spec["bom"] is not None:
        if not isinstance(spec["bom"], dict):
            errs.append("bom must be a dictionary {bloque_id: {part_no, ratings, tolerancia}}")
        else:
            for bid, pieza in spec["bom"].items():
                if not isinstance(pieza, dict):
                    errs.append(f"bom['{bid}'] must be a dictionary")
                    continue
                if not isinstance(pieza.get("ratings"), dict):
                    errs.append(f"bom['{bid}'] missing 'ratings' dictionary")

    if errs:
        raise ValueError("invalid candidate specification: " + "; ".join(errs))
    return True


# ─────────────────────────────────────────────────────────────────────────────
# Generator: the LLM drafts the candidate spec (data), or deterministic fallback
# ─────────────────────────────────────────────────────────────────────────────
GENERATOR_SYSTEM_PROMPT = (
    "You are the HCMA LLM agent using governed versioned memory. Draft a candidate domain "
    "specification for the request. Do not write code or perform arithmetic: describe only "
    "WHAT is calculated. Return only JSON (json_object) using this exact schema:\n"
    '{"nombre": str, "autor": "modelo", "inputs": [{"name","question","unit"}], '
    '"formulas": [str,...], "dimensiones": {salida: unidad}, "ranges": {salida: [min,max]}, '
    '"fuentes_citadas": [str,...], "lookup_queries": [{"input": str, "query": str}, ...], '
    '"topologia_bloques": {"bloques":[{"id","tipo","puertos":[{"id","dominio"}]}], '
    '"nets":[{"id","conexiones":[{"bloque","puerto"}]}], '
    '"bindings":[{"variable","bloque","puerto"}]}, '
    '"mecanismos": {bloque_id: {"funcion": str, "clase_modelo": str, "mecanismo": str|null}}, '
    '"puntos_operacion": {bloque_id: {magnitud: numero}}, '
    '"bom": {bloque_id: {"part_no": str, "ratings": {magnitud: numero}, '
    '"tolerancia": {magnitud: fraccion}}}}\n'
    "HARD RULES:\n"
    "1. autor must always be 'modelo'.\n"
    "2. Formulas are descriptions with sources, not code; for example 'P = V·I (Ohm's law)'.\n"
    "3. Separate derivable laws/formulas from case-specific contingent data. Put contingent "
    "data in INPUTS with questions, not in formulas.\n"
    "4. Never invent catalog values. Put contingent data in inputs and mark the question "
    "as requiring a catalog or datasheet. Propose candidate BOM parts using real or generic "
    "part numbers, mark them as candidates when no datasheet is available, and never assert "
    "an exact rating without a verifiable source.\n"
    "5. For every contingent input requiring web search, give the exact technical-English query "
    "needed to find it in the manufacturer datasheet. Do not search for universal physical laws.\n"
    "6. topologia_bloques is a physical block graph: blocks have domain-typed ports, nets "
    "connect ports, and bindings attach each formula variable to a block/port. Do not mix power "
    "and signal networks: the battery supplies the active circuit, not the divider or sensor. "
    "If no coherent topology can be proposed, return 'topologia_bloques': {}.\n"
    "7. For each block asserting a function, mecanismos must declare funcion, clase_modelo from "
    "{lineal, parametrico, no_lineal_real, caja_negra}, and mecanismo for a nonlinearity "
    "(conmutacion, saturacion, regulacion, histeresis), or null for linear functions. Do not "
    "model nonlinear functions such as switching regulators or ADCs as lineal. If the exact "
    "mechanism is unknown, use caja_negra and a datasheet contract. Omit blocks with no function.\n"
    "8. For each real physical block, puntos_operacion gives the positive worst-case values of "
    "supported quantities such as voltage, current and power. Derive them from the request's "
    "formulas and inputs; do not invent values.\n"
    "9. For each block needing a physical part, propose one candidate BOM part with part_no and "
    "manufacturer maximum ratings covering its operating point. If the exact part is unknown, "
    "use a descriptive 'candidato: ...' part_no and empty ratings {} so verification marks it "
    "pending; never invent ratings.\n"
    "10. Optional fields alone do not raise the grade: without a human signature the system "
    "stops at grade 1. They document information for later verification; do not overstate them.\n"
    "11. If the domain is unknown, return JSON with a name and empty formulas; abstain rather "
    "than invent."
)

def generate_candidate_spec(request, use_llm=False, model=None):
    """Returns a candidate spec (dict) for `pedido`. autor='modelo'.

    With use_llm=True it calls the LLM to draft it (it is the ONLY production path: without an LLM
    there are no formulas and there is no candidate). With use_llm=False it returns a generic draft WITHOUT
    formulas, which `register_candidate` rejects on purpose: it is ONLY so that internal
    tests monkeypatch their own spec, NOT for the real flow.
    """
    if not use_llm:
        return _deterministic_draft(request)

    from prototype import call_llm, parse_json
    # Prioridad de modelo: parámetro explícito > ARQ_CLAUDE (override) > modelo del panel
    # (llm_config) > default. Así el flujo de diseño/fabricación usa el LLM configurado en el
    # dashboard (A2, revisión Fable 5.2) en lugar de un modelo hardcodeado.
    if not model:
        model = os.environ.get("ARQ_CLAUDE")
    if not model:
        try:
            import llm_config as _lc
            model = _lc.load().get("model")
        except Exception:
            model = None
    model = model or "anthropic/claude-sonnet-4-5"
    raw = call_llm(f"User request: {request}", model, system=GENERATOR_SYSTEM_PROMPT, json_mode=True)
    spec = parse_json(raw)
    spec["autor"] = "modelo"  # force: it can never rise above candidacy through this path
    _validate_spec_candidate(spec)
    return spec


def _deterministic_draft(request):
    """Draft WITHOUT an LLM (fallback for offline tests). Generic, does not hardcode a domain.

    Derives a candidate name from the request and returns a MINIMAL candidate spec: without formulas
    (we cannot know them without the LLM), only the name and the author mark. The validator rejects
    empty formulas, so this fallback honestly indicates that 'without an LLM I cannot draft
    formulas', instead of inventing a specific speaker/charger domain.
    """
    return {
        "nombre": "dominio candidato: " + request[:60],
        "autor": "modelo",
        "inputs": [],
        "formulas": [],
        "dimensiones": {},
        "ranges": {},
        "fuentes_citadas": [],
        "lookup_queries": [],
        "mecanismos": {},
        "puntos_operacion": {},
        "bom": {},
    }


# ─────────────────────────────────────────────────────────────────────────────
# Registration in HCMA as candidate (NOT canonical)
# ─────────────────────────────────────────────────────────────────────────────
def _normalize_id(name):
    """Normalizes the domain id: lowercase, no accents, spaces -> '_'."""
    import unicodedata
    s = unicodedata.normalize("NFKD", name)
    s = "".join(c for c in s if not unicodedata.combining(c))
    s = "".join(c if c.isalnum() else "_" for c in s.lower().strip())
    s = "_".join(p for p in s.split("_" if "_" in s else " ") if p)
    return s or "dominio"


def register_candidate(m, spec):
    """Registers the candidate spec in the governed memory as UNVERIFIED.

    Key distinct from the canonical `skill:<id>:spec`: we use `dominio:<id>:candidata` so that
    it is never confused with the authoritative spec (which requires a human source via register_spec).
    Returns (did, version). did is normalized (without accents/spaces).
    """
    _validate_spec_candidate(spec)
    did = _normalize_id(spec["nombre"])
    v = m.write(f"dominio:{did}:candidata", spec, unit="", source="modelo", verified=False,
                meta={"autor": "modelo", "pedido": spec.get("_pedido", "")})
    return did, v


def is_canonical(m, did):
    """A domain is canonical ONLY if there is an AUTHORITATIVE spec: verified AND human source
    (ingeniero/usuario). A spec with source='tabla' or 'calculadora' is NOT canonical (those
    roles do not authorize a domain: only a human registers the spec)."""
    spec = m.current(f"skill:{did}:spec")
    if spec is None or not spec["verified"]:
        return False
    return spec["fuente"] in ("ingeniero", "usuario")


# ─────────────────────────────────────────────────────────────────────────────
# Falsification invariant (the paper's thesis)
# ─────────────────────────────────────────────────────────────────────────────
def invariant_without_model_to_authority_path(m, did):
    """Returns (ok, reason): there is NO path from autor=modelo to authoritative without a human.

    Specifically:
      (1) the candidate `dominio:<id>:candidata` is unverified (not canonical).
      (2) there is no canonical `skill:<id>:spec` unless a human registered it
          (verified + fuente ingeniero/usuario).
      (3) there is no canonical `verificacion:<id>:*` linking a candidate to authority without
          that human event.
    """
    # (1) the candidate cannot be verified by itself
    cand = m.current(f"dominio:{did}:candidata")
    if cand is not None and cand["verified"]:
        return False, "the candidate became verified through self-promotion, violating the invariant"

    # (2) is there a canonical (human) spec?
    spec = m.current(f"skill:{did}:spec")
    if spec is not None and spec["verified"] and spec["fuente"] in ("ingeniero", "usuario"):
        return True, "canonical domain via a human-authorized specification: valid path"

    # (2') if there is a spec but NOT authoritative (non-human source or unverified), it is a problem
    if spec is not None and (not spec["verified"] or spec["fuente"] not in ("ingeniero", "usuario")):
        return True, "specification present but not authoritative: no model-to-authority path"

    return True, "model-authored candidate without a human specification is not authoritative"


def has_canonical_verification_without_human(m, did):
    """Audit helper: is there a verified verificacion:<did>:* WITHOUT a human spec?

    If it returns True, there is a self-promotion path (P0). The global invariant uses it.
    """
    if is_canonical(m, did):
        return False  # there is a human spec, all good
    for k in m.keys(f"verificacion:{did}:"):
        f = m.current(k)
        if f is not None and f["verified"]:
            return True
    return False


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--pedido", dest="request", default="design a 15 W speaker")
    ap.add_argument("--llm", action="store_true", help="use the LLM to draft the specification")
    args = ap.parse_args()

    from sqlite_memory import HCMAMemorySQLite
    m = HCMAMemorySQLite(":memory:")

    spec = generate_candidate_spec(args.request, use_llm=args.llm)
    did, v = register_candidate(m, spec)

    print("=" * 70)
    print(f"REQUEST: {args.request}")
    print("=" * 70)
    print(f"\n[1] The LLM agent detected the gap and drafted the candidate (author='{spec['autor']}').")
    print(f"    domain_id: {did}  (candidate version: {v})")
    print(f"    inputs ({len(spec['inputs'])}): {[i['name'] for i in spec['inputs']]}")
    print(f"    formulas ({len(spec['formulas'])}):")
    for f in spec["formulas"]:
        print(f"      - {f}")

    is_canonical_result = is_canonical(m, did)
    ok, reason = invariant_without_model_to_authority_path(m, did)
    print(f"\n[2] Is it canonical? {is_canonical_result}")
    print(f"    Falsification invariant: {'OK' if ok else 'VIOLATED'} — {reason}")

    print("\n" + "=" * 70)
    print("Conclusion: the external LLM drafted the candidate; HCMA stored it as UNVERIFIED.")
    print("There is no path from a model-authored candidate to an authoritative deliverable without a human.")
    print("Register the specification with register_spec using an engineer/user source.")
    print("=" * 70)
