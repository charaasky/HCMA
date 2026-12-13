#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""self_ratification.py — self-ratification cycle WITH retries (post-authorize).

Design validated by Fable 5.2 (`fable_autoratificacion`). Implements the state machine for
ratifying a domain CANDIDATE, separating the BOUNDARY (evidence, not "human vs
machine") and the central principle:

    self-ratification is safe ONLY for what is DEDUCIBLE (derivable by a non-LLM verifier
    from already-ratified premises); CONTINGENT DATA requires a PRE-REGISTERED source
    and, if there is none, the system STOPS AND ASKS (does not retry blindly).

This is the piece that closes the "it gives me loose formulas" bug in its epistemic dimension:
the system is AWARE of what it can self-certify and what it cannot, and it declares it.

UX FLOW (what the user requested):
  1. `I don't know this -> I'll create a new domain for you to compute it`
  2. it builds it, RATIFIES it (only what is deducible), and DELIVERS it with an epistemic label
     (the DRAFT is not shown: the epistemic state travels in every delivery).
  3. if the contingent datum has no source, it ASKS whether to retry N times / provide a source /
     provide the datum.

STATES (machine):
    DESCONOCIDO        -> the request has no domain or candidate yet.
    CANDIDATA          -> there is a candidate (autor=modelo), no frozen oracle.
    ORACULO_CONGELADO  -> the oracle (source) is hashed and frozen for the cycle.
    EN_VERIFICACION    -> the verifier is running (separate runner).
    MECHANICALLY_VERIFIED     -> passed the non-LLM verifier + deontic gate without self-approval.
    PROVISIONAL        -> delivered with 'provisional' label (missing contingent datum).
    BLOCKED_WITHOUT_ORACLE -> there is no registered source for a contingent datum: STOP.
    AGOTADA            -> the retries were exhausted without verifying.
    RATIFICADA_HUMANA  -> a higher and distinct state (not automatic): human signature of the global domain.

INVARIANTS:
  I0 frozen oracle: the oracle is hashed BEFORE attempt 1; the cycle only mutates the
     candidate. Mutating test/tolerance/source within the cycle => STOP and ask.
  I1 authorship: `autor` is immutable; ratifying NEVER rewrites the author. Verification is a
     separate record that points to the evidence.
  I2 separation of functions: forbidden to ratify if any evidence has as its root author
     the author of the candidate, except proof from the non-LLM verifier.
  I3 epistemic label: every delivery carries a label (verified/provisional/assumed).
  I4 trusted source: 'modelo' NEVER enters TRUSTED_SOURCES; what enters is the artifact.

It does not touch the core (sqlite_memory.py) or paper6_osf/. It is an external module over the
deontic layer (deontics.py) and the TMS memory.
"""
import os
import sys
import hashlib
import json

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import topology as T  # noqa: E402

# ─────────────────────────────────────────────────────────────────────────────
# States
# ─────────────────────────────────────────────────────────────────────────────
DESCONOCIDO = "desconocido"
CANDIDATA = "candidata"
ORACULO_CONGELADO = "oraculo_congelado"
UNDER_VERIFICATION = "en_verificacion"
MECHANICALLY_VERIFIED = "verificada_mec"
PROVISIONAL = "provisional"
BLOCKED_WITHOUT_ORACLE = "bloqueada_sin_oraculo"
AGOTADA = "agotada"
HUMAN_RATIFIED = "ratificada_humana"

ESTADOS = (DESCONOCIDO, CANDIDATA, ORACULO_CONGELADO, UNDER_VERIFICATION,
           MECHANICALLY_VERIFIED, PROVISIONAL, BLOCKED_WITHOUT_ORACLE, AGOTADA,
           HUMAN_RATIFIED)

# Assertion classes (deducible vs contingent boundary), default = contingent.
DEFINITIONAL_CLASS = "definicional"      # P = Φ/η, conversions: self-ratifies
EMPIRICAL_MODEL_CLASS = "empirico"       # thermal derating: only with source or declared validity
CONTINGENT_FACT_CLASS = "contingente"   # η (lm/W): only with registered source; otherwise, STOP
NORMATIVE_CLASS = "normativo"            # lux per standard: never automatic (source+version+jurisdiction)

CLASSES = (DEFINITIONAL_CLASS, EMPIRICAL_MODEL_CLASS, CONTINGENT_FACT_CLASS, NORMATIVE_CLASS)

TRUSTED_SOURCES = {"calculadora", "usuario", "ingeniero", "tabla"}
ORACULO_PREFIX = "fuente:"
REGISTRATION_PREFIX = "registro_fuentes:"


def _hash(obj):
    canon = json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(canon.encode()).hexdigest()


# ─────────────────────────────────────────────────────────────────────────────
# 1. classify_assertions  (default = contingent)
# ─────────────────────────────────────────────────────────────────────────────
def classify_assertions(candidate, m=None):
    """Returns {afirmacion_id: clase}, with CONTINGENT default.

    `candidata` carries its own assertions already annotated with a class when possible;
    EVERYTHING not annotated or not provable falls into contingent (Fable: 'the default is contingent',
    'if the LLM labels deducible it is self-proclamation again').

    P0-3 (fixed): a DEFINITIONAL class is only legitimate if it is DERIVABLE by a non-LLM verifier
    from premises ALREADY RATIFIED IN THE HCMA (`m`), NOT self-declared by the candidate.
    Also `de` must be NON-empty: a law without a premise is not derivable from anything.
    """
    out = {}
    assertions = candidate.get("afirmaciones", {})
    if not assertions:
        return out

    # ratified premises = those that are verified+authority+¬stale in the governed memory
    ratified_premises = _ratified_premises(m)
    for aid, a in assertions.items():
        if isinstance(a, dict):
            category = a.get("clase")
            derivable_by = a.get("derivable_por")
            de = a.get("de") or []
            # legitimate definitional: derivable_por IS a non-LLM verifier + non-empty premises
            # and all ratified in the HCMA
            if (category == DEFINITIONAL_CLASS and derivable_by is not None and len(de) > 0
                    and set(de).issubset(ratified_premises)):
                out[aid] = DEFINITIONAL_CLASS
                continue
            if category in (EMPIRICAL_MODEL_CLASS, NORMATIVE_CLASS) and a.get("fuente_requerida"):
                out[aid] = category
                continue
            if category == CONTINGENT_FACT_CLASS:
                out[aid] = CONTINGENT_FACT_CLASS
                continue
        out[aid] = CONTINGENT_FACT_CLASS  # default
    return out


def _ratified_premises(m):
    """Keys that are current verified+authority+¬stale in memory, or set() if there is no memory."""
    if m is None:
        return set()
    out = set()
    try:
        for k in m.keys(""):  # all current keys
            f = m.current(k)
            if f is not None and f["verified"] and f["authority"] and not f["stale"]:
                out.add(k)
    except Exception:
        pass
    return out


# ─────────────────────────────────────────────────────────────────────────────
# 2. resolver_oraculo  (only REGISTRO_FUENTES, neither model nor free-web)
# ─────────────────────────────────────────────────────────────────────────────
def resolve_oracle(m, afirmacion):
    """Looks up the source artifact ONLY in the pre-registered sources register.

    Returns the artifact (already with `fuente_id` and hash) or None. NEVER the value of the LLM's
    memory nor a transcript: an artifact retrieved by a non-LLM tool is required.
    """
    key = afirmacion.get("fuente_id") or afirmacion.get("name")
    if not key:
        return None
    # The sources register lives as `fuente:<id>` facts (canonical iff authority=True) or
    # as `registro_fuentes:<id>`. We look for the canonical source first.
    f = None
    for prefix in (ORACULO_PREFIX, REGISTRATION_PREFIX):
        cand = m.current(prefix + key)
        if cand is not None:
            f = cand
            break
    if f is None or not f["verified"]:
        return None
    value = f["value"]
    if isinstance(value, dict) and "valor" in value:
        # artifact already hashed; we return it as-is
        return value
    return {"fuente_id": key, "valor": value, "hash": _hash(value),
            "ref": f.get("meta", {}).get("ref", "")}


# ─────────────────────────────────────────────────────────────────────────────
# 3. freeze_oracle  (hash before attempt 1)
# ─────────────────────────────────────────────────────────────────────────────
def freeze_oracle(domain, artifacts, cases=None):
    """Hashes the set of source artifacts + cases and returns a frozen oracle.

    The id is deterministic over the content: ALWAYS the same hash for the same oracle.
    Mutating within the cycle is forbidden (I0). `casos` are the TRUTH cases (inputs+expected)
    that live in the oracle (governed memory, not in the candidate).
    """
    canonicos = {k: v for k, v in (artifacts or {}).items() if v is not None}
    cases = cases or []
    oracle = {"dominio": domain.get("nombre"), "artefactos": canonicos, "casos": cases,
              "oraculo_id": _hash({"dominio": domain.get("nombre"),
                                   "artefactos": canonicos, "casos": cases})}
    return oracle


# ─────────────────────────────────────────────────────────────────────────────
# 4. generar_candidata  (autor=modelo, without touching the oracle)
# ─────────────────────────────────────────────────────────────────────────────
def generate_candidate(domain, feedback_limitado=None):
    """Produces/updates the candidate with autor=modelo.

    In the deterministic test flow, the candidate is already generated by the domain; here we
    mark it with autor=modelo and absorb the limited feedback (pass/fail, without expected
    values) for the next iteration. The oracle is NOT touched (I0).
    """
    cand = dict(domain)
    cand["autor"] = cand.get("autor", "modelo")
    cand["feedback"] = feedback_limitado or {}
    # the draft is NOT shown: what travels is the epistemic state (I3)
    cand["_borrador_oculto"] = True
    return cand


# ─────────────────────────────────────────────────────────────────────────────
# 5. verificar  (runner separate from the generator)
# ─────────────────────────────────────────────────────────────────────────────
def verify(candidate, oracle, runner=None):
    """Runs the verifier in a runner SEPARATE from the generator.

    `runner(candidate, oracle)` must be a NON-LLM (deterministic/property) function that
    returns `(ok, evidencia)`. Here it validates:
      - the oracle did not change (I0): same oraculo_id.
      - the evidence does not have the candidate's author as its root author (I2). This separation
        of functions is NOT saved by a self-declared flag (`prueba_verificador_no_llm`):
        that was a CIRCULAR protection (the same evidence that said `autor_raiz=modelo`
        could say `no_llm=True` and bypass the gate). The 'non-LLM' authority is given by the
        IDENTITY of the runner (the default deterministic verifier), not an output field.
    Returns a Veredicto dict.
    """
    runner = runner or _verifier_default
    # I0: the frozen oracle cannot have mutated
    if runner_oracle_id(candidate) is not None:
        if runner_oracle_id(candidate) != oracle["oraculo_id"]:
            return {"veredicto": "bloqueado_sin_oraculo",
                    "motivo": "oracle mutated during the cycle (I0)", "evidencia": None}

    ok, evidence = runner(candidate, oracle)
    evidence = evidence or {}

    # I2: separation of functions — the evidence CANNOT have root author = candidate.
    # Armored falsification point (there was a bypass before): the `prueba_verificador_no_llm` flag
    # was self-declared by the same evidence and saved the escalation. Now the evidence
    # with autor_raíz == autor_candidata is ALWAYS blocked, with no flag exception.
    author_candidate = candidate.get("autor")
    if author_candidate is not None and _evidence_root_author_matches(evidence, author_candidate):
        return {"veredicto": "bloqueado_sin_oraculo",
                "motivo": ("ratification denied: evidence root author equals the "
                           "candidate author (I2, no bypass)"), "evidencia": evidence}

    if ok:
        return {"veredicto": "verificada_mec", "motivo": "", "evidencia": evidence}
    return {"veredicto": "fallo", "motivo": evidence.get("motivo", "verification failed"),
            "evidencia": evidence}


def runner_oracle_id(candidate):
    """Returns the frozen oraculo_id registered in the candidate, or None."""
    return candidate.get("_oraculo_id")


def _evidence_root_author_matches(evidence, author):
    """True if some evidence declares root author == author (unless it is non-LLM).

    Checks both the top-level evidence dict (where `autor_raiz` may come
    directly) and its nested values."""
    if isinstance(evidence, dict):
        if evidence.get("autor_raiz") == author:
            return True
        for v in evidence.values():
            if isinstance(v, dict) and v.get("autor_raiz") == author:
                return True
            if isinstance(v, (list, tuple)):
                for item in v:
                    if isinstance(item, dict) and item.get("autor_raiz") == author:
                        return True
    return False


def _verifier_default(candidate, oracle):
    """NON-LLM verifier that EXECUTES the candidate against the oracle's cases.

    Contract fixed after Fable review (anti-tautology, P0-2):
      - The candidate brings `fn` (deterministic callable, with no network/fs/memory access).
      - The oracle brings `casos`: list of {id, inputs, esperado, tolerancia}. The expected
        values live in the oracle (governed memory), NOT in the candidate.
      - The verifier calls `fn(inputs)` and compares against the oracle's `esperado`.

    It does NOT believe in `obtenido`/`esperado` self-declared by the candidate: that was the
    tautological P0. Nor does it believe in an `esperado_de` string: the provenance of the
    expected values is the fact of being in the oracle.
    """
    fn = candidate.get("fn")
    if not callable(fn):
        return False, {"motivo": "candidate has no callable 'fn': nothing to execute",
                       "prueba_verificador_no_llm": True}
    cases = oracle.get("casos") or []
    if not cases:
        return False, {"motivo": "oracle has no cases: no reference truth to compare",
                       "prueba_verificador_no_llm": True}

    import math as _math
    detail = []
    for c in cases:
        cid = c.get("id", "?")
        inputs = c.get("inputs", {})
        expected = c.get("esperado")
        tol = c.get("tolerancia", 1e-9)
        # close degenerate values (Fable P1)
        try:
            tval = float(tol)
        except (TypeError, ValueError):
            return False, {"motivo": f"case '{cid}': tolerance is not numeric",
                           "prueba_verificador_no_llm": True}
        if not _math.isfinite(tval) or tval < 0:
            return False, {"motivo": f"case '{cid}': tolerance is non-finite or negative",
                           "prueba_verificador_no_llm": True}
        if expected is None:
            return False, {"motivo": f"case '{cid}': oracle has no expected value",
                           "prueba_verificador_no_llm": True}
        try:
            obtained = fn(inputs)
        except Exception as e:
            detail.append(f"{cid}: exception {e!r}")
            return False, {"motivo": "cases failed: " + "; ".join(detail),
                           "prueba_verificador_no_llm": True}
        # compare by output (dict) or scalar
        if isinstance(expected, dict):
            for ok_name, want in expected.items():
                got = obtained.get(ok_name) if isinstance(obtained, dict) else None
                if not _compare_value(got, want, tval, _math):
                    detail.append(f"{cid}.{ok_name}: {got} vs {want}")
                    return False, {"motivo": "cases failed: " + "; ".join(detail),
                                   "prueba_verificador_no_llm": True}
        else:
            if not _compare_value(obtained, expected, tval, _math):
                detail.append(f"{cid}: {obtained} vs {expected}")
                return False, {"motivo": "cases failed: " + "; ".join(detail),
                               "prueba_verificador_no_llm": True}

    return True, {"motivo": "ok", "prueba_verificador_no_llm": True,
                  "n_casos": len(cases)}


def _compare_value(got, want, tol, math):
    """Compares got vs want with absolute tolerance, rejecting non-finite values."""
    try:
        g = float(got)
        w = float(want)
    except (TypeError, ValueError):
        return False
    if not math.isfinite(g) or not math.isfinite(w):
        return False
    return not (abs(g - w) > tol)


# ─────────────────────────────────────────────────────────────────────────────
# 6. ratify_mechanically  (writes verification record, does not touch author)
# ─────────────────────────────────────────────────────────────────────────────
def ratify_mechanically(m, candidate, verdict, oracle_id, source_refs=None):
    """Writes the `verificacion:<did>:<hash_candidata>` record ONLY if the verdict was
    'verificada_mec'. Anti-P0 gate (Fable: 'ratification without a verdict must reject').

    The fact ALWAYS stays unverified: a MECHANICAL ratification is not canonicity.
    Canonicity is given only by the human (register_spec). If there are governed sources that
    back the oracle, they are linked via `derived_from` (real key->version, never None).

    Returns (clave, version) or None if it rejects.
    """
    if not isinstance(verdict, dict) or verdict.get("veredicto") != MECHANICALLY_VERIFIED:
        return None  # rejects: it is not ratified without a real verification verdict
    name = candidate.get("nombre", "dominio")
    from generate_domain_candidate import _normalize_id as _nid
    did = _nid(name)
    hash_cand = _hash(candidate)
    # link ONLY real governed sources (key->version); never invent versions
    derived_from = {}
    for ref_key, ref_ver in (source_refs or {}).items():
        if ref_ver is not None:
            derived_from[ref_key] = ref_ver
    key = "verificacion:" + did + ":" + hash_cand
    v = m.write(key, {
        "veredicto": "verificada_mec",
        "evidencia": verdict.get("evidencia"),
        "oraculo_id": oracle_id,
        "autor_candidata": candidate.get("autor"),
    }, unit="", source="calculadora", verified=False, derived_from=derived_from)
    return key, v


# ─────────────────────────────────────────────────────────────────────────────
# 7. retry_cycle  (orchestrates attempts and cutoffs)
# ─────────────────────────────────────────────────────────────────────────────
def retry_cycle(m, domain, artifacts, n_max,
                     consent=None, runner=None, progress=None, cases=None):
    """Orchestrates the ratification cycle with retries and cutoffs.

    Returns a dict with the final state, the candidate, the epistemic label, and the cutoff
    reason. Stops and asks in the 4 Fable cases: contingent/normative datum without source,
    cycle needs to touch the oracle, N exhausted, or deducible cannot be proven.

    `consent` (callable)(reason) -> bool: authorizes retrying; if None,
    the cycle does not retry (safe stop). `progress` is a list of attempts.
    `cases` are the oracle's truth cases (inputs+expected), which live outside the
    candidate; if there are none, the verifier fails with 'oracle without cases' (no tautology).
    """
    progress = progress if progress is not None else []
    # 1. classify (reading the HCMA's ratified premises, not the candidate's)
    candidate = generate_candidate(domain)
    classes = classify_assertions(candidate, m=m)

    # 2. resolve the oracle for the classes that require it
    resolved_artifacts = dict(artifacts or {})
    # aid -> declared fuente_id map (to look up the correct artifact)
    assertions = candidate.get("afirmaciones", {})
    missing_source = []
    for aid, category in classes.items():
        if category in (CONTINGENT_FACT_CLASS, NORMATIVE_CLASS, EMPIRICAL_MODEL_CLASS):
            source_id = _source_id_for(assertions, aid)
            art = resolve_oracle(m, {"name": aid, "fuente_id": source_id})
            if art is None:
                missing_source.append(source_id or aid)
            else:
                resolved_artifacts[source_id or aid] = art

    # 3. if the oracle is missing for something non-deducible => BLOCKED (stop and ask)
    if missing_source:
        return _final(BLOCKED_WITHOUT_ORACLE, candidate,
                      "provisional",
                      f"missing preregistered source for: {', '.join(missing_source)}",
                      missing_source, progress)

    # 4. freeze the oracle (hash before attempt 1)
    oracle = freeze_oracle(domain, resolved_artifacts, cases=cases)
    candidate["_oraculo_id"] = oracle["oraculo_id"]

    # 5. retry loop (only mutates the candidate)
    n = 0
    while n < (n_max or 1):
        n += 1
        progress.append({"intento": n,
                         "oraculo_id": oracle["oraculo_id"]})
        verdict = verify(candidate, oracle, runner=runner)
        progress[-1]["veredicto"] = verdict["veredicto"]
        if verdict["veredicto"] == "verificada_mec":
            ratify_mechanically(m, candidate, verdict,
                                    oracle["oraculo_id"])
            return _final(MECHANICALLY_VERIFIED, candidate, "verificado",
                          "verified against frozen oracle", [], progress,
                          verdict["evidencia"])
        # failure/self-approval: early cutoff if the same failure repeats
        reason = verdict.get("motivo")
        if len(progress) >= 2 and progress[-2].get("motivo") == reason and n > 1:
            break
        progress[-1]["motivo"] = reason
        # do we retry? requires consent (safe stop if none)
        if not _requests_retry(consent, reason):
            break

    # determine cutoff
    last = progress[-1] if progress else {}
    if last.get("veredicto") in ("fallo", "bloqueado_sin_oraculo") and n >= (n_max or 1):
        return _final(AGOTADA, candidate, "provisional",
                      "retries exhausted without verification", [], progress)
    if missing_source:
        return _final(BLOCKED_WITHOUT_ORACLE, candidate, "provisional",
                      "missing preregistered source (stop and ask)", missing_source, progress)
    return _final(AGOTADA, candidate, "provisional",
                  f"early cutoff on attempt {n}", [], progress)


def _requests_retry(consent, reason):
    if consent is None:
        return False
    try:
        return bool(consent(reason))
    except Exception:
        return False


def _source_id_for(assertions, aid):
    """Returns the declared fuente_id of an assertion, or the aid itself."""
    a = (assertions or {}).get(aid)
    if isinstance(a, dict) and a.get("fuente_id"):
        return a["fuente_id"]
    return aid


def _final(current_state, candidate, label, reason, missing, progress, evidence=None):
    return {"estado": current_state, "candidata": candidate, "etiqueta_epistemica": label,
            "motivo": reason, "faltan_fuente": missing, "progreso": progress,
            "evidencia": evidence}


# ─────────────────────────────────────────────────────────────────────────────
# 8. deliver  (with mandatory epistemic label)
# ─────────────────────────────────────────────────────────────────────────────
def deliver(ratification_result):
    """Returns the deliverable to the user, ALWAYS with an epistemic label (I3)."""
    cand = ratification_result.get("candidata", {})
    state = ratification_result["estado"]
    # the draft is NOT shown, but the epistemic state travels
    deliverable = {k: v for k, v in cand.items() if not k.startswith("_")}
    label = ratification_result.get("etiqueta_epistemica", "provisional")
    label_values = {
        MECHANICALLY_VERIFIED: "verified against frozen oracle (mechanical)",
        PROVISIONAL: "provisional (source or data pending)",
        BLOCKED_WITHOUT_ORACLE: "blocked: missing preregistered source",
        AGOTADA: "exhausted: retries without verification",
        HUMAN_RATIFIED: "verified by a human",
    }
    text = label_values.get(state, label)
    topo = deliverable.pop("topologia", None)
    if ratification_result.get("faltan_fuente"):
        deliverable["falta_fuente"] = ratification_result["faltan_fuente"]
    return {
        "entregable": deliverable,
        "etiqueta_epistemica": text,
        "estado": state,
        "grado_topologico": topo or T.ASUMIDA,
    }


# ─────────────────────────────────────────────────────────────────────────────
# 9. escalate  (takes the question to the human)
# ─────────────────────────────────────────────────────────────────────────────
def escalate(reason, specific_question):
    """Registers an escalation to the human. Never self-resolves."""
    return {"tipo": "escalacion", "motivo": reason, "pregunta": specific_question,
            "resuelta_por": None}


# ─────────────────────────────────────────────────────────────────────────────
# 10. invalidate_by_oracle  (retracts everything that depended on the fallen oracle)
# ─────────────────────────────────────────────────────────────────────────────
def invalidate_by_oracle(m, oracle_id):
    """If the source falls, the TMS retracts everything that depended on it.

    Iterates the `verificacion:*` facts and those deriving from the fallen `fuente:*`; the TMS already
    propagates transitive invalidation via `_invalidate_descendants`. Here we return which
    verifications lost support for auditing.
    """
    caidos = []
    for k in m.keys("verificacion:"):
        f = m.current(k)
        if f is None:
            continue
        df = f.get("derived_from") or {}
        # if it depends on an artifact of the fallen oracle, we mark it
        for dk in df:
            if dk.startswith((ORACULO_PREFIX, REGISTRATION_PREFIX)):
                # invalidate the source if it is the oracle's
                src = m.current(dk)
                if src is not None and _hash(src["value"]) == oracle_id:
                    caidos.append(k)
    return caidos


__all__ = [
    "DESCONOCIDO", "CANDIDATA", "ORACULO_CONGELADO", 'UNDER_VERIFICATION',
    'MECHANICALLY_VERIFIED', "PROVISIONAL", 'BLOCKED_WITHOUT_ORACLE', "AGOTADA",
    'HUMAN_RATIFIED', "ESTADOS", 'CLASSES',
    'DEFINITIONAL_CLASS', 'EMPIRICAL_MODEL_CLASS', 'CONTINGENT_FACT_CLASS', 'NORMATIVE_CLASS',
    "classify_assertions", "resolve_oracle", "freeze_oracle",
    "generate_candidate", "verify", "ratify_mechanically",
    "retry_cycle", "deliver", "escalate", "invalidate_by_oracle",
    "TRUSTED_SOURCES",
]


# Historical function names remain available.
_pide_reintento = _requests_retry
_legacy_pide_reintento = _pide_reintento
