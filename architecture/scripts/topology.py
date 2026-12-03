#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""topology.py — physical topology awareness + honesty gate (structural abstention).

Closes the P0 that the user uncovered: HCMA derives magnitudes with lineage (provenance) but does NOT
model the PHYSICAL TOPOLOGY (how components connect). A bag of numbers is not a
manufacturable object. This module introduces the TOPOLOGY boundary, analogous to the `no_calculable`
of magnitudes, and the deontic GATE that degrades the assertion when it is missing.

Fable 5.2 model (fable_caminos_topologia + fable_topologia_fisica):
  - Topology is an IMPLICIT ASSUMPTION of every derivation (not a premise; ATMS).
  - State `valido_bajo.topologia` ∈ {ausente, asumida, declarada} (Falkenhainer&Forbus).
  - Propagation by MINIMUM: the grade of a value is min(inputs, topological assumption).
  - Minimum authority: a topology proposed by the model stays `asumida` and NEVER rises;
    only the human ratifies it (`declarada`).
  - Exit gate: forbidden to emit "ready to manufacture" if any value has topology
    != `declarada`; emit the real grade and the list of missing premises.

This is step 1 of the plan (cheap, "stop lying today"), without net schema, verifier
nor generator.

STATES (increasing order of strength):
  AUSENTE  → the derivation does not record a topological assumption (what happens today).
  ASUMIDA  → there is a topology, but proposed by the model/LLM, not ratified.
  DECLARADA → topology ratified by a human (authority).

DELIVERABLE GRADE (increasing order):
  FORMULA_SUELTA  → only magnitudes, without topology (not manufacturable).
  DERIVADO_BAJO_SUPUESTO → magnitudes under assumed topology.
  CONECTADO       → declared topology, verified connections.
  FABRICABLE      → conectado + realized (every component to a part).
"""

# Topology states
AUSENTE = "ausente"
ASUMIDA = "asumida"
DECLARADA = "declarada"

# Mechanism COVERAGE states (the model class, second assumption that caps the grade).
# Fable (debilidades_camino4): a LINEAR model does not cover a non-linear function (saturation,
# buckling, switching). Asserting the function outside coverage => 'not applicable', never 'passes'.
MODEL_NO_DECLARADO = "modelo_no_declarado"
MODEL_LINEAL = "lineal"           # only covers linear behavior; does NOT cover saturation/regulation
MODEL_PARAMETRICO = "parametrico"  # generic B-H curve; covers the MECHANISM with capped grade
MODEL_COMPLETE = "no_lineal_real" # measured material curve; quantitative verification

# Deliverable grades (increasing order)
_FORMULA_SUELTA = "formula_suelta"
_DERIVED_UNDER_ASSUMPTION = "derivado_bajo_supuesto"
_CONECTADO = "conectado"
_FUNCIONAL = "funcional"
_REALIZABLE = "realizable"
_FABRICABLE = "fabricable"

_ORDER_TOPOLOGY = {AUSENTE: 0, ASUMIDA: 1, DECLARADA: 2}
_ORDER_MODEL = {
    MODEL_NO_DECLARADO: 0,
    MODEL_LINEAL: 1,
    MODEL_PARAMETRICO: 2,
    MODEL_COMPLETE: 3,
}
_GRADE_ORDER = {
    _FORMULA_SUELTA: 0,
    _DERIVED_UNDER_ASSUMPTION: 1,
    _CONECTADO: 2,
    _FUNCIONAL: 3,
    _REALIZABLE: 4,
    _FABRICABLE: 5,
}


def deliverable_grade(topology_states):
    """Computes the REAL grade of a deliverable from the topology states of its values.

    Receives an iterable of states (ausente/asumida/declarada). Returns the grade degraded
    by the minimum (the weakest topology rules) plus the list of missing premises.
    """
    estados = list(topology_states)
    if not estados:
        return _FORMULA_SUELTA, ["no hay magnitudes"]
    # minimum topology state present
    min_status = min(estados, key=lambda e: _ORDER_TOPOLOGY[e])
    faltantes = []

    if min_status == AUSENTE:
        grade = _FORMULA_SUELTA
        faltantes.append("topología de conexiones no declarada (fórmulas sueltas)")
    elif min_status == ASUMIDA:
        grade = _DERIVED_UNDER_ASSUMPTION
        faltantes.append("topología solo asumida (propuesta, no ratificada por humano)")
    else:
        grade = _CONECTADO

    return grade, faltantes


def allowed_claim(deliverable_grade, requested_class):
    """Deontic gate: is it lawful to assert `clase_pedida` given the real `deliverable_grade`?

    A class STRONGER than the real grade can never be asserted. Returns (permitido, motivo).
    """
    if requested_class not in _GRADE_ORDER:
        return False, f"clase no reconocida: {requested_class}"
    if _GRADE_ORDER[requested_class] <= _GRADE_ORDER[deliverable_grade]:
        return True, ""
    return False, (f"no se puede afirmar '{requested_class}': el grado real es "
                   f"'{deliverable_grade}'")


def degradar_afirmacion(deliverable_grade, requested_class, faltantes):
    """Returns the DEGRADED (honest) assertion from the real grade and the requested one.

    If the grade is lower than the requested class, it degrades to the real class and lists what is missing.
    """
    allowed, _ = allowed_claim(deliverable_grade, requested_class)
    if allowed:
        return {"afirmacion": requested_class, "degradada": False, "faltantes": []}
    # degrade to the real class (the strongest allowed by the grade)
    ordered_classes = sorted(_GRADE_ORDER, key=lambda c: _GRADE_ORDER[c])
    real_idx = _GRADE_ORDER[deliverable_grade]
    class_real = ordered_classes[real_idx]
    return {"afirmacion": class_real, "degradada": True, "faltantes": faltantes}


# ── convenience ───────────────────────────────────────────────────────────────
CLASS_READY_FOR_MANUFACTURE = _FABRICABLE
CLASS_SIZING = _FORMULA_SUELTA
CLASS_FUNCTIONAL = _FUNCIONAL


# ── step 2: mechanism coverage (grade inflated by model class) ─────────
def model_coverage(model_class, required_mechanism):
    """Does the `clase_modelo` cover the `mecanismo_requerido`?

    Fable (debilidades_camino4 D2 generalized): a device whose function lives in a
    NON-LINEARITY (saturation/buckling/switching/hysteresis) is NOT covered by a LINEAR
    model. Asserting the function outside coverage is the inflated-grade P0.

    `mecanismo_requerido` ∈ {LINEAL, NO_LINEAL}. Returns (cubre, motivo).
    """
    if required_mechanism == "lineal":
        # any non-degenerate model covers a linear mechanism (minimum linear)
        return model_class != MODEL_NO_DECLARADO, (
            "modelo no declarado" if model_class == MODEL_NO_DECLARADO else "")
    if required_mechanism in ("no_lineal", "saturacion", "regulacion"):
        cubre = model_class in (MODEL_PARAMETRICO, MODEL_COMPLETE)
        reason = "" if cubre else (
            f"mecanismo no-lineal ({required_mechanism}) NO cubierto por modelo {model_class}"
        )
        return cubre, reason
    raise ValueError(f"mecanismo_requerido no reconocido: {required_mechanism}")


def grade_funcional(model_class, required_mechanism):
    """REAL functional grade given the model class and the mechanism one intends to assert.

    - If the mechanism is non-linear and the model is linear => no coverage => abstain
      (the function cannot be asserted). Returns the honest rung.
    """
    cubre, reason = model_coverage(model_class, required_mechanism)
    if not cubre:
        return _CONECTADO, reason  # conectado, but the FUNCTION is not covered
    if model_class == MODEL_COMPLETE:
        return _FUNCIONAL, ""
    if model_class == MODEL_PARAMETRICO:
        return _FUNCIONAL, "funcional con modelo PARAMÉTRICO (grado topeado; sin medición)"
    return _DERIVED_UNDER_ASSUMPTION, ""


def negarse_a_promover(claimed_function, mecanismo, model_class):
    """The gate that REFUSES to promote a function when the model does not cover it.

    Fable: 'that refusal is your best demonstration'. Returns a dict with the decision.
    """
    cubre, reason = model_coverage(model_class, mecanismo)
    if cubre:
        grade, detail = grade_funcional(model_class, mecanismo)
        return {"promueve": True, "grado": grade, "motivo": detail}
    return {"promueve": False, "grado": _CONECTADO,
            "motivo": (f"NO se puede afirmar '{claimed_function}': {reason}")}
