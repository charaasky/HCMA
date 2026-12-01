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
MODEL_COMPLETO = "no_lineal_real" # measured material curve; quantitative verification

# Deliverable grades (increasing order)
_FORMULA_SUELTA = "formula_suelta"
_DERIVED_UNDER_ASSUMPTION = "derivado_bajo_supuesto"
_CONECTADO = "conectado"
_FUNCIONAL = "funcional"
_REALIZABLE = "realizable"
_FABRICABLE = "fabricable"

_ORDER_TOPOLOGY = {AUSENTE: 0, ASUMIDA: 1, DECLARADA: 2}
_ORDEN_MODEL = {
    MODEL_NO_DECLARADO: 0,
    MODEL_LINEAL: 1,
    MODEL_PARAMETRICO: 2,
    MODEL_COMPLETO: 3,
}
_ORDEN_GRADO = {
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
        grado = _FORMULA_SUELTA
        faltantes.append("topología de conexiones no declarada (fórmulas sueltas)")
    elif min_status == ASUMIDA:
        grado = _DERIVED_UNDER_ASSUMPTION
        faltantes.append("topología solo asumida (propuesta, no ratificada por humano)")
    else:
        grado = _CONECTADO

    return grado, faltantes


def afirmacion_permitida(deliverable_grade, clase_pedida):
    """Deontic gate: is it lawful to assert `clase_pedida` given the real `deliverable_grade`?

    A class STRONGER than the real grade can never be asserted. Returns (permitido, motivo).
    """
    if clase_pedida not in _ORDEN_GRADO:
        return False, f"clase no reconocida: {clase_pedida}"
    if _ORDEN_GRADO[clase_pedida] <= _ORDEN_GRADO[deliverable_grade]:
        return True, ""
    return False, (f"no se puede afirmar '{clase_pedida}': el grado real es "
                   f"'{deliverable_grade}'")


def degradar_afirmacion(deliverable_grade, clase_pedida, faltantes):
    """Returns the DEGRADED (honest) assertion from the real grade and the requested one.

    If the grade is lower than the requested class, it degrades to the real class and lists what is missing.
    """
    permitido, _ = afirmacion_permitida(deliverable_grade, clase_pedida)
    if permitido:
        return {"afirmacion": clase_pedida, "degradada": False, "faltantes": []}
    # degrade to the real class (the strongest allowed by the grade)
    clases_ordenadas = sorted(_ORDEN_GRADO, key=lambda c: _ORDEN_GRADO[c])
    real_idx = _ORDEN_GRADO[deliverable_grade]
    clase_real = clases_ordenadas[real_idx]
    return {"afirmacion": clase_real, "degradada": True, "faltantes": faltantes}


# ── convenience ───────────────────────────────────────────────────────────────
CLASE_LISTO_PARA_FABRICAR = _FABRICABLE
CLASE_DIMENSIONAMIENTO = _FORMULA_SUELTA
CLASE_FUNCIONAL = _FUNCIONAL


# ── step 2: mechanism coverage (grade inflated by model class) ─────────
def cobertura_modelo(clase_modelo, mecanismo_requerido):
    """Does the `clase_modelo` cover the `mecanismo_requerido`?

    Fable (debilidades_camino4 D2 generalized): a device whose function lives in a
    NON-LINEARITY (saturation/buckling/switching/hysteresis) is NOT covered by a LINEAR
    model. Asserting the function outside coverage is the inflated-grade P0.

    `mecanismo_requerido` ∈ {LINEAL, NO_LINEAL}. Returns (cubre, motivo).
    """
    if mecanismo_requerido == "lineal":
        # any non-degenerate model covers a linear mechanism (minimum linear)
        return clase_modelo != MODEL_NO_DECLARADO, (
            "modelo no declarado" if clase_modelo == MODEL_NO_DECLARADO else "")
    if mecanismo_requerido in ("no_lineal", "saturacion", "regulacion"):
        cubre = clase_modelo in (MODEL_PARAMETRICO, MODEL_COMPLETO)
        reason = "" if cubre else (
            f"mecanismo no-lineal ({mecanismo_requerido}) NO cubierto por modelo {clase_modelo}"
        )
        return cubre, reason
    raise ValueError(f"mecanismo_requerido no reconocido: {mecanismo_requerido}")


def grade_funcional(clase_modelo, mecanismo_requerido):
    """REAL functional grade given the model class and the mechanism one intends to assert.

    - If the mechanism is non-linear and the model is linear => no coverage => abstain
      (the function cannot be asserted). Returns the honest rung.
    """
    cubre, reason = cobertura_modelo(clase_modelo, mecanismo_requerido)
    if not cubre:
        return _CONECTADO, reason  # conectado, but the FUNCTION is not covered
    if clase_modelo == MODEL_COMPLETO:
        return _FUNCIONAL, ""
    if clase_modelo == MODEL_PARAMETRICO:
        return _FUNCIONAL, "funcional con modelo PARAMÉTRICO (grado topeado; sin medición)"
    return _DERIVED_UNDER_ASSUMPTION, ""


def negarse_a_promover(funcion_afirmada, mecanismo, clase_modelo):
    """The gate that REFUSES to promote a function when the model does not cover it.

    Fable: 'that refusal is your best demonstration'. Returns a dict with the decision.
    """
    cubre, reason = cobertura_modelo(clase_modelo, mecanismo)
    if cubre:
        grado, detail = grade_funcional(clase_modelo, mecanismo)
        return {"promueve": True, "grado": grado, "motivo": detail}
    return {"promueve": False, "grado": _CONECTADO,
            "motivo": (f"NO se puede afirmar '{funcion_afirmada}': {reason}")}
