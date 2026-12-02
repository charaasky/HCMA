#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""deliverable.py — DELIVERABLE factory with combined degree (topology + provenance).

Fable 5.2 design (fable_recurrencia_hardcode). Fixes the P0 of "unsealed egress":

  BEFORE: any script could call the PDF library with a raw dict of numbers, without
  going through the topology gate or the lineage. Result: a PDF of "loose formulas" that
  looked like a deliverable.

  NOW: `generate_pdf` ONLY accepts an `Deliverable` (object sealed by the factory). The degree
  final is the MINIMUM between topology and provenance. A number is only printed if it has `node_id`
  (the version of the fact in the HCMA that backs it). No `node_id`, no printing.

Lists the degrees in increasing order, coherent with topology._GRADE_ORDER:
  formula_suelta (0) < derivado_bajo_supuesto (1) < conectado (2) < funcional (3)
  < realizable (4) < fabricable (5)

The factory `create_deliverable` is the ONLY one that can build a valid `Deliverable` (it uses a
private seal). `generate_pdf(entregable, salida)` rejects with TypeError anything that is not
an `Deliverable`.
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import topology as T  # noqa: E402
from general_grade import GRADE_ORDER  # noqa: E402  (single canonical order)

# The degree order is no longer duplicated here: it is GRADE_ORDER from general_grade.py, the only
# source of truth. `entregable` only expresses up to 'conectado' (degree 2); degrees 3-4
# are computed by `grado_general` from the graph+mechanism+BOM.
_GRADE_ORDER = GRADE_ORDER

_SEAL = object()


class InvalidDeliverable(TypeError):
    pass


class Deliverable:
    """Sealed deliverable: the ONLY object that `generate_pdf` accepts."""

    __slots__ = ("request", "grade", "missing", "numbers", "gate", "_seal")

    def __init__(self, request, grade, missing, numbers, gate, _seal):
        if _seal is not _SEAL:
            raise InvalidDeliverable("A deliverable can only be constructed by create_deliverable()")
        self.request = request
        self.grade = grade
        self.missing = list(missing)
        # numeros: list of {clave, valor, unidad, node_id}. Without node_id it is not printed.
        self.numbers = [n for n in numbers if n.get("node_id") is not None]
        self.gate = dict(gate or {})
        self._seal = _seal


def create_deliverable(m, request, specification=None, topology_states=None,
                     numbers=None, gate=None, requested_class="fabricable"):
    """Builds a sealed deliverable with degree = min(topology, provenance).

    - `topology_states`: iterable of states (AUSENTE/ASUMIDA/DECLARADA); if None, it is treated
      as AUSENTE (no declared topology => formula_suelta).
    - `numbers`: list of {clave, valor, unidad, node_id}. Each number requires node_id (version
      of the fact in HCMA). Those without it are discarded.
    - Returns the Deliverable. If `requested_class` is stronger than the real degree, `degradar_afirmacion`
      already degrades it; here we also reflect it in `gate`.
    """
    # ── degree by topology ──
    estados = list(topology_states) if topology_states is not None else [T.AUSENTE]
    if not estados:
        estados = [T.AUSENTE]
    grade_topo, missing_topology = T.deliverable_grade(estados)

    # ── degree by provenance ──
    # If the spec did not come sealed via a human channel, the provenance cannot exceed
    # 'formula_suelta' (the weakest): there is no authority backing more than loose numbers.
    from provenance import SealedSpec
    provenance_ok = specification is not None and isinstance(specification, SealedSpec) \
        and specification.channel == "humano"
    faltantes_proc = [] if provenance_ok else ["procedencia no verificada por humano (sin canal humano sellado)"]

    # final degree = minimum
    order_topo = _GRADE_ORDER[grade_topo]
    order_proc = _GRADE_ORDER["fabricable" if provenance_ok else "formula_suelta"]
    if order_topo <= order_proc:
        grade_final = grade_topo
    else:
        grade_final = "formula_suelta"

    missing = missing_topology + faltantes_proc

    # gate: which assertion is lawful given the real degree
    allowed, reason = T.allowed_claim(grade_final, requested_class)
    gate_out = dict(gate or {})
    gate_out["grado_real"] = grade_final
    gate_out["clase_pedida"] = requested_class
    gate_out["afirmacion_permitida"] = allowed
    gate_out["motivo"] = reason

    return Deliverable(request, grade_final, missing, numbers or [], gate_out, _SEAL)


def generate_pdf(deliverable, output):
    """Renders ONLY a Deliverable (rejects a raw dict). Returns the PDF path or None."""
    if not isinstance(deliverable, Deliverable):
        raise InvalidDeliverable(
            "generate_pdf() only accepts a deliverable created by create_deliverable(); "
            "a raw dict is rejected (anti-hardcode / no lineage)")
    # reuse the domainless backend for the LaTeX, but with the numbers already filtered by node_id
    import domainless as SD
    # build the payload in the form SD.generate_pdf expects, with degree and missing items visible
    r = {
        "pedido": deliverable.request,
        "candidata": {},  # no raw candidate: we do not want to dump hardcoded specs
        "fuentes": [],
        "gate": {
            "es_canonico": deliverable.gate.get("afirmacion_permitida", False),
            "invariante_ok": True,
            "sin_fuente_humana": True,
        },
        "calculos": {n["clave"]: n["valor"] for n in deliverable.numbers},
        "frontera_no_derivable": deliverable.missing,
    }
    output = os.path.abspath(output)
    os.makedirs(os.path.dirname(output), exist_ok=True)
    return SD.generate_pdf(r, output)


if __name__ == "__main__":
    from sqlite_memory import HCMAMemorySQLite
    m = HCMAMemorySQLite(":memory:")
    # AUSENTE topology => degree formula_suelta, and a raw dict does NOT pass to generate_pdf
    e = create_deliverable(m, "memoria usb", topology_states=[T.AUSENTE], numbers=[])
    print("grado:", e.grade, "| faltantes:", e.missing)
    try:
        generate_pdf({"pedido": "crudo"}, "/tmp/x.tex")
    except InvalidDeliverable as err:
        print("OK bloqueado dict crudo:", err)
