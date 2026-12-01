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

Lists the degrees in increasing order, coherent with topology._ORDEN_GRADO:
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
from general_grade import ORDEN_GRADO  # noqa: E402  (single canonical order)

# The degree order is no longer duplicated here: it is ORDEN_GRADO from general_grade.py, the only
# source of truth. `entregable` only expresses up to 'conectado' (degree 2); degrees 3-4
# are computed by `grado_general` from the graph+mechanism+BOM.
_ORDEN_GRADO = ORDEN_GRADO

_SELLO = object()


class InvalidDeliverable(TypeError):
    pass


class Deliverable:
    """Sealed deliverable: the ONLY object that `generate_pdf` accepts."""

    __slots__ = ("pedido", "grado", "faltantes", "numeros", "gate", "_sello")

    def __init__(self, pedido, grado, faltantes, numeros, gate, _sello):
        if _sello is not _SELLO:
            raise InvalidDeliverable("A deliverable can only be constructed by create_deliverable()")
        self.pedido = pedido
        self.grado = grado
        self.faltantes = list(faltantes)
        # numeros: list of {clave, valor, unidad, node_id}. Without node_id it is not printed.
        self.numeros = [n for n in numeros if n.get("node_id") is not None]
        self.gate = dict(gate or {})
        self._sello = _sello


def create_deliverable(m, pedido, especificacion=None, topologia_estados=None,
                     numeros=None, gate=None, clase_pedida="fabricable"):
    """Builds a sealed deliverable with degree = min(topology, provenance).

    - `topologia_estados`: iterable of states (AUSENTE/ASUMIDA/DECLARADA); if None, it is treated
      as AUSENTE (no declared topology => formula_suelta).
    - `numeros`: list of {clave, valor, unidad, node_id}. Each number requires node_id (version
      of the fact in HCMA). Those without it are discarded.
    - Returns the Deliverable. If `clase_pedida` is stronger than the real degree, `degradar_afirmacion`
      already degrades it; here we also reflect it in `gate`.
    """
    # ── degree by topology ──
    estados = list(topologia_estados) if topologia_estados is not None else [T.AUSENTE]
    if not estados:
        estados = [T.AUSENTE]
    grade_topo, faltantes_topo = T.deliverable_grade(estados)

    # ── degree by provenance ──
    # If the spec did not come sealed via a human channel, the provenance cannot exceed
    # 'formula_suelta' (the weakest): there is no authority backing more than loose numbers.
    from provenance import SpecSellada
    provenance_ok = especificacion is not None and isinstance(especificacion, SpecSellada) \
        and especificacion.canal == "humano"
    faltantes_proc = [] if provenance_ok else ["procedencia no verificada por humano (sin canal humano sellado)"]

    # final degree = minimum
    orden_topo = _ORDEN_GRADO[grade_topo]
    orden_proc = _ORDEN_GRADO["fabricable" if provenance_ok else "formula_suelta"]
    if orden_topo <= orden_proc:
        grade_final = grade_topo
    else:
        grade_final = "formula_suelta"

    faltantes = faltantes_topo + faltantes_proc

    # gate: which assertion is lawful given the real degree
    allowed, reason = T.afirmacion_permitida(grade_final, clase_pedida)
    gate_out = dict(gate or {})
    gate_out["grado_real"] = grade_final
    gate_out["clase_pedida"] = clase_pedida
    gate_out["afirmacion_permitida"] = allowed
    gate_out["motivo"] = reason

    return Deliverable(pedido, grade_final, faltantes, numeros or [], gate_out, _SELLO)


def generate_pdf(entregable, salida):
    """Renders ONLY a Deliverable (rejects a raw dict). Returns the PDF path or None."""
    if not isinstance(entregable, Deliverable):
        raise InvalidDeliverable(
            "generate_pdf() only accepts a deliverable created by create_deliverable(); "
            "a raw dict is rejected (anti-hardcode / no lineage)")
    # reuse the domainless backend for the LaTeX, but with the numbers already filtered by node_id
    import domainless as SD
    # build the payload in the form SD.generate_pdf expects, with degree and missing items visible
    r = {
        "pedido": entregable.pedido,
        "candidata": {},  # no raw candidate: we do not want to dump hardcoded specs
        "fuentes": [],
        "gate": {
            "es_canonico": entregable.gate.get("afirmacion_permitida", False),
            "invariante_ok": True,
            "sin_fuente_humana": True,
        },
        "calculos": {n["clave"]: n["valor"] for n in entregable.numeros},
        "frontera_no_derivable": entregable.faltantes,
    }
    salida = os.path.abspath(salida)
    os.makedirs(os.path.dirname(salida), exist_ok=True)
    return SD.generate_pdf(r, salida)


if __name__ == "__main__":
    from sqlite_memory import HCMAMemorySQLite
    m = HCMAMemorySQLite(":memory:")
    # AUSENTE topology => degree formula_suelta, and a raw dict does NOT pass to generate_pdf
    e = create_deliverable(m, "memoria usb", topologia_estados=[T.AUSENTE], numeros=[])
    print("grado:", e.grado, "| faltantes:", e.faltantes)
    try:
        generate_pdf({"pedido": "crudo"}, "/tmp/x.tex")
    except InvalidDeliverable as err:
        print("OK bloqueado dict crudo:", err)
