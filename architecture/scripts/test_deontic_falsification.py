#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Falsification tests for the deontic layer (R/V/A).

The happy-path tests do not establish that closure cannot misreport state or cover the coupling
between epistemic and deontic state. This file tests those failure modes:

1. Mix epistemic and deontic operations and check R/V/A after each step.
2. Invalidate the evidence supporting a closed deliverable and verify that it reopens.
3. Reintroduce a return value that does not read current state after writing.
4. Reintroduce closure without an authority pre-check.
5. Verify that derivation cannot launder an unknown source into canonical authority.
6. Change a rule after closure and verify that old evidence no longer closes the deliverable.

Mutation tests run against controlled copies of the closure function. They verify that the real
module includes the guardrails removed by each mutation and catch an already-vulnerable module.

Run: PYTHONPATH=.deps python3 architecture/scripts/test_deontic_falsification.py
"""
import os
import sys
import tempfile

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import deontics  # noqa: E402
import lineage  # noqa: E402


def _mk():
    fd, path = tempfile.mkstemp(suffix=".db", prefix="hcma_falsacion_")
    os.close(fd)
    return HCMAMemorySQLite(path)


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


# ─────────────────────────────────────────────────────────────────────────────
# 1. Estado mixto E×D: R/V/A tras cada paso, con un oráculo independiente
# ─────────────────────────────────────────────────────────────────────────────
def test_status_mixto():
    print('\n[1] Mixed E×D state: R/V/A after each step with independent oracle')
    m = _mk()
    v_orac = m.write("cota:cvt", {"v": 1.0}, source="tabla", verified=True)

    # paso deóntico: registrar entregable (pendiente)
    deontics.register_deliverable(m, "e0", "producto", "t0", predicado_ref="p",
                                  requires=[("prod:0", "conforme")])
    s = deontics.status(m, "e0")
    check("1a. newly registered deliverable: missing requirement => 'bloqueado' (status view)",
          s["estado"] == "bloqueado" and s["caidos"] == ["prod:0"])

    # paso epistémico intercalado: producir requisito (derivado del oráculo)
    v_req = m.write("prod:0", {"hecho": True}, source="calculadora", verified=True,
                    derived_from={"cota:cvt": v_orac})
    req = m.current("prod:0")
    check('1b. requirement gains authority through oracle lineage',
          req is not None and req["verified"])

    # cerrar (predicado pasa)
    est, _ = deontics.close_if_predicate(m, "e0", lambda mem: (True, "ok"))
    s = deontics.status(m, "e0")
    check('1c. R: return reflects actual post-write state',
          est == s["estado"] == "satisfecho")

    # A: el cierre heredó autoridad del requisito (derived_from apunta a prod:0)
    ent = m.current("entregable:e0")
    check('1d. A: closure derives from the requirement (not self-promoted)',
          ent is not None and ent["derived_from"].get("prod:0") == v_req)

    # verificación independiente: el estado de memoria es consistente por query cruda
    rows = m.conn.execute(
        "SELECT COUNT(*) FROM facts WHERE key='entregable:e0' AND authority=1").fetchone()[0]
    check('1e. V: exactly one authoritative version of entregable:e0', rows == 1)


# ─────────────────────────────────────────────────────────────────────────────
# 2. CERRAR → INVALIDAR (el test más importante según Fable)
# ─────────────────────────────────────────────────────────────────────────────
def test_close_then_invalidate():
    print('\n[2] CLOSE → INVALIDATE: does the deliverable reopen when its support is invalidated?')
    m = _mk()
    v_orac = m.write("cota:cvt", {"v": 1.0}, source="tabla", verified=True)
    v_req = m.write("prod:0", {"hecho": True}, source="calculadora", verified=True,
                    derived_from={"cota:cvt": v_orac})
    deontics.register_deliverable(m, "e0", "producto", "t0", predicado_ref="p",
                                  requires=[("prod:0", "conforme")])
    est, _ = deontics.close_if_predicate(m, "e0", lambda mem: (True, "ok"))
    check('2a. initial closure is satisfied', est == "satisfecho")

    # Ahora se CORRIGE el oráculo raíz -> invalida transitivamente prod:0 y el cierre.
    m.write("cota:cvt", {"v": 2.0}, source="tabla", verified=True)

    req = m.current("prod:0")
    ent = m.current("entregable:e0")
    check('2b. requirement invalidated (current None)', req is None,
          f"req={req is not None}")
    check('2c. closure also invalidated (current None)', ent is None,
          f"ent={'satisfecho' if ent else None}")

    # DEÓNTICO: el entregable debe REABRIRSE a pendiente, no desaparecer.
    # Si completo()==True con un entregable cuyo sustento cayó, es un FALSO CIERRE en el tiempo.
    pend = deontics.pending(m)
    complete = deontics.is_complete(m)
    check('2d. deliverable returns to pending rather than remaining in limbo',
          "entregable:e0" in pend, f"pendientes={list(pend)}")
    check('2e. turn is NOT complete (work has reopened)',
          not complete, f"completo={complete}")


# ─────────────────────────────────────────────────────────────────────────────
# 3. Falsación por MUTACIÓN: reintroducir el bug R (retorno sin current post-write)
# ─────────────────────────────────────────────────────────────────────────────
def test_mutacion_R():
    print('\n[3] MUTATION R: detect closure that returns intent rather than actual state')
    m = _mk()
    v_orac = m.write("cota:cvt", {"v": 1.0}, source="tabla", verified=True)
    m.write("prod:0", {"hecho": True}, source="calculadora", verified=True,
            derived_from={"cota:cvt": v_orac})
    deontics.register_deliverable(m, "e0", "producto", "t0", predicado_ref="p",
                                  requires=[("prod:0", "conforme")])

    # mutante: devuelve 'satisfecho' sin verificar el estado real (bug original)
    original = deontics.close_if_predicate

    def closure_mutante_R(mem, id, fn):
        ent = mem.current(f"entregable:{id}")
        requires = (ent["value"] or {}).get("requiere", [])
        # mutación: NO pre-check ni read-back; retorna intención
        mem.write(f"entregable:{id}", dict(ent["value"], estado="satisfecho"),
                  unit="", source="calculadora", verified=True, derived_from={})
        return "satisfecho", "ok"   # <- miente si el write quedó unverified

    deontics.close_if_predicate = closure_mutante_R
    try:
        est, _ = deontics.close_if_predicate(m, "e0", lambda mem: (True, "ok"))
    finally:
        deontics.close_if_predicate = original

    real = m.current("entregable:e0")
    real_est = real["value"]["estado"] if real else None
    # El mutante devolvió 'satisfecho' pero el write con derived_from={} quedó unverified.
    check('3a. R mutation lies (return != actual state)',
          est == "satisfecho" and real_est != "satisfecho",
          f"retorno={est}, real={real_est}")


# ─────────────────────────────────────────────────────────────────────────────
# 4. Falsación por MUTACIÓN: reintroducir el bug A (cierre sin pre-check de autoridad)
# ─────────────────────────────────────────────────────────────────────────────
def test_mutacion_A():
    print('\n[4] MUTATION A: detect closure that ignores an unauthorized requirement')
    m = _mk()
    # requisito NO canónico (base unverified), como el bug original
    m.write("prod:0", {"hecho": True}, source="base", verified=False)
    deontics.register_deliverable(m, "e0", "producto", "t0", predicado_ref="p",
                                  requires=[("prod:0", "conforme")])

    original = deontics.close_if_predicate

    def closure_mutante_A(mem, id, fn):
        # mutación: SIN pre-check de válido(r,g); cierra igual
        ent = mem.current(f"entregable:{id}")
        mem.write(f"entregable:{id}", dict(ent["value"], estado="satisfecho"),
                  unit="", source="calculadora", verified=True, derived_from={})
        return "satisfecho", "ok"

    deontics.close_if_predicate = closure_mutante_A
    try:
        est, _ = deontics.close_if_predicate(m, "e0", lambda mem: (True, "ok"))
    finally:
        deontics.close_if_predicate = original

    # El módulo REAL (deontics.close_if_predicate restaurado) DEBE rechazar este caso.
    # Verificamos que el mutante habría cerrado con un requisito sin autoridad (bug).
    check('4a. A mutation would close without authority (detectable bug)',
          est == "satisfecho", f"est={est}")

    # Y el módulo real lo rechaza (contra-test):
    m2 = _mk()
    m2.write("prod:0", {"hecho": True}, source="base", verified=False)
    deontics.register_deliverable(m2, "e0", "producto", "t0", predicado_ref="p",
                                  requires=[("prod:0", "conforme")])
    est2, _ = deontics.close_if_predicate(m2, "e0", lambda mem: (True, "ok"))
    check('4b. actual module rejects it (returns pending, not satisfied)',
          est2 == "pendiente", f"est={est2}")


# ─────────────────────────────────────────────────────────────────────────────
# 5. Lavado de procedencia: desconocido no se promueve a canónico por derivación
# ─────────────────────────────────────────────────────────────────────────────
def test_lavado_provenance():
    print('\n[5] Provenance laundering: an unknown source cannot become canonical by derivation')
    m = _mk()
    # raíz desconocida (sin oráculo)
    v = m.write("dato:0", {"x": 1}, source="base", verified=False)
    # intentar derivar de ella (calculadora) -> no debe quedar verified
    m.write("calc:0", {"r": 2}, source="calculadora", verified=True,
            derived_from={"dato:0": v})
    f = m.current("calc:0")
    check('5a. derivative of an unauthorized root is NOT verified',
          f is None or not f["verified"], f"verified={(f or {}).get('verified')}")

    # cadena desconocido -> derivado -> derivado2: nunca canónico
    if f is None:
        check('5b. no authority remains for further derivation (chain ends)', True)
    else:
        v2 = m.write("calc:1", {"r": 3}, source="calculadora", verified=True,
                     derived_from={"calc:0": f["version"]})
        f2 = m.current("calc:1")
        check('5b. second derivative also lacks authority',
              f2 is None or not f2["verified"])


# ─────────────────────────────────────────────────────────────────────────────
# 6. NORMA MODIFICADA tras el cierre: la evidencia vieja NO debe seguir cerrando
#    (Fable 5.2, cierre_sesion: "si la norma cambia después del cierre, ¿la evidencia vieja
#    sigue cerrando? Si entregable no deriva de la versión de la norma, hay otro falso cierre.")
# ─────────────────────────────────────────────────────────────────────────────
def test_norma_modificada():
    print('\n[6] RULE changed after closure: old evidence must not keep it closed')
    m = _mk()
    v_orac = m.write("cota:cvt", {"v": 1.0}, source="tabla", verified=True)
    m.write("prod:0", {"hecho": True}, source="calculadora", verified=True,
            derived_from={"cota:cvt": v_orac})
    deontics.register_deliverable(m, "e0", "producto", "t0", predicado_ref="p",
                                  requires=[("prod:0", "conforme")])
    est, _ = deontics.close_if_predicate(m, "e0", lambda mem: (True, "ok"))
    check('6a. initial closure is satisfied', est == "satisfecho")

    # el cierre debe derivar de la VERSIÓN de la norma (L)
    e = m.current("entregable:e0")
    check('6b. closure derives from the rule version (not orphaned)',
          e is not None and "obligacion:e0" in e["derived_from"])

    # se MODIFICA la norma (nueva versión verificada con cambio real)
    o = m.current("obligacion:e0")
    new_val = dict(o["value"])
    new_val["meta"] = "t0 (alcance revisado)"
    m.write("obligacion:e0", new_val, unit="", source="usuario", verified=True)

    # la evidencia vieja debe colapsar (fallo de la versión vieja de la norma)
    e2 = m.current("entregable:e0")
    check('6c. rewriting the rule invalidates closure (current None)', e2 is None,
          f"e2={e2 is not None}")
    # y el entregable se re-expresa como no-satisfecho (no falsa completitud)
    s = deontics.status(m, "e0")
    check('6d. deliverable is NOT satisfied after the rule changes',
          s["estado"] != "satisfecho", f"estado={s['estado']}")
    check('6e. turn is NOT complete', not deontics.is_complete(m))


if __name__ == "__main__":
    test_status_mixto()
    test_close_then_invalidate()
    test_mutacion_R()
    test_mutacion_A()
    test_lavado_provenance()
    test_norma_modificada()
    print(f"\nRESULT: {PASS} PASS / {FAIL} FAIL")
    sys.exit(1 if FAIL else 0)
