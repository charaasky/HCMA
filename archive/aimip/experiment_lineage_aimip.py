#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""experiment_lineage_aimip.py — ¿AIMIP aporta sobre lineage? (necessity + verificación).

ARCHIVADO: este script fue la medición que justificó retirar AIMIP del producto (ver README.md).
Corre con: PYTHONPATH=architecture/scripts python3 archive/aimip/experiment_lineage_aimip.py

Pregunta: al cablear `lineage` → `aimip`, ¿AIMIP da algo que `lineage.grade_reason` no da, y de
forma *verificada* (solver == referencia independiente)?

Modelo (frontera de decisión del `ok`):
  - `lineage.grade_reason` computa el grado de un `ok:*` como el MIN (eslabón más débil) sobre sus
    `test:*` directos; el grado transitivo de cada test ya lo resuelve `lineage.grade_test`.
  - AIMIP modela ese MIN: nodos = {ok} ∪ {tests}, estados = {desconocido, conforme, canonico}
    (índices 0/1/2, mayor = mejor). El ok minimiza su costo unario (canonico=0), sujeto a la
    admisibilidad "grado(ok) ≤ grado(cada test)" → el óptimo es exactamente el min de los grados.

Medimos 4 cosas:
  1. ACUERDO: óptimo AIMIP == lineage.grade.
  2. NECESIDAD por TRANSICIÓN (la primitiva nativa de AIMIP): NO es el análogo de "quitar una
     dependencia"; abla pares (edge, estado) y con estados forzados marca artefactos.
  3. NECESIDAD por EDGE (ablación correcta: quitar el edge completo de un test y re-resolver).
  4. ESCALA: en qué nº de deps explota k^n (SEARCH_CAP).
"""
import os
import sys
from fractions import Fraction
from itertools import combinations

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import lineage  # noqa: E402
import aimip_cli as CLI  # noqa: E402
import aimip_rp as A  # noqa: E402  (mobius_decompose + verify_mobius)

STATE_TO_IDX = {"desconocido": 0, "conforme": 1, "canonico": 2}
IDX_TO_STATE = {v: k for k, v in STATE_TO_IDX.items()}
BIG = 1000
NECESSITY_STATUSES = {"OPTIMAL_NECESSITY", "GLOBAL_FEASIBILITY_NECESSITY"}


def build_raw(dep_grades):
    m = len(dep_grades)
    n = m + 1
    k = 3
    states = ["desconocido", "conforme", "canonico"]
    D = [[BIG] * k for _ in range(n)]
    D[0] = [2, 1, 0]
    for i, g in enumerate(dep_grades, start=1):
        D[i][g] = 0
    c = {(a, b): 0 for a in range(k) for b in range(k)}
    w = {(i, 0): 1 for i in range(1, n)}
    adm = {}
    for i in range(1, n):
        adm[(i, 0)] = {(a, b): (b <= a) for a in range(k) for b in range(k)}
    return {
        "n_nodes": n, "states": states, "D": D, "c": c, "w": w, "adm": adm,
        "cost_function": "direct", "admissibility": "restricted",
    }


def naive_load_bearing(grade, deps):
    min_deps = [k for k, g in deps.items() if g == grade]
    return set(min_deps) if len(min_deps) == 1 else set()


def edge_load_bearing(dep_grades):
    base = CLI.solve(build_raw(dep_grades))
    base_state = base["all_optima"][0][0]
    lb = set()
    verified = base["verified"]
    for i in range(1, len(dep_grades) + 1):
        raw = build_raw(dep_grades)
        raw["w"] = {e: v for e, v in raw["w"].items() if e != (i, 0)}
        raw["adm"] = {e: a for e, a in raw["adm"].items() if e != (i, 0)}
        sol = CLI.solve(raw)
        verified = verified and sol["verified"]
        if sol["all_optima"][0][0] != base_state:
            lb.add(i)
    return lb, verified


def attribute(m, ok_key, ok_version):
    grade, deps = lineage.grade_reason(m, ok_key, ok_version)
    dep_order = sorted(deps.keys())
    dep_grades = [STATE_TO_IDX[deps[k]] for k in dep_order]

    sol = CLI.solve(build_raw(dep_grades))
    nec = CLI.necessity(build_raw(dep_grades))
    edge_lb, edge_verified = edge_load_bearing(dep_grades)

    aimip_grade = IDX_TO_STATE[sol["all_optima"][0][0]] if sol["all_optima"] else None
    nb = naive_load_bearing(grade, deps)
    aimip_edge_lb = {dep_order[i - 1] for i in edge_lb}
    return {
        "ok_key": ok_key, "n_deps": len(dep_order),
        "lineage_grade": grade, "aimip_grade": aimip_grade,
        "agree": (grade == aimip_grade),
        "solve_verified": sol["verified"], "solve_errors": sol["verification_errors"],
        "naive_lb": nb, "aimip_edge_lb": aimip_edge_lb,
        "edge_agree": (aimip_edge_lb == nb), "edge_verified": edge_verified,
        "transitions_verified": all(t["verified"] for t in nec["transitions"]),
        "n_necessity_transitions": sum(1 for t in nec["transitions"]
                                       if t["status"] in NECESSITY_STATUSES),
    }


def add_test_canonical(m, tid):
    src = m.write(f"fuente:oraculo_{tid}", {"ref": tid}, source="tabla", verified=True)
    v = m.write(f"test:{tid}", {"caso": tid}, source="calculadora", verified=True,
                derived_from={f"fuente:oraculo_{tid}": src})
    return f"test:{tid}", v


def add_test_conforme(m, tid):
    spec = m.write(f"skill:{tid}:spec", {"nombre": tid}, source="ingeniero", verified=True)
    v = m.write(f"test:{tid}", {"caso": tid}, source="calculadora", verified=True,
                derived_from={f"skill:{tid}:spec": spec})
    return f"test:{tid}", v


def add_unknown_test(m, tid):
    other = m.write(f"dato:{tid}", {"x": 1}, source="base", verified=False)
    v = m.write(f"test:{tid}", {"caso": tid}, source="calculadora", verified=True,
                derived_from={f"dato:{tid}": other})
    return f"test:{tid}", v


def make_ok(kind_list):
    m = HCMAMemorySQLite(":memory:")
    deps = {}
    for i, kind in enumerate(kind_list):
        if kind == "canonico":
            k, v = add_test_canonical(m, f"{i}")
        elif kind == "conforme":
            k, v = add_test_conforme(m, f"{i}")
        else:
            k, v = add_unknown_test(m, f"{i}")
        deps[k] = v
    v_ok = m.write("skill:s:ok:hh", {"impl_hash": "hh"}, source="calculadora", verified=True,
                   derived_from=deps)
    return m, "skill:s:ok:hh", v_ok


def main():
    print("=" * 80)
    print("MEDICIÓN: AIMIP sobre la frontera de decisión del ok (lineage.grade = min over tests)")
    print("=" * 80)

    scenarios = [
        ("1 canonico + 1 conforme", ["canonico", "conforme"]),
        ("2 canonico (empate)", ["canonico", "canonico"]),
        ("3 conforme (empate)", ["conforme", "conforme", "conforme"]),
        ("1 canonico + 2 conforme", ["canonico", "conforme", "conforme"]),
        ("2 canonico + 1 conforme (empate)", ["canonico", "canonico", "conforme"]),
        ("solo desconocido", ["desconocido"]),
        ("mixto 5 deps", ["desconocido", "conforme", "canonico", "conforme", "desconocido"]),
        ("6 conforme (empate)", ["conforme"] * 6),
    ]

    agree_all = True
    edge_agree_all = True
    for name, kinds in scenarios:
        m, ok, v = make_ok(kinds)
        r = attribute(m, ok, v)
        agree_all = agree_all and r["agree"] and r["solve_verified"]
        edge_agree_all = edge_agree_all and r["edge_agree"] and r["edge_verified"]
        print(f"\n[{name}]")
        print(f"    lineage={r['lineage_grade']:<10} aimip={r['aimip_grade']:<10} "
              f"agree={r['agree']}  solve_verified={r['solve_verified']}")
        print(f"    load-bearing (edge)  naive={sorted(r['naive_lb'])}  "
              f"aimip={sorted(r['aimip_edge_lb'])}  agree={r['edge_agree']}  "
              f"verified={r['edge_verified']}")
        print(f"    necessity por TRANSICIÓN: {r['n_necessity_transitions']} transiciones "
              f"marcadas (verificadas={r['transitions_verified']})")

    print("\n" + "=" * 80)
    print("ESCALA (nº de deps vs k^n = 3^(deps+1), SEARCH_CAP=2^20)")
    print("=" * 80)
    max_deps = None
    for m in range(1, 16):
        try:
            CLI.solve(build_raw([2] * m))
            max_deps = m
        except ValueError as e:
            print(f"    deps={m:2d} (n_nodes={m+1:2d})  3^{m+1}={3 ** (m+1):>10d}  -> "
                  f"ValueError: {e}")
            break
        else:
            print(f"    deps={m:2d} (n_nodes={m+1:2d})  3^{m+1}={3 ** (m+1):>10d}  -> OK")
    print(f"    ⇒ máx deps utilizables (modo exacto): {max_deps}")

    print("\n" + "=" * 80)
    print("ATRIBUCIÓN Möbius (exacta, verificada) — caso m=3 [desconocido, conforme, canonico]")
    print("=" * 80)
    grades = [0, 1, 2]

    def C(subset):
        return 0 if not subset else (2 - min(grades[i] for i in subset))
    lattice = {}
    idxs = list(range(len(grades)))
    for r in range(len(idxs) + 1):
        for sub in combinations(idxs, r):
            lattice[tuple(sub)] = Fraction(C(sub))
    deltas = A.mobius_decompose(lattice)
    verified = A.verify_mobius(lattice, deltas)
    for S in sorted(deltas, key=lambda s: (len(s), s)):
        print(f"      S={S}: Δ={deltas[S]}")
    print(f"    verify_mobius={verified}")

    print("\n" + "=" * 80)
    print("VEREDICTO")
    print("=" * 80)
    print(f"  Acuerdo óptimo == lineage.grade (verificado): {agree_all}")
    print(f"  Ablación por EDGE coincide con la ablación ingenua (verificada): {edge_agree_all}")
    print(f"  Escala exacta: máx {max_deps} deps (3^n explota en SEARCH_CAP).")
    print()
    print("  ⇒ RECOMENDACIÓN: NO APORTA para la integración lineage→AIMIP.")
    return 0


add_test_desconocido = add_unknown_test  # Historical alias.
legacy_add_test_desconocido = add_test_desconocido


if __name__ == "__main__":
    sys.exit(main())
