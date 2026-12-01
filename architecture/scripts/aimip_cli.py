#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""aimip_cli.py — interfaz de producción (JSON + CLI + API) sobre el núcleo verificado aimip_rp.

Convierte el solver exacto + verificación + atribución en una herramienta invocable desde
HCMA (dashboard / API / scripts): entrada JSON, salida JSON, exit codes explícitos y
aritmética racional exacta preservada (los costos se emiten como strings de Fraction).

Subcomandos
-----------
  solve      problema.json   -> asignación óptima + costo + óptimos, verificado contra la
                                capa de referencia independiente (data_from_raw).
  necessity  problema.json   -> por cada transición (arista, par de estados): ¿es load-bearing?
                                (OPTIMAL_NECESSITY / GLOBAL_FEASIBILITY_NECESSITY /
                                 ABLATION_NO_INCREASE), con certificado de infactibilidad
                                cuando aplica.
  mobius     lattice.json    -> inversión de Möbius (atribución estilo Shapley/Harsanyi) de la
                                ganancia g(S)=C(∅)-C(S) a cada factor.
  mincut     problema.json   -> energía mínima binaria submodular (reducción Kolmogorov-Zabih).

Esquema JSON de `problema` (claves de dict como "i,j", normalizadas a tuplas por este módulo):
  {
    "n_nodes": int,
    "states": [str, ...],                 # k estados por nodo
    "D": [[num, ...], ...],               # costo unario D[v][estado]
    "c": {"a,b": num, ...},               # costo de transición c[a][b]  (completo)
    "w": {"u,v": num, ...},               # peso de arista w[u][v]       (DAG, acíclico)
    "adm": {"u,v": {"a,b": bool, ...}, ...},  # requerido si admissibility=restricted
    "cost_function": "direct" | "closure",
    "admissibility": "restricted" | "universal",
    "d_star": {"a,b": num|null, ...},     # requerido si cost_function=closure
    "forbidden": [[u,v,a,b], ...]         # opcional
  }

Esquema JSON de `lattice`: {"": C_empty, "1": C_{1}, "2": C_{2}, "1,2": C_{1,2}, ...}
"""
from __future__ import annotations

import argparse
import json
import sys
from fractions import Fraction

import aimip_rp as A


# ─────────────────────────────────────────────────────────────────────────────
# JSON <-> Python (claves string "i,j" -> tuplas; números -> Fraction exacto)
# ─────────────────────────────────────────────────────────────────────────────
def _key(s):
    """'i,j' | '[i,j]' | '(i,j)' -> (i, j). Acepta también tuplas/listas ya parseadas."""
    if isinstance(s, (tuple, list)):
        return tuple(s)
    t = str(s).strip()
    if (t.startswith('[') and t.endswith(']')) or (t.startswith('(') and t.endswith(')')):
        t = t[1:-1]
    parts = [p.strip() for p in t.split(',') if p.strip() != '']
    if len(parts) != 2:
        raise ValueError(f"clave inválida: {s!r}")
    return (int(parts[0]), int(parts[1]))


def _num(x):
    if x is None:
        return None
    if isinstance(x, (int, Fraction)) and not isinstance(x, bool):
        return x
    # Fraction(str(x)) mantiene exactitud para decimales JSON (0.5 -> 1/2).
    return Fraction(str(x))


def _parse_problem(obj: dict) -> dict:
    """Convierte el dict JSON del problema en `raw` (claves tupla, valores exactos)."""
    def _table(d):
        return {_key(key): _num(val) for key, val in (d or {}).items()}

    return {
        'n_nodes': int(obj['n_nodes']),
        'states': [str(s) for s in obj['states']],
        'D': [[_num(x) for x in row] for row in obj['D']],
        'c': _table(obj['c']),
        'w': _table(obj['w']),
        'adm': {_key(key): {_key(p): bool(v) for p, v in m.items()}
                for key, m in (obj.get('adm') or {}).items()},
        'cost_function': obj.get('cost_function', 'direct'),
        'admissibility': obj.get('admissibility', 'restricted'),
        'd_star': (_table(obj['d_star']) if obj.get('d_star') is not None else None),
        'forbidden': [tuple(x) for x in obj.get('forbidden', [])],
    }


def _parse_lattice(obj: dict) -> dict:
    lattice = {}
    for key, val in obj.items():
        t = str(key).strip()
        subset = () if t == '' else tuple(int(p) for p in t.split(',') if p.strip() != '')
        lattice[subset] = _num(val)
    return lattice


def _ser(x):
    """Serializa a JSON: Fraction -> str exacto; tuplas de claves -> listas/str."""
    if isinstance(x, Fraction):
        return str(x)
    if isinstance(x, bool):
        return x
    if isinstance(x, (list, tuple)):
        return [_ser(v) for v in x]
    if isinstance(x, frozenset):
        return [_ser(v) for v in sorted(x, key=str)]
    if isinstance(x, dict):
        out = {}
        for k, v in x.items():
            kk = ','.join(str(i) for i in k) if isinstance(k, tuple) else str(k)
            out[kk] = _ser(v)
        return out
    return x


def _instance(raw: dict):
    return A.Instance(raw['n_nodes'], raw['states'], raw['D'], raw['c'], raw['w'], raw['adm'],
                      raw['cost_function'], raw['admissibility'],
                      raw.get('d_star'), raw.get('forbidden', ()))


# ─────────────────────────────────────────────────────────────────────────────
# API de producción (importable por el dashboard)
# ─────────────────────────────────────────────────────────────────────────────
def solve(raw: dict) -> dict:
    """Óptimo exacto, verificado contra la capa de referencia independiente."""
    inst = _instance(raw)
    sol = A.enumerate_exact(inst)
    data = A.data_from_raw(raw)
    errors = A.verify_optimal_solution(data, sol)
    return {
        'status': sol.status,
        'cost': sol.cost,
        'n_optima': len(sol.all_optima),
        'truncated': sol.truncated,
        'all_optima': sol.all_optima,
        'verified': not errors,
        'verification_errors': errors,
    }


def necessity(raw: dict) -> dict:
    """Clasifica la necesidad (load-bearing) de cada transición, verificada."""
    inst = _instance(raw)
    data = A.data_from_raw(raw)
    orig = A.enumerate_exact(inst)
    rows = []
    for (u, v) in inst.w:
        for a in range(inst.k):
            for b in range(inst.k):
                r = A.classify_necessity(inst, u, v, a, b)
                errs = A.verify_necessity(data, u, v, a, b, r)
                rows.append({
                    'edge': [u, v], 'pair': [a, b], 'status': r['status'],
                    'ablated_cost': r.get('ablated_cost'), 'witness': r.get('witness'),
                    'infeasibility_certificate': r.get('infeasibility_certificate'),
                    'verified': not errs, 'verification_errors': errs,
                })
    return {'original_status': orig.status, 'original_cost': orig.cost, 'transitions': rows}


def mobius(lattice: dict) -> dict:
    deltas = A.mobius_decompose(lattice)
    return {
        'deltas': deltas,
        'verified': A.verify_mobius(lattice, deltas),
    }


def mincut(obj: dict) -> dict:
    nodes = [int(n) for n in obj['nodes']]
    D = {int(k): (_num(v[0]), _num(v[1])) for k, v in obj['D'].items()}
    T = {_key(k): tuple(_num(x) for x in v) for k, v in obj['T'].items()}
    return {'min_energy': A.mincut_binary_linear(D, T, nodes)}


# ─────────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────────
def _load(path: str) -> dict:
    with open(path, 'r', encoding='utf-8') as f:
        return json.load(f)


def _dump(obj) -> str:
    return json.dumps(_ser(obj), ensure_ascii=False, indent=2)


def _run_solve(path: str) -> int:
    raw = _parse_problem(_load(path))
    print(_dump(solve(raw)))
    return 0


def _run_necessity(path: str) -> int:
    raw = _parse_problem(_load(path))
    print(_dump(necessity(raw)))
    return 0


def _run_mobius(path: str) -> int:
    lattice = _parse_lattice(_load(path))
    print(_dump(mobius(lattice)))
    return 0


def _run_mincut(path: str) -> int:
    obj = _load(path)
    print(_dump(mincut(obj)))
    return 0


def _selftest() -> int:
    """Verificación end-to-end con la instancia M-01 (costo exacto esperado 6)."""
    raw = {
        'n_nodes': 3, 'states': ['A', 'B', 'C'],
        'D': [[6, 1, 2], [3, 5, 2], [0, 0, 4]],
        'c': {(0, 0): 0, (0, 1): 1, (0, 2): 3, (1, 0): 1, (1, 1): 0, (1, 2): 1,
              (2, 0): 3, (2, 1): 1, (2, 2): 0},
        'w': {(0, 1): 1, (1, 2): 1},
        'adm': {(0, 1): {(0, 0): True, (0, 1): True, (0, 2): True,
                         (1, 0): True, (1, 1): True, (1, 2): True,
                         (2, 0): False, (2, 1): True, (2, 2): True},
                (1, 2): {(0, 0): False, (0, 1): True, (0, 2): True,
                         (1, 0): False, (1, 1): True, (1, 2): False,
                         (2, 0): True, (2, 1): False, (2, 2): True}},
        'cost_function': 'direct', 'admissibility': 'restricted',
    }
    s = solve(raw)
    assert s['status'] == 'OPTIMAL' and s['cost'] == Fraction(6) and s['verified'], s
    n = necessity(raw)
    assert n['original_status'] == 'OPTIMAL' and all(t['verified'] for t in n['transitions']), n
    lat = {(): Fraction(6), (1,): Fraction(5), (2,): Fraction(6), (1, 2): Fraction(5)}
    m = mobius(lat)
    assert m['verified'] and m['deltas'][(1,)] == Fraction(1), m
    print("aimip_cli selftest: OK")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog='aimip', description='Optimización discreta exacta + atribución (HCMA)')
    p.add_argument('--selftest', action='store_true', help='verificación end-to-end y salida')
    sub = p.add_subparsers(dest='cmd', required=False)

    ps = sub.add_parser('solve', help='óptimo exacto verificado')
    ps.add_argument('problem', help='archivo JSON del problema')

    pn = sub.add_parser('necessity', help='transiciones load-bearing (ablación + certificado)')
    pn.add_argument('problem', help='archivo JSON del problema')

    pm = sub.add_parser('mobius', help='atribución Möbius/Shapley sobre un retículo')
    pm.add_argument('lattice', help='archivo JSON del retículo')

    pc = sub.add_parser('mincut', help='energía mínima binaria submodular (KZ)')
    pc.add_argument('problem', help='archivo JSON (nodes, D, T)')

    args = p.parse_args(argv)
    if args.selftest:
        return _selftest()
    if args.cmd is None:
        p.print_help()
        return 2
    try:
        if args.cmd == 'solve':
            return _run_solve(args.problem)
        if args.cmd == 'necessity':
            return _run_necessity(args.problem)
        if args.cmd == 'mobius':
            return _run_mobius(args.lattice)
        if args.cmd == 'mincut':
            return _run_mincut(args.problem)
    except (ValueError, KeyError, AssertionError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
