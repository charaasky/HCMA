#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Production JSON, CLI, and API interface to the verified AIMIP core.

The interface exposes exact solving, verification, and attribution to HCMA. It accepts and
returns JSON, uses explicit exit codes, and preserves exact rational arithmetic by emitting
Fraction values as strings.

Commands: solve verifies an optimum against the independent reference layer; necessity
classifies load-bearing transitions with infeasibility certificates when applicable; mobius
attributes gain g(S)=C(∅)-C(S); and mincut solves submodular binary energy.

Problem JSON schema (dictionary keys such as "i,j" are normalized to tuples):
  {
    "n_nodes": int,
    "states": [str, ...],                 # k states per node
    "D": [[num, ...], ...],               # unary cost D[v][state]
    "c": {"a,b": num, ...},               # complete transition costs
    "w": {"u,v": num, ...},               # edge weights (DAG)
    "adm": {"u,v": {"a,b": bool, ...}, ...},  # required in restricted mode
    "cost_function": "direct" | "closure",
    "admissibility": "restricted" | "universal",
    "d_star": {"a,b": num|null, ...},     # required for closure
    "forbidden": [[u,v,a,b], ...]         # optional
  }

Lattice JSON: {"": C_empty, "1": C_{1}, "2": C_{2}, "1,2": C_{1,2}, ...}.
"""
from __future__ import annotations

import argparse
import json
import sys
from fractions import Fraction

import aimip_rp as A


# ─────────────────────────────────────────────────────────────────────────────
# JSON <-> Python (string keys "i,j" -> tuples; numbers -> exact Fraction)
# ─────────────────────────────────────────────────────────────────────────────
def _key(s):
    """'i,j' | '[i,j]' | '(i,j)' -> (i, j). Also accept parsed tuples and lists."""
    if isinstance(s, (tuple, list)):
        return tuple(s)
    t = str(s).strip()
    if (t.startswith('[') and t.endswith(']')) or (t.startswith('(') and t.endswith(')')):
        t = t[1:-1]
    parts = [p.strip() for p in t.split(',') if p.strip() != '']
    if len(parts) != 2:
        raise ValueError(f"invalid key: {s!r}")
    return (int(parts[0]), int(parts[1]))


def _num(x):
    if x is None:
        return None
    if isinstance(x, (int, Fraction)) and not isinstance(x, bool):
        return x
    # Fraction(str(x)) preserves exact JSON decimals (0.5 -> 1/2).
    return Fraction(str(x))


def _parse_problem(obj: dict) -> dict:
    """Convert the JSON problem dictionary to `raw` (tuple keys and exact values)."""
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
    """Serialize to JSON: Fraction -> exact string; tuple keys -> lists or strings."""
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
# Production API (importable by the dashboard)
# ─────────────────────────────────────────────────────────────────────────────
def solve(raw: dict) -> dict:
    """Exact optimum, verified against the independent reference layer."""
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
    """Classify and verify the load-bearing necessity of each transition."""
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
    """End-to-end verification with instance M-01 (expected exact cost 6)."""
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
    p = argparse.ArgumentParser(prog='aimip', description='Exact discrete optimization and attribution (HCMA)')
    p.add_argument('--selftest', action='store_true', help='run end-to-end verification and exit')
    sub = p.add_subparsers(dest='cmd', required=False)

    ps = sub.add_parser('solve', help='verified exact optimum')
    ps.add_argument('problem', help='problem JSON file')

    pn = sub.add_parser('necessity', help='load-bearing transitions (ablation and certificate)')
    pn.add_argument('problem', help='problem JSON file')

    pm = sub.add_parser('mobius', help='Möbius/Shapley attribution over a lattice')
    pm.add_argument('lattice', help='lattice JSON file')

    pc = sub.add_parser('mincut', help='minimum submodular binary energy (KZ)')
    pc.add_argument('problem', help='JSON file (nodes, D, T)')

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
