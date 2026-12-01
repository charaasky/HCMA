#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Tests de la interfaz de producción aimip_cli (JSON round-trip + API de librería)."""
from fractions import Fraction

import aimip_cli as C


def _problem_json():
    return {
        'n_nodes': 3, 'states': ['A', 'B', 'C'],
        'D': [[6, 1, 2], [3, 5, 2], [0, 0, 4]],
        'c': {'0,0': 0, '0,1': 1, '0,2': 3, '1,0': 1, '1,1': 0, '1,2': 1,
              '2,0': 3, '2,1': 1, '2,2': 0},
        'w': {'0,1': 1, '1,2': 1},
        'adm': {'0,1': {'0,0': True, '0,1': True, '0,2': True, '1,0': True, '1,1': True, '1,2': True,
                        '2,0': False, '2,1': True, '2,2': True},
                '1,2': {'0,0': False, '0,1': True, '0,2': True, '1,0': False, '1,1': True, '1,2': False,
                        '2,0': True, '2,1': False, '2,2': True}},
        'cost_function': 'direct', 'admissibility': 'restricted',
    }


def test_json_roundtrip_solve():
    raw = C._parse_problem(_problem_json())
    s = C.solve(raw)
    assert s['status'] == 'OPTIMAL' and s['cost'] == Fraction(6) and s['verified']
    assert len(s['all_optima']) == 2


def test_necessity_all_verified():
    raw = C._parse_problem(_problem_json())
    n = C.necessity(raw)
    assert n['original_status'] == 'OPTIMAL'
    assert len(n['transitions']) == 18
    assert all(t['verified'] for t in n['transitions'])


def test_mobius_json():
    lat = C._parse_lattice({'': 6, '1': 5, '2': 6, '1,2': 5})
    m = C.mobius(lat)
    assert m['verified'] and m['deltas'][(1,)] == Fraction(1) and m['deltas'][(2,)] == Fraction(0)


def test_mincut_json():
    obj = {'nodes': [0, 1, 2], 'D': {'0': [0, 5], '1': [3, 0], '2': [0, 3]},
           'T': {'0,1': [0, 1, 2, 0], '1,2': [0, 2, 1, 0]}}
    assert C.mincut(obj)['min_energy'] == Fraction(2)


def test_serialization():
    assert C._ser(Fraction(1, 2)) == '1/2'
    assert C._ser({'cost': Fraction(6)}) == {'cost': '6'}


if __name__ == '__main__':
    for name, fn in sorted(list(globals().items())):
        if name.startswith('test_') and callable(fn):
            fn()
            print(f'OK  {name}')
    print('test_aimip_cli: OK')
