#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""experimento_mobius_candidato2.py — candidato (2) de la nota del hilo Möbius.

Pregunta: ¿la interacción de Möbius (retículo booleano) de un costo aritmético natural
C(S) = f(∏_{p∈S} p) reproduce μ(n) = (-1)^ω(n)?

Resultado (negativo, verificado): para squarefree n <= 1000 (607 números), ningún costo
natural (id, one, omega, d, phi, sigma) reproduce μ(n) para todo n. Razón estructural:
μ(n) es una paridad; los costos naturales son de cardinalidad (constante) o de magnitud
(valor de los primos). Ver: docs/nota_mobius_thread.md, sección 6.

Uso:  cd arquitectura/scripts && python3 experimento_mobius_candidato2.py
"""
import os
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from fractions import Fraction
from itertools import combinations

import aimip_rp as A  # mobius_decompose + verify_mobius (v0.5 congelado)


def sieve(N):
    """Primos <= N (criba de Eratóstenes)."""
    isp = [True] * (N + 1)
    isp[0] = isp[1] = False
    for i in range(2, int(N ** 0.5) + 1):
        if isp[i]:
            for j in range(i * i, N + 1, i):
                isp[j] = False
    return [i for i in range(2, N + 1) if isp[i]]


def distinct_primes(n, primes):
    """Factores primos distintos de n, o None si n no es libre de cuadrados."""
    out = []
    m = n
    for p in primes:
        if p * p > m:
            break
        if m % p == 0:
            out.append(p)
            m //= p
            if m % p == 0:
                return None  # factor al cuadrado
    if m > 1:
        out.append(m)
    return out


def mu(n):
    ps = distinct_primes(n, primes)
    if ps is None:
        return 0
    return (-1) ** len(ps)


def phi(n):
    r = n
    m = n
    for p in primes:
        if p * p > m:
            break
        if m % p == 0:
            while m % p == 0:
                m //= p
            r -= r // p
    if m > 1:
        r -= r // m
    return r


def sigma(n):
    s = 0
    for d in range(1, int(n ** 0.5) + 1):
        if n % d == 0:
            s += d
            if d != n // d:
                s += n // d
    return s


def prod(S, ps):
    m = 1
    for i in S:
        m *= ps[i]
    return m


def cost(name, S, ps):
    m = prod(S, ps)  # m(∅) = 1
    if name == 'id':
        return Fraction(m)
    if name == 'one':
        return Fraction(1)
    if name == 'omega':
        return Fraction(len(S))
    if name == 'd':
        return Fraction(2 ** len(S))
    if name == 'phi':
        return Fraction(phi(m))
    if name == 'sigma':
        return Fraction(sigma(m))
    raise ValueError(name)


def all_subsets(k):
    idx = tuple(range(k))
    out = []
    for r in range(k + 1):
        out += list(combinations(idx, r))
    return out


N = 1000
primes = sieve(N)
COSTS = ['id', 'one', 'omega', 'd', 'phi', 'sigma']
results = {c: {'match_mu': 0, 'total': 0, 'examples': []} for c in COSTS}

for n in range(2, N + 1):
    ps = distinct_primes(n, primes)
    if ps is None:
        continue  # solo libres de cuadrados
    k = len(ps)
    full = tuple(range(k))
    subs = all_subsets(k)
    mubool = mu(n)  # = (-1)^k para squarefree

    for cname in COSTS:
        lattice = {S: cost(cname, S, ps) for S in subs}
        deltas = A.mobius_decompose(lattice)
        assert A.verify_mobius(lattice, deltas), f"verify_mobius falló en n={n}, cost={cname}"
        dfull = deltas[full]
        r = results[cname]
        r['total'] += 1
        if dfull == mubool:
            r['match_mu'] += 1
            if len(r['examples']) < 5:
                r['examples'].append((n, ps, mubool, dfull))

print(f"Squarefree n <= {N} considerados. ¿Δ_full == μ(n)?\n")
for cname in COSTS:
    r = results[cname]
    print(f"  cost={cname:6s}  match_mu={r['match_mu']:4d}/{r['total']}  "
          f"(ejemplos: {r['examples'][:3]})")

print("\n=== Inspección fina sobre n=30 (primos 2,3,5; k=3) ===")
ps = [2, 3, 5]
k = 3
subs = all_subsets(k)
for cname in COSTS:
    lattice = {S: cost(cname, S, ps) for S in subs}
    deltas = A.mobius_decompose(lattice)
    print(f"  cost={cname:6s}  lattice(g)={ {str(s): str(lattice[s]) for s in sorted(lattice, key=lambda x: (len(x), x))} }")
    print(f"               Delta={ {str(s): str(deltas[s]) for s in sorted(deltas, key=lambda x: (len(x), x))} }  Δ_full={deltas[tuple(range(k))]}")
