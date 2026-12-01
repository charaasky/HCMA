#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""experimento_mobius_candidato2.py — candidato (2) de la nota del hilo Möbius (convención estándar).

Pregunta: ¿la interacción de Möbius (Harsanyi estándar) de un costo aritmético natural
C(S) = f(∏_{p∈S} p) reproduce μ(n) = (-1)^ω(n)?

CONVENCIÓN DE SIGNO (importante):
  - Harsanyi estándar:   δ_S = Σ_{T⊆S} (-1)^{|S|-|T|} C(T),  con C(S) = Σ_{T⊆S} δ_T.
  - aimip_rp.mobius_decompose invierte g(S) = C(∅)-C(S) (los "ahorros"), NO C, y por tanto
    devuelve Δ_S = -δ_S para S≠∅. Su verify_mobius chequea Σ_{T⊆S} Δ_T = C(∅)-C(S) (consistente).

Resultado (negativo, verificado): las formas cerradas de δ_full son
  id→φ(n), sigma→n, phi→∏(p-2), d→1, one→0, omega→[k=1]
y NINGUNA reproduce μ(n)=(-1)^k. Se verifican con 0 fallos en todos los squarefree n<=N.

Uso:  cd architecture/scripts && python3 experimento_mobius_candidato2.py
"""
import os
import sys
from fractions import Fraction
from functools import reduce
from itertools import combinations

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)
import aimip_rp as A  # mobius_decompose + verify_mobius (v0.5)


def sieve(N):
    isp = [True] * (N + 1)
    isp[0] = isp[1] = False
    for i in range(2, int(N ** 0.5) + 1):
        if isp[i]:
            for j in range(i * i, N + 1, i):
                isp[j] = False
    return [i for i in range(2, N + 1) if isp[i]]


def distinct_primes(n, primes):
    out = []
    m = n
    for p in primes:
        if p * p > m:
            break
        if m % p == 0:
            out.append(p)
            m //= p
            if m % p == 0:
                return None  # no libre de cuadrados
    if m > 1:
        out.append(m)
    return out


def mu(n):
    ps = distinct_primes(n, primes)
    return 0 if ps is None else (-1) ** len(ps)


def phi(m):
    r = m
    x = m
    p = 2
    while p * p <= x:
        if x % p == 0:
            while x % p == 0:
                x //= p
            r -= r // p
        p += 1
    if x > 1:
        r -= r // x
    return r


def sigma(m):
    return sum(d for d in range(1, m + 1) if m % d == 0)


def prodp(S, ps):
    return reduce(lambda a, b: a * b, (ps[i] for i in S), 1)


def cost(name, S, ps):
    m = prodp(S, ps)  # m(∅) = 1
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


def std_harsanyi(lattice, full):
    """Dividendo de Harsanyi estándar: δ_S = Σ_{T⊆S} (-1)^{|S|-|T|} C(T)."""
    delta = {}
    for r in range(len(full) + 1):
        for S in combinations(full, r):
            s = Fraction(0)
            for r2 in range(len(S) + 1):
                for T in combinations(S, r2):
                    s += (-1) ** (len(S) - len(T)) * lattice[T]
            delta[S] = s
    return delta


# Formas cerradas (estándar) de δ_full para cada costo, sobre squarefree n.
def closed_form(name, ps):
    k = len(ps)
    if name == 'id':
        return Fraction(phi(reduce(lambda a, b: a * b, ps, 1)))
    if name == 'sigma':
        return Fraction(reduce(lambda a, b: a * b, ps, 1))  # = n
    if name == 'phi':
        return Fraction(reduce(lambda a, b: a * b, (p - 2 for p in ps), 1))  # ∏(p-2)
    if name == 'd':
        return Fraction(1)
    if name == 'one':
        return Fraction(0)
    if name == 'omega':
        return Fraction(1) if k == 1 else Fraction(0)
    raise ValueError(name)


N = 10000
primes = sieve(N)
COSTS = ['id', 'one', 'omega', 'd', 'phi', 'sigma']
results = {c: {'fail_closed': 0, 'match_mu': 0, 'total': 0} for c in COSTS}

for n in range(2, N + 1):
    ps = distinct_primes(n, primes)
    if ps is None:
        continue
    k = len(ps)
    full = tuple(range(k))
    subs = all_subsets(k)
    mubool = mu(n)

    for cname in COSTS:
        lattice = {S: cost(cname, S, ps) for S in subs}
        d_std = std_harsanyi(lattice, full)
        dfull = d_std[full]

        # aimip_rp: mobius_decompose devuelve -δ estándar (invierte g = C∅-C)
        d_aimip = A.mobius_decompose(lattice)
        assert A.verify_mobius(lattice, d_aimip), f"verify_mobius falló en n={n}, cost={cname}"
        assert d_aimip[full] == -dfull, f"signo Δ≠-δ en n={n}, cost={cname}"

        r = results[cname]
        r['total'] += 1
        if dfull != closed_form(cname, ps):
            r['fail_closed'] += 1
        if dfull == mubool:
            r['match_mu'] += 1

print(f"Squarefree n <= {N}. Formas cerradas de δ_full (estándar) verificadas:\n")
for cname in COSTS:
    r = results[cname]
    print(f"  cost={cname:6s}  fallos_forma_cerrada={r['fail_closed']:4d}/{r['total']}  "
          f"δ_full==μ(n)={r['match_mu']}/{r['total']}")

print("\nFormas cerradas: id→φ(n), sigma→n, phi→∏(p-2), d→1, one→0, omega→[k=1]")
print("(ninguna reproduce μ(n)=(-1)^k para todo n => candidato (2) negativo)")
