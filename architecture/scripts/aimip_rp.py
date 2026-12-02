#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Verified core with an independent reference layer over plain data (v1.0).

Changes from v0.5:
1. Infeasibility certificates contain verifiable arc-consistency traces or bounded exhaustive
   witnesses, instead of self-declared counts or mandatory enumeration of k**n assignments.
2. The independent reference ablation starts from raw data and does not share the classifier's
   ablation implementation.
3. The reference layer accepts a plain data dictionary rather than an Instance, making
   constructor normalization bugs observable.
4. Reachability implies feasibility: d_star=None means an infeasible assignment.
5. Validation checks completeness, non-negativity, acyclicity, booleans, and deterministic order.
6. E1 covers small and large values, asymmetry, and diagonal cases.
7. Necessity is explicitly tested as equivalent to frequency == 1.
8. The reference layer reconstructs data directly from raw input, independently of Instance.
"""
from fractions import Fraction
from itertools import product
from collections import deque
from numbers import Rational

SEARCH_CAP = 1 << 20          # enumeration search-space limit
CERT_ENUM_CAP = 1 << 14       # exhaustive certificate limit
MAX_OPTIMA = 10000

VALID_NECESSITY_STATUSES = {
    'NOT_APPLICABLE', 'GLOBAL_FEASIBILITY_NECESSITY',
    'OPTIMAL_NECESSITY', 'ABLATION_NO_INCREASE',
}


def _is_num(x):
    """Integer or Fraction, excluding bool (a subclass of int)."""
    return isinstance(x, (Fraction, int)) and not isinstance(x, bool)


def _is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)


# --------------------------------------------------------------------------
# Instance (production layer)
# --------------------------------------------------------------------------
class Instance:
    def __init__(self, n_nodes, states, D, c, w, adm, cost_function='direct',
                 admissibility='restricted', d_star=None, forbidden=()):
        if admissibility not in ('restricted', 'universal'):
            raise ValueError(f"invalid admissibility: {admissibility}")
        if cost_function not in ('direct', 'closure'):
            raise ValueError(f"invalid cost_function: {cost_function}")
        if not _is_int(n_nodes) or n_nodes <= 0:
            raise ValueError("n_nodes must be an integer > 0")
        if not isinstance(states, (list, tuple)) or len(states) == 0:
            raise ValueError("states cannot be empty")
        k = len(states)

        # --- D ---
        if len(D) != n_nodes:
            raise ValueError(f"D has {len(D)} rows, expected {n_nodes}")
        for v, row in enumerate(D):
            if len(row) != k:
                raise ValueError(f"D[{v}] has {len(row)} entries, expected {k}")
            for a in range(k):
                if not _is_num(row[a]):
                    raise ValueError(f"D[{v}][{a}] invalid type: {type(row[a])}")
                if row[a] < 0:
                    raise ValueError(f"D[{v}][{a}]={row[a]} < 0")

        # --- c: domain, type, sign, and completeness ---
        if not isinstance(c, dict):
            raise ValueError("c must be a dict")
        for key, val in c.items():
            if not (isinstance(key, tuple) and len(key) == 2):
                raise ValueError(f"invalid c key: {key}")
            a, b = key
            if not (_is_int(a) and _is_int(b) and 0 <= a < k and 0 <= b < k):
                raise ValueError(f"c[{a},{b}] outside the domain")
            if not _is_num(val):
                raise ValueError(f"c[{a},{b}] invalid type: {type(val)}")
            if val < 0:
                raise ValueError(f"c[{a},{b}]={val} < 0")
        for a in range(k):
            for b in range(k):
                if (a, b) not in c:
                    raise ValueError(f"missing c[{a},{b}]")

        # --- w: domain, type, sign, no self-loops, and acyclicity ---
        if not isinstance(w, dict):
            raise ValueError("w must be a dict")
        for key, val in w.items():
            if not (isinstance(key, tuple) and len(key) == 2):
                raise ValueError(f"invalid w key: {key}")
            u, v = key
            if not (_is_int(u) and _is_int(v) and 0 <= u < n_nodes and 0 <= v < n_nodes):
                raise ValueError(f"w[{u},{v}] outside the domain")
            if u == v:
                raise ValueError(f"w[{u},{v}] is a self-loop: the graph must be a DAG")
            if not _is_num(val):
                raise ValueError(f"w[{u},{v}] invalid type: {type(val)}")
            if val < 0:
                raise ValueError(f"w[{u},{v}]={val} < 0")
        indeg = [0] * n_nodes
        succ = [[] for _ in range(n_nodes)]
        for (u, v) in w:
            succ[u].append(v)
            indeg[v] += 1
        q = deque(i for i in range(n_nodes) if indeg[i] == 0)
        seen = 0
        while q:
            x = q.popleft()
            seen += 1
            for y in succ[x]:
                indeg[y] -= 1
                if indeg[y] == 0:
                    q.append(y)
        if seen != n_nodes:
            raise ValueError("w contains a cycle: the graph must be a DAG")

        # --- adm ---
        if admissibility == 'restricted':
            if not isinstance(adm, dict):
                raise ValueError("adm must be a dict in restricted mode")
            for e in w:
                if e not in adm:
                    raise ValueError(f"missing adm for edge {e}")
                for a in range(k):
                    for b in range(k):
                        if (a, b) not in adm[e]:
                            raise ValueError(f"missing adm{e}[{a},{b}]")
                        if not isinstance(adm[e][(a, b)], bool):
                            raise ValueError(f"adm{e}[{a},{b}] must be boolean")

        # --- d_star: domain, type, sign, and completeness ---
        if cost_function == 'closure':
            if not isinstance(d_star, dict):
                raise ValueError("cost_function=closure requires a d_star dict")
            for key, val in d_star.items():
                if not (isinstance(key, tuple) and len(key) == 2):
                    raise ValueError(f"invalid d_star key: {key}")
                a, b = key
                if not (_is_int(a) and _is_int(b) and 0 <= a < k and 0 <= b < k):
                    raise ValueError(f"d_star[{a},{b}] outside the domain")
                if val is not None:
                    if not _is_num(val):
                        raise ValueError(f"d_star[{a},{b}] invalid type: {type(val)}")
                    if val < 0:
                        raise ValueError(f"d_star[{a},{b}]={val} < 0")
            for a in range(k):
                for b in range(k):
                    if (a, b) not in d_star:
                        raise ValueError(f"missing d_star[{a},{b}]")

        # --- forbidden: deterministic iteration over the original sequence ---
        fb = []
        for f in (forbidden or ()):
            if not (isinstance(f, tuple) and len(f) == 4):
                raise ValueError(f"invalid forbidden entry: {f}")
            u, v, a, b = f
            if (u, v) not in w:
                raise ValueError(f"nonexistent forbidden edge: ({u},{v})")
            if not (0 <= a < k and 0 <= b < k):
                raise ValueError(f"forbidden transition outside the domain: ({a},{b})")
            fb.append(f)

        self.n, self.k, self.states = n_nodes, k, list(states)
        self.D = [list(r) for r in D]
        self.c, self.w = dict(c), dict(w)
        self.adm = {e: dict(m) for e, m in adm.items()} if isinstance(adm, dict) else {}
        self.cost_function, self.admissibility = cost_function, admissibility
        self.d_star = dict(d_star) if isinstance(d_star, dict) else None
        self.forbidden = frozenset(fb)

    # --- production layer: the verifier must not use these methods ---
    def transition_cost(self, a, b):
        if self.cost_function == 'direct':
            return self.c[(a, b)]
        return self.d_star[(a, b)]

    def is_admissible(self, u, v, a, b):
        if (u, v, a, b) in self.forbidden:
            return False
        if self.cost_function == 'closure' and self.d_star.get((a, b)) is None:
            return False
        if self.admissibility == 'universal':
            return True
        return self.adm[(u, v)][(a, b)]

    def evaluate(self, s):
        tot = Fraction(0)
        for v in range(self.n):
            tot += self.D[v][s[v]]
        for (u, v), wuv in self.w.items():
            tot += wuv * self.transition_cost(s[u], s[v])
        return tot

    def to_data(self):
        """Plain snapshot. The reference layer works only with this data."""
        return {
            'n': self.n, 'k': self.k, 'states': list(self.states),
            'D': [list(r) for r in self.D], 'c': dict(self.c), 'w': dict(self.w),
            'adm': {e: dict(m) for e, m in self.adm.items()},
            'cost_function': self.cost_function, 'admissibility': self.admissibility,
            'd_star': dict(self.d_star) if self.d_star is not None else None,
            'forbidden': frozenset(self.forbidden),
        }


# --------------------------------------------------------------------------
# Reference layer: plain data, without Instance methods
# --------------------------------------------------------------------------
def data_from_raw(raw):
    """Independently reconstruct the plain `data` snapshot from raw input.

    This parallel reference path bypasses Instance.__init__ and Instance.to_data(),
    so the verifier can detect constructor normalization bugs. `raw` contains n_nodes,
    states, D, c, w, adm, cost_function, admissibility, d_star, and forbidden.
    """
    states = list(raw['states'])
    return {
        'n': raw['n_nodes'], 'k': len(states), 'states': states,
        'D': [list(r) for r in raw['D']],
        'c': dict(raw['c']),
        'w': dict(raw['w']),
        'adm': {e: dict(m) for e, m in raw['adm'].items()},
        'cost_function': raw['cost_function'],
        'admissibility': raw['admissibility'],
        'd_star': dict(raw['d_star']) if raw.get('d_star') is not None else None,
        'forbidden': frozenset(raw.get('forbidden', ())),
    }


def ref_violation(data, s):
    """First violated constraint, or None. Verifiable content."""
    for (u, v) in data['w']:
        a, b = s[u], s[v]
        if (u, v, a, b) in data['forbidden']:
            return {'kind': 'forbidden', 'edge': [u, v], 'pair': [a, b]}
        if data['admissibility'] == 'restricted' and not data['adm'][(u, v)][(a, b)]:
            return {'kind': 'admissibility', 'edge': [u, v], 'pair': [a, b]}
        if data['cost_function'] == 'closure' and data['d_star'].get((a, b)) is None:
            return {'kind': 'unreachable', 'edge': [u, v], 'pair': [a, b]}
    return None


def reference_is_feasible(data, s):
    if len(s) != data['n']:
        return False
    if any(not (0 <= x < data['k']) for x in s):
        return False
    return ref_violation(data, s) is None


def reference_evaluate(data, s):
    if len(s) != data['n']:
        raise ValueError("assignment is incomplete")
    tot = Fraction(0)
    for v in range(data['n']):
        tot += data['D'][v][s[v]]
    for (u, v), wuv in data['w'].items():
        a, b = s[u], s[v]
        val = data['c'][(a, b)] if data['cost_function'] == 'direct' else data['d_star'][(a, b)]
        if val is None:
            raise ValueError(f"transition ({a},{b}) is unreachable")
        tot += wuv * val
    return tot


def ablate_reference(data, u, v, a, b):
    """Independent ablation: does not call `ablate`."""
    out = dict(data)
    out['D'] = [list(r) for r in data['D']]
    out['c'] = dict(data['c'])
    out['w'] = dict(data['w'])
    out['adm'] = {e: dict(m) for e, m in data['adm'].items()}
    out['d_star'] = dict(data['d_star']) if data['d_star'] is not None else None
    out['forbidden'] = frozenset(data['forbidden']) | {(u, v, a, b)}
    return out


class Solution:
    def __init__(self, status, cost=None, all_optima=(), truncated=False):
        self.status, self.cost = status, cost
        self.all_optima, self.truncated = list(all_optima), truncated


def enumerate_exact(inst):
    """Production solver: Cartesian product and Instance methods."""
    if inst.k ** inst.n > SEARCH_CAP:
        raise ValueError("search space exceeds SEARCH_CAP")
    best, opt, trunc = None, [], False
    for s in product(range(inst.k), repeat=inst.n):
        if not all(inst.is_admissible(u, v, s[u], s[v]) for (u, v) in inst.w):
            continue
        cst = inst.evaluate(s)
        if best is None or cst < best:
            best, opt, trunc = cst, [s], False
        elif cst == best:
            if len(opt) < MAX_OPTIMA:
                opt.append(s)
            else:
                trunc = True
    return Solution('INFEASIBLE') if best is None else Solution('OPTIMAL', best, opt, trunc)


def enumerate_exact_reference(data):
    """Verifier: incremental DFS over plain data and the reference layer.
    Its algorithm and evaluator differ from the solver."""
    n, k = data['n'], data['k']
    if k ** n > SEARCH_CAP:
        raise ValueError("search space exceeds SEARCH_CAP")
    edges = list(data['w'].keys())
    best, opt, trunc = [None], [], [False]
    s = [0] * n

    def _partial_bad(ss, u, v):
        a, b = ss[u], ss[v]
        if (u, v, a, b) in data['forbidden']:
            return True
        if data['admissibility'] == 'restricted' and not data['adm'][(u, v)][(a, b)]:
            return True
        if data['cost_function'] == 'closure' and data['d_star'].get((a, b)) is None:
            return True
        return False

    def rec(i):
        if i == n:
            cst = reference_evaluate(data, tuple(s))
            if best[0] is None or cst < best[0]:
                best[0] = cst
                opt.clear()
                opt.append(tuple(s))
                trunc[0] = False
            elif cst == best[0]:
                if len(opt) < MAX_OPTIMA:
                    opt.append(tuple(s))
                else:
                    trunc[0] = True
            return
        for a in range(k):
            s[i] = a
            ok = True
            for (u, v) in edges:
                if u <= i and v <= i and _partial_bad(s, u, v):
                    ok = False
                    break
            if ok:
                rec(i + 1)
        s[i] = 0

    rec(0)
    return Solution('INFEASIBLE') if best[0] is None else Solution('OPTIMAL', best[0], opt, trunc[0])


def ablate(inst, u, v, a, b):
    """Production ablation (used only by the classifier)."""
    return Instance(inst.n, inst.states, inst.D, inst.c, inst.w, inst.adm,
                    inst.cost_function, inst.admissibility, inst.d_star,
                    tuple(inst.forbidden) + ((u, v, a, b),))


# --------------------------------------------------------------------------
# Infeasibility certificates with verifiable content
# --------------------------------------------------------------------------
def _allowed_pairs(data, e):
    u, v = e
    out = set()
    for a in range(data['k']):
        for b in range(data['k']):
            s = [0] * data['n']
            s[u], s[v] = a, b
            if (u, v, a, b) in data['forbidden']:
                continue
            if data['admissibility'] == 'restricted' and not data['adm'][e][(a, b)]:
                continue
            if data['cost_function'] == 'closure' and data['d_star'].get((a, b)) is None:
                continue
            out.add((a, b))
    return out


def ac3_certificate(data):
    """Arc-consistency trace that empties a domain. Polynomial and replayable.
    Sound (never certifies a feasible instance); incomplete (may find nothing)."""
    n, k = data['n'], data['k']
    dom = [set(range(k)) for _ in range(n)]
    allowed = {e: _allowed_pairs(data, e) for e in data['w']}
    steps = []
    queue = deque()
    for (u, v) in data['w']:
        queue.append((u, v, 'fwd'))
        queue.append((v, u, 'rev'))
    while queue:
        x, y, dirn = queue.popleft()
        e = (x, y) if dirn == 'fwd' else (y, x)
        pairs = allowed[e]
        removed = []
        for a in sorted(dom[x]):
            if dirn == 'fwd':
                sup = any((a, b) in pairs for b in dom[y])
            else:
                sup = any((b, a) in pairs for b in dom[y])
            if not sup:
                steps.append({'node': x, 'value': a, 'edge': list(e),
                              'direction': dirn, 'support': sorted(dom[y])})
                removed.append(a)
        if removed:
            for a in removed:
                dom[x].discard(a)
            if not dom[x]:
                return {'proof_type': 'ARC_CONSISTENCY', 'steps': steps, 'emptied_node': x}
            for (u, v) in data['w']:
                if v == x and u != y:
                    queue.append((u, v, 'fwd'))
                if u == x and v != y:
                    queue.append((u, v, 'rev'))
    return None


def exhaustive_certificate(data):
    """Fallback: one concrete violation per assignment, with an explicit limit."""
    space = data['k'] ** data['n']
    if space > CERT_ENUM_CAP:
        return None
    wit = []
    for s in product(range(data['k']), repeat=data['n']):
        v = ref_violation(data, s)
        if v is None:
            return None                      # a feasible assignment exists: not infeasible
        wit.append({'assignment': list(s), 'violates': v})
    return {'proof_type': 'EXHAUSTIVE_WITNESSES', 'space': space, 'witnesses': wit}


def infeasibility_certificate(data):
    return ac3_certificate(data) or exhaustive_certificate(data)


def verify_certificate(data, cert):
    if cert is None:
        return ['falta certificado de infactibilidad']
    pt = cert.get('proof_type')
    if pt == 'ARC_CONSISTENCY':
        return _verify_arc(data, cert)
    if pt == 'EXHAUSTIVE_WITNESSES':
        return _verify_exhaustive(data, cert)
    return [f"proof_type desconocido o no verificable: {pt}"]


def _verify_arc(data, cert):
    errs = []
    dom = [set(range(data['k'])) for _ in range(data['n'])]
    allowed = {e: _allowed_pairs(data, e) for e in data['w']}
    for i, st in enumerate(cert.get('steps', [])):
        x, a = st['node'], st['value']
        e, dirn = tuple(st['edge']), st['direction']
        if e not in allowed:
            errs.append(f"step {i}: edge {e} does not exist")
            continue
        y = e[1] if dirn == 'fwd' else e[0]
        if a not in dom[x]:
            errs.append(f"step {i}: value {a} is no longer in dom[{x}]")
            continue
        if set(st['support']) != dom[y]:
            errs.append(f"step {i}: declared support != current domain of {y}")
        for b in st['support']:
            pair = (a, b) if dirn == 'fwd' else (b, a)
            if pair in allowed[e]:
                errs.append(f"step {i}: {pair} is support on {e}")
                break
        dom[x].discard(a)
    node = cert.get('emptied_node')
    if node is None or not (0 <= node < data['n']) or dom[node]:
        errs.append(f"the domain of {node} was not empty after replay")
    return errs


def _verify_exhaustive(data, cert):
    errs = []
    space = data['k'] ** data['n']
    if cert.get('space') != space:
        errs.append("declared space is incorrect")
    wit = cert.get('witnesses', [])
    if len(wit) != space:
        errs.append(f"incomplete coverage: {len(wit)} of {space}")
    seen = set()
    for i, w in enumerate(wit):
        s = tuple(w['assignment'])
        if len(s) != data['n'] or any(not (0 <= x < data['k']) for x in s):
            errs.append(f"witness {i}: assignment outside the domain")
            continue
        if s in seen:
            errs.append(f"witness {i}: duplicate assignment {s}")
        seen.add(s)
        real = ref_violation(data, s)
        if real is None:
            errs.append(f"witness {i}: {s} is feasible")
        elif real != w['violates']:
            errs.append(f"witness {i}: declared violation {w['violates']} != actual {real}")
    if len(seen) != space:
        errs.append("witness set does not cover the space")
    return errs


# --------------------------------------------------------------------------
# Necessity classification and verification
# --------------------------------------------------------------------------
def classify_necessity(inst, u, v, a, b):
    orig = enumerate_exact(inst)
    if orig.status != 'OPTIMAL':
        return {'status': 'NOT_APPLICABLE', 'witness': None,
                'ablated_cost': None, 'infeasibility_certificate': None}
    ab_sol = enumerate_exact(ablate(inst, u, v, a, b))
    if ab_sol.status == 'INFEASIBLE':
        cert = infeasibility_certificate(ablate_reference(inst.to_data(), u, v, a, b))
        return {'status': 'GLOBAL_FEASIBILITY_NECESSITY', 'witness': None,
                'ablated_cost': None, 'infeasibility_certificate': cert}
    if ab_sol.cost < orig.cost:
        raise AssertionError(f"monotonicity violated: {ab_sol.cost} < {orig.cost}")
    if ab_sol.cost > orig.cost:
        return {'status': 'OPTIMAL_NECESSITY', 'witness': None,
                'ablated_cost': ab_sol.cost, 'infeasibility_certificate': None}
    return {'status': 'ABLATION_NO_INCREASE',
            'witness': ab_sol.all_optima[0] if ab_sol.all_optima else None,
            'ablated_cost': ab_sol.cost, 'infeasibility_certificate': None}


def verify_necessity(data, u, v, a, b, result):
    """Independent: accepts plain `data` from data_from_raw, not an Instance.
    Uses ablate_reference and enumerate_exact_reference."""
    st = result.get('status')
    if st not in VALID_NECESSITY_STATUSES:
        return [f"estado desconocido: {st}"]
    orig = enumerate_exact_reference(data)
    if st == 'NOT_APPLICABLE':
        return [] if orig.status != 'OPTIMAL' else ["NOT_APPLICABLE pero original factible"]
    if orig.status != 'OPTIMAL':
        return [f"estado {st} pero original {orig.status}"]

    ab_data = ablate_reference(data, u, v, a, b)
    ab = enumerate_exact_reference(ab_data)
    errs = []
    if ab.status == 'OPTIMAL' and ab.cost < orig.cost:
        errs.append(f"monotonicity violated: {ab.cost} < {orig.cost}")

    if st == 'GLOBAL_FEASIBILITY_NECESSITY':
        if ab.status != 'INFEASIBLE':
            errs.append(f"ablated is feasible with cost {ab.cost}")
        errs += verify_certificate(ab_data, result.get('infeasibility_certificate'))
        return errs

    if st == 'OPTIMAL_NECESSITY':
        if ab.status != 'OPTIMAL':
            errs.append(f"ablated={ab.status}")
        elif ab.cost <= orig.cost:
            errs.append(f"ablated={ab.cost} <= orig={orig.cost}")
        exp = ab.cost if ab.status == 'OPTIMAL' else None
        if result.get('ablated_cost') != exp:
            errs.append(f"reported ablated_cost={result.get('ablated_cost')} != {exp}")
        return errs

    # ABLATION_NO_INCREASE
    if ab.status != 'OPTIMAL':
        return errs + [f"ablated={ab.status}"]
    if ab.cost != orig.cost:
        errs.append(f"ablated={ab.cost} != orig={orig.cost}")
    w = result.get('witness')
    if w is None:
        return errs + ["NO_INCREASE sin witness"]
    if not reference_is_feasible(data, w):
        errs.append("infeasible witness (reference layer)")
    if (w[u], w[v]) == (a, b):
        errs.append("witness uses the ablated transition")
    if reference_evaluate(data, w) != orig.cost:
        errs.append(f"witness cost={reference_evaluate(data, w)} != {orig.cost}")
    return errs


def verify_optimal_solution(data, sol):
    errs = []
    for s in sol.all_optima:
        if not reference_is_feasible(data, s):
            errs.append(f"infeasible: {s}")
        elif reference_evaluate(data, s) != sol.cost:
            errs.append(f"inconsistent cost for {s}")
    indep = enumerate_exact_reference(data)
    if indep.status != sol.status:
        return errs + [f"status: verif={indep.status}, solver={sol.status}"]
    if indep.cost != sol.cost:
        errs.append(f"optimum: verifier={indep.cost}, solver={sol.cost}")
    if not sol.truncated and indep.status == 'OPTIMAL':
        if set(indep.all_optima) != set(sol.all_optima):
            errs.append("optimal sets differ")
    return errs


def presence_and_frequency(inst, sol, u, v, a, b):
    """Requires complete Opt(C). Necessity ⟺ frequency == 1; presence ⟺ > 0."""
    if sol.status != 'OPTIMAL' or sol.truncated or not sol.all_optima:
        return None
    total = len(sol.all_optima)
    count = sum(1 for s in sol.all_optima if (s[u], s[v]) == (a, b))
    return {'presence': count > 0, 'frequency': Fraction(count, total),
            'count': count, 'total': total}


# --------------------------------------------------------------------------
# Metric closure
# --------------------------------------------------------------------------
def compute_closure(c, k, symmetrize=None):
    """Floyd–Warshall over c. d*[a,a]=0 by convention.
    symmetrize=None gives directed closure, which may be asymmetric and is not a metric.
    symmetrize='min' symmetrizes using the minimum (a lower bound)."""
    if symmetrize not in (None, 'min'):
        raise ValueError(f"invalid symmetrize: {symmetrize}")
    d = [[None] * k for _ in range(k)]
    for a in range(k):
        for b in range(k):
            d[a][b] = Fraction(c[(a, b)])
    for a in range(k):
        d[a][a] = Fraction(0)
    for m in range(k):
        for a in range(k):
            for b in range(k):
                if d[a][m] is None or d[m][b] is None:
                    continue
                cand = d[a][m] + d[m][b]
                if d[a][b] is None or cand < d[a][b]:
                    d[a][b] = cand
    if symmetrize == 'min':
        for a in range(k):
            for b in range(a + 1, k):
                x, y = d[a][b], d[b][a]
                v = x if y is None else (y if x is None else min(x, y))
                d[a][b] = d[b][a] = v
    return {(a, b): d[a][b] for a in range(k) for b in range(k)}


def verify_closure(c, d, k, symmetrize=None):
    errs = []
    for key in d:
        if not (isinstance(key, tuple) and len(key) == 2):
            errs.append(f"key {key} has an invalid shape")
            continue
        a, b = key
        if not (0 <= a < k and 0 <= b < k):
            errs.append(f"d*{list(key)} outside the domain")
    exp = compute_closure(c, k, symmetrize)
    for (a, b), val in exp.items():
        if (a, b) not in d:
            errs.append(f"missing d*[{a},{b}]")
        elif d[(a, b)] != val:
            errs.append(f"d*[{a},{b}]={d[(a, b)]} != expected {val}")
    return errs


# ---------------------------------------------------------------------------
# Topological greedy solver (production heuristic adapted to the v0.6 API)
# ---------------------------------------------------------------------------
def validate_topological_order(inst, order):
    if len(order) != inst.n or set(order) != set(range(inst.n)):
        raise ValueError(f"invalid order: {order}")
    pos = {v: i for i, v in enumerate(order)}
    for (u, v) in inst.w:
        if pos[u] >= pos[v]:
            raise ValueError(f"order is not topological: {u}->{v}")


def greedy_topological(inst, topo_order):
    validate_topological_order(inst, topo_order)
    preds = {v: [] for v in range(inst.n)}
    for (u, v) in inst.w:
        preds[v].append(u)
    assignment = {}
    for v in topo_order:
        assigned_preds = preds[v]
        best = None
        best_cost = None
        for a in range(inst.k):
            if not all(inst.is_admissible(p, v, assignment[p], a) for p in assigned_preds):
                continue
            cost = inst.D[v][a] + sum(
                (inst.w[(p, v)] * inst.transition_cost(assignment[p], a) for p in assigned_preds),
                Fraction(0),
            )
            if best_cost is None or cost < best_cost:
                best_cost = cost
                best = a
        if best is None:
            return None
        assignment[v] = best
    result = tuple(assignment[v] for v in range(inst.n))
    if not all(inst.is_admissible(u, v, result[u], result[v]) for (u, v) in inst.w):
        raise AssertionError(f"greedy produced an infeasible assignment: {result}")
    return result


# ---------------------------------------------------------------------------
# Möbius
# ---------------------------------------------------------------------------
def _subsets(S):
    S = tuple(S)
    out = [()]
    for x in S:
        out += [s + (x,) for s in out]
    return out


def mobius_decompose(lattice):
    """Decompose the gain g(S) = C_∅ - C_S, rather than C directly.

    Return Δ_S = Σ_{T⊆S} (-1)^(|S|-|T|) g(T), so Σ_{T⊆S} Δ_T = g(S) = C_∅ - C_S.
    Sign convention: this is not the standard Harsanyi dividend
    δ_S = Σ_{T⊆S} (-1)^(|S|-|T|) C(T), where C(S) = Σ_{T⊆S} δ_T.
    Here Δ_S = -δ_S for S ≠ ∅ and Δ_∅ = 0. verify_mobius reconstructs g, not C.
    """
    for S, value in lattice.items():
        if value is None:
            raise ValueError(f"MOBIUS_NOT_APPLICABLE: C_{S} is infeasible")
    for S in lattice:
        for T in _subsets(S):
            if T not in lattice:
                raise ValueError(f"incomplete lattice: missing {T} ⊂ {S}")
    if () not in lattice:
        raise ValueError("MOBIUS_NOT_APPLICABLE: missing empty set")

    g = {S: lattice[()] - lattice[S] for S in lattice}
    g[()] = Fraction(0)

    deltas = {}
    for S in lattice:
        if S == ():
            deltas[S] = Fraction(0)
            continue
        deltas[S] = sum(
            ((-1) ** (len(S) - len(T))) * g[T] for T in _subsets(S)
        )
    return deltas


def verify_mobius(lattice, deltas):
    """
    Certify that deltas is the exact Möbius inversion of lattice:
      1. Both dictionaries have valid tuples of non-boolean integer indices without
         duplicate or unhashable elements.
      2. All values are integers or exact rationals (int | Rational, excluding bool).
      3. The Boolean 2^M lattice is complete and has a unique maximal element M.
      4. Exact reconstruction: g(S) = C_∅ - C_S = ∑_{T ⊆ S} Δ_T for every S ⊆ M.
    """
    if not isinstance(lattice, dict) or not isinstance(deltas, dict):
        return False

    def _is_valid_number(val):
        return isinstance(val, (int, Rational)) and not isinstance(val, bool)

    def _normalize_subset(S):
        if not isinstance(S, tuple):
            return None
        for elem in S:
            if not isinstance(elem, int) or isinstance(elem, bool):
                return None
        try:
            norm = tuple(sorted(S))
            if len(set(norm)) != len(norm):
                return None
        except (TypeError, ValueError):
            return None
        return norm

    normalized = {}
    for S, value in lattice.items():
        if not _is_valid_number(value):
            return False
        key = _normalize_subset(S)
        if key is None or key in normalized:
            return False
        normalized[key] = Fraction(value)

    norm_deltas = {}
    for S, value in deltas.items():
        if not _is_valid_number(value):
            return False
        key = _normalize_subset(S)
        if key is None or key in norm_deltas:
            return False
        norm_deltas[key] = Fraction(value)

    if () not in normalized:
        return False

    max_len = max(len(S) for S in normalized)
    maximals = [S for S in normalized if len(S) == max_len]
    if len(maximals) != 1:
        return False
    full = maximals[0]

    expected_subsets = set(_subsets(full))
    if set(normalized.keys()) != expected_subsets:
        return False
    if set(norm_deltas.keys()) != expected_subsets:
        return False

    if norm_deltas[()] != Fraction(0):
        return False

    for S in expected_subsets:
        g_expected = normalized[()] - normalized[S]
        g_reconstructed = sum((norm_deltas[T] for T in _subsets(S)), Fraction(0))
        if g_reconstructed != g_expected:
            return False

    return True


# ---------------------------------------------------------------------------
# Submodular binary min-cut (B-01)
# ---------------------------------------------------------------------------
def _max_flow(cap, s, t, n):
    flow = [[Fraction(0)] * n for _ in range(n)]
    total = Fraction(0)
    while True:
        parent = [-1] * n
        parent[s] = s
        q = [s]
        while q and parent[t] == -1:
            u = q.pop(0)
            for v in range(n):
                if parent[v] == -1 and cap[u][v] - flow[u][v] > 0:
                    parent[v] = u
                    q.append(v)
        if parent[t] == -1:
            break
        aug = None
        v = t
        while v != s:
            u = parent[v]
            r = cap[u][v] - flow[u][v]
            aug = r if aug is None else min(aug, r)
            v = u
        v = t
        while v != s:
            u = parent[v]
            flow[u][v] += aug
            flow[v][u] -= aug
            v = u
        total += aug
    return total


def mincut_binary_linear(D, T, nodes):
    """
    Reducción de Kolmogorov-Zabih (KZ) para DAG binario submodular mediante
    complemento global de etiquetas y_i = 1 - x_i:
      - Convención de corte: y_i = 0 en el lado fuente (S), y_i = 1 en sumidero (Tn).
      - Un arco dirigido u -> v se corta cuando u ∈ S (y_u = 0) y v ∈ Tn (y_v = 1).
      - Bajo y_i = 1 - x_i, el término residual -Dk * x_i * (1 - x_j) = -Dk * (1 - y_i) * y_j
        se corta precisamente cuando y_i = 0 y y_j = 1, es decir, arco cap[i][j] += -Dk.
      - Análogamente, los coeficientes unarios quedan mapeados bajo y_i = 1 - x_i.

    Contrato de salida:
      Devuelve EXCLUSIVAMENTE el valor mínimo escalar (Fraction) de la energía global.
      No extrae ni devuelve asignaciones (si se extrajera un corte en el futuro,
      deberá aplicarse x_i = 1 - y_i).
    """
    n_vars = len(nodes)
    idx = {v: i + 1 for i, v in enumerate(nodes)}
    N = n_vars + 2
    S, Tn = 0, n_vars + 1
    cap = [[Fraction(0)] * N for _ in range(N)]
    const = Fraction(0)
    for v in nodes:
        i = idx[v]
        c0, c1 = D[v]
        const += min(c0, c1)
        if c1 > c0:
            cap[i][Tn] += c1 - c0
        elif c0 > c1:
            cap[S][i] += c0 - c1
    for (u, v), (V00, V01, V10, V11) in T.items():
        i, j = idx[u], idx[v]
        A, B, C, Dk = V00, V10 - V00, V01 - V00, V11 - V10 - V01 + V00
        if Dk > 0:
            raise ValueError(f"non-submodular term on edge {u}->{v}: Dk={Dk} > 0")
        const += A
        if B + Dk >= 0:
            cap[i][Tn] += B + Dk
        else:
            cap[S][i] += -(B + Dk)
            const += (B + Dk)
        if C >= 0:
            cap[j][Tn] += C
        else:
            cap[S][j] += -C
            const += C
        cap[i][j] += -Dk
    return const + _max_flow(cap, S, Tn, N)


# ===========================================================================
# Suite v0.6
# ===========================================================================
def _raw(D, c, w, adm=None, cost_function='direct', admissibility='restricted', d_star=None, forbidden=()):
    k = len(D[0])
    if adm is None:
        adm = {e: {(a, b): True for a in range(k) for b in range(k)} for e in w}
    return {
        'n_nodes': len(D), 'states': [f'S{i}' for i in range(k)],
        'D': [list(r) for r in D], 'c': dict(c), 'w': dict(w),
        'adm': {e: dict(m) for e, m in adm.items()},
        'cost_function': cost_function, 'admissibility': admissibility,
        'd_star': dict(d_star) if d_star is not None else None,
        'forbidden': tuple(forbidden),
    }


def _inst_from_raw(raw):
    return Instance(raw['n_nodes'], raw['states'], raw['D'], raw['c'], raw['w'], raw['adm'],
                    raw['cost_function'], raw['admissibility'], raw['d_star'], raw['forbidden'])


def _inst(D, c, w, adm=None, **kw):
    return _inst_from_raw(_raw(D, c, w, adm, **kw))


def _mk(D, c, w, adm=None, **kw):
    """Fixture: return (raw, inst) to exercise the independent path."""
    raw = _raw(D, c, w, adm, **kw)
    return raw, _inst_from_raw(raw)


def test_multiple_optima_partial_necessity():
    D = [[Fraction(0), Fraction(0)], [Fraction(0), Fraction(10)], [Fraction(0), Fraction(10)]]
    c = {(a, b): Fraction(0) for a in range(2) for b in range(2)}
    w = {(0, 1): Fraction(1), (1, 2): Fraction(1)}
    raw, inst = _mk(D, c, w, cost_function='direct', admissibility='universal')
    orig = enumerate_exact(inst)
    assert orig.cost == 0 and set(orig.all_optima) == {(0, 0, 0), (1, 0, 0)}
    assert not verify_optimal_solution(data_from_raw(raw), orig)
    for (a, b), wit in (((1, 0), (0, 0, 0)), ((0, 0), (1, 0, 0))):
        r = classify_necessity(inst, 0, 1, a, b)
        assert r['status'] == 'ABLATION_NO_INCREASE' and r['witness'] == wit
        assert not verify_necessity(data_from_raw(raw), 0, 1, a, b, r)
        pf = presence_and_frequency(inst, orig, 0, 1, a, b)
        assert pf['presence'] and pf['frequency'] == Fraction(1, 2)
        # (7) the explicit equivalence:
        assert (pf['frequency'] == 1) == (r['status'] != 'ABLATION_NO_INCREASE')


def test_global_necessity_and_certificate():
    D = [[Fraction(0)] * 2 for _ in range(2)]
    c = {(a, b): Fraction(0) for a in range(2) for b in range(2)}
    w = {(0, 1): Fraction(1)}
    adm = {(0, 1): {(0, 0): True, (0, 1): False, (1, 0): False, (1, 1): False}}
    raw, inst = _mk(D, c, w, adm)
    r = classify_necessity(inst, 0, 1, 0, 0)
    assert r['status'] == 'GLOBAL_FEASIBILITY_NECESSITY'
    cert = r['infeasibility_certificate']
    assert cert['proof_type'] == 'ARC_CONSISTENCY'
    assert not verify_necessity(data_from_raw(raw), 0, 1, 0, 0, r)
    # (1) old self-declared certificate: rejected
    fake = {'proof_type': 'EXHAUSTIVE_ENUMERATION', 'assignment_space_size': 4,
            'assignments_checked': 4, 'feasible_assignments_found': 0}
    assert verify_necessity(data_from_raw(raw), 0, 1, 0, 0, dict(r, infeasibility_certificate=fake))
    # truncated trace: detected
    broken = dict(cert, steps=cert['steps'][:-1])
    assert verify_necessity(data_from_raw(raw), 0, 1, 0, 0, dict(r, infeasibility_certificate=broken))


def test_ablation_independence():
    """(2) the verifier still detects a broken `ablate`."""
    global ablate
    D = [[Fraction(0)] * 2 for _ in range(2)]
    c = {(a, b): Fraction(0) for a in range(2) for b in range(2)}
    w = {(0, 1): Fraction(1)}
    adm = {(0, 1): {(0, 0): True, (0, 1): False, (1, 0): False, (1, 1): False}}
    raw, inst = _mk(D, c, w, adm)
    good = ablate
    try:
        ablate = lambda i, u, v, a, b: i          # simulated bug: does not ablate
        r = classify_necessity(inst, 0, 1, 0, 0)
        assert verify_necessity(data_from_raw(raw), 0, 1, 0, 0, r), "el verificador no detectó ablate roto"
    finally:
        ablate = good


def test_e1_closure_variants():
    c = {(0, 0): Fraction(0), (0, 1): Fraction(1), (0, 2): Fraction(5),
         (1, 0): Fraction(1), (1, 1): Fraction(0), (1, 2): Fraction(1),
         (2, 0): Fraction(5), (2, 1): Fraction(1), (2, 2): Fraction(0)}
    d = compute_closure(c, 3)
    assert d[(0, 2)] == 2
    m = dict(d); del m[(0, 2)]
    assert any("d*[0,2]" in e for e in verify_closure(c, m, 3))
    x = dict(d); x[(0, 5)] = Fraction(0)
    assert any("outside the domain" in e for e in verify_closure(c, x, 3))
    hi = dict(d); hi[(0, 2)] = Fraction(7)
    assert any("d*[0,2]=7" in e for e in verify_closure(c, hi, 3))
    lo = dict(d); lo[(0, 2)] = Fraction(1)          # unsafe direction
    assert any("d*[0,2]=1" in e for e in verify_closure(c, lo, 3))
    nn = dict(d); nn[(0, 2)] = None
    assert any("d*[0,2]" in e for e in verify_closure(c, nn, 3))
    dg = dict(d); dg[(1, 1)] = Fraction(3)
    assert any("d*[1,1]" in e for e in verify_closure(c, dg, 3))


def test_asymmetric_closure():
    c = {(0, 0): Fraction(0), (0, 1): Fraction(1), (1, 0): Fraction(7), (1, 1): Fraction(0)}
    directed = compute_closure(c, 2)
    assert directed[(0, 1)] == 1 and directed[(1, 0)] == 7      # asymmetric
    sym = compute_closure(c, 2, symmetrize='min')
    assert sym[(0, 1)] == sym[(1, 0)] == 1
    assert not verify_closure(c, sym, 2, symmetrize='min')
    assert verify_closure(c, sym, 2)                            # wrong rule → error


def test_unreachable_is_infeasible():
    D = [[Fraction(0)] * 2 for _ in range(2)]
    c = {(a, b): Fraction(0) for a in range(2) for b in range(2)}
    ds = {(a, b): (None if a != b else Fraction(0)) for a in range(2) for b in range(2)}
    w = {(0, 1): Fraction(1)}
    raw, inst = _mk(D, c, w, cost_function='closure', admissibility='universal', d_star=ds)
    sol = enumerate_exact(inst)
    assert sol.status == 'OPTIMAL' and set(sol.all_optima) == {(0, 0), (1, 1)}
    assert not verify_optimal_solution(data_from_raw(raw), sol)               # (4) does not crash


def test_validation_rejects():
    c = {(a, b): Fraction(0) for a in range(2) for b in range(2)}
    w = {(0, 1): Fraction(1)}
    D = [[Fraction(0)] * 2 for _ in range(2)]
    bad = []
    bad.append(lambda: _inst([[True, Fraction(0)], [Fraction(0), Fraction(0)]], c, w))
    cm = dict(c); del cm[(1, 1)]
    bad.append(lambda: _inst(D, cm, w))
    bad.append(lambda: _inst(D, c, {(0, 1): Fraction(1), (1, 0): Fraction(1)}))
    bad.append(lambda: _inst(D, c, {(0, 0): Fraction(1)}))
    ds = dict(c); ds[(0, 1)] = Fraction(-1)
    bad.append(lambda: _inst(D, c, w, cost_function='closure',
                             admissibility='universal', d_star=ds))
    dsm = dict(c); del dsm[(1, 0)]
    bad.append(lambda: _inst(D, c, w, cost_function='closure',
                             admissibility='universal', d_star=dsm))
    for f in bad:
        try:
            f()
        except ValueError:
            continue
        raise AssertionError("validation accepted an invalid instance")


# ===========================================================================
# Shared fixture helpers (M-01)
# ===========================================================================
def _states3():
    return ['A', 'B', 'C']


def _c_m01():
    return {
        (0, 0): Fraction(0), (0, 1): Fraction(1), (0, 2): Fraction(3),
        (1, 0): Fraction(1), (1, 1): Fraction(0), (1, 2): Fraction(1),
        (2, 0): Fraction(3), (2, 1): Fraction(1), (2, 2): Fraction(0),
    }


def _D_m01():
    return [
        [Fraction(6), Fraction(1), Fraction(2)],
        [Fraction(3), Fraction(5), Fraction(2)],
        [Fraction(0), Fraction(0), Fraction(4)],
    ]


def _adm_m01():
    return {
        (0, 1): {(0, 0): True,  (0, 1): True,  (0, 2): True,
                 (1, 0): True,  (1, 1): True,  (1, 2): True,
                 (2, 0): False, (2, 1): True,  (2, 2): True},
        (1, 2): {(0, 0): False, (0, 1): True,  (0, 2): True,
                 (1, 0): False, (1, 1): True,  (1, 2): False,
                 (2, 0): True,  (2, 1): False, (2, 2): True},
    }


def _build_m01(cost_function, admissibility, d_star):
    return Instance(3, _states3(), _D_m01(), _c_m01(),
                    {(0, 1): Fraction(1), (1, 2): Fraction(1)},
                    _adm_m01(), cost_function, admissibility, d_star)


def test_greedy_topological():
    c = _c_m01()
    d_star = compute_closure(c, 3)
    inst00 = _build_m01('direct', 'restricted', d_star)
    g = greedy_topological(inst00, [0, 1, 2])
    assert g == (1, 2, 0) and inst00.evaluate(g) == Fraction(7)
    try:
        greedy_topological(inst00, [1, 0, 2])
        assert False, "Debió rechazar orden no topológico"
    except ValueError:
        pass


def test_mobius_decompose():
    c = _c_m01()
    d_star = compute_closure(c, 3)
    C00 = enumerate_exact(_build_m01('direct', 'restricted', d_star))
    C10 = enumerate_exact(_build_m01('direct', 'universal', d_star))
    C01 = enumerate_exact(_build_m01('closure', 'restricted', d_star))
    C11 = enumerate_exact(_build_m01('closure', 'universal', d_star))
    lattice = {(): C00.cost, (1,): C10.cost, (2,): C01.cost, (1, 2): C11.cost}
    deltas = mobius_decompose(lattice)
    assert verify_mobius(lattice, deltas)
    assert deltas[(1,)] == 1 and deltas[(2,)] == 0 and deltas[(1, 2)] == 0

    # reject a lattice containing None or missing entries
    try:
        mobius_decompose({(): Fraction(5), (1,): None})
        assert False, "Debió rechazar valor None"
    except ValueError:
        pass
    try:
        mobius_decompose({(): Fraction(5), (1, 2): Fraction(3)})
        assert False, "Debió rechazar retículo incompleto"
    except ValueError:
        pass

    # detect individual altered coefficients even when their sum matches
    lat_2 = {(): Fraction(10), (1,): Fraction(7), (2,): Fraction(6), (1, 2): Fraction(2)}
    deltas_ok = mobius_decompose(lat_2)
    assert verify_mobius(lat_2, deltas_ok)
    deltas_compensated = dict(deltas_ok)
    deltas_compensated[(1,)] += Fraction(1)
    deltas_compensated[(2,)] -= Fraction(1)
    assert not verify_mobius(lat_2, deltas_compensated)


def test_b01_mincut():
    D = {0: (Fraction(0), Fraction(5)),
         1: (Fraction(3), Fraction(0)),
         2: (Fraction(0), Fraction(3))}
    T = {(0, 1): (Fraction(0), Fraction(1), Fraction(2), Fraction(0)),
         (1, 2): (Fraction(0), Fraction(2), Fraction(1), Fraction(0))}
    for (u, v), (V00, V01, V10, V11) in T.items():
        assert V00 + V11 <= V01 + V10, f"no submodular en {u}->{v}"

    best = None
    for asg in product(range(2), repeat=3):
        cost = sum((D[i][asg[i]] for i in range(3)), Fraction(0))
        cost += T[(0, 1)][asg[0] * 2 + asg[1]]
        cost += T[(1, 2)][asg[1] * 2 + asg[2]]
        if best is None or cost < best:
            best = cost
    mc = mincut_binary_linear(D, T, [0, 1, 2])
    assert best == mc == Fraction(2)

    D_asym = {0: (Fraction(2), Fraction(0)),
              1: (Fraction(0), Fraction(3))}
    T_asym = {(0, 1): (Fraction(0), Fraction(7), Fraction(1), Fraction(0))}
    best_asym = None
    for asg in product(range(2), repeat=2):
        cost = D_asym[0][asg[0]] + D_asym[1][asg[1]] + T_asym[(0, 1)][asg[0] * 2 + asg[1]]
        if best_asym is None or cost < best_asym:
            best_asym = cost
    mc_asym = mincut_binary_linear(D_asym, T_asym, [0, 1])
    assert best_asym == mc_asym == Fraction(1)


def test_full_independence():
    """(8) the verifier does not depend on Instance.to_data; it uses data_from_raw(raw)."""
    D = [[Fraction(0)] * 2 for _ in range(2)]
    c = {(a, b): Fraction(0) for a in range(2) for b in range(2)}
    w = {(0, 1): Fraction(1)}
    raw, inst = _mk(D, c, w)
    sol = enumerate_exact(inst)
    r = classify_necessity(inst, 0, 1, 0, 0)

    original_to_data = Instance.to_data

    def _broken_to_data(self):
        raise RuntimeError("corrupted to_data: the verifier should not depend on it")

    try:
        Instance.to_data = _broken_to_data
        assert not verify_optimal_solution(data_from_raw(raw), sol)
        assert not verify_necessity(data_from_raw(raw), 0, 1, 0, 0, r)
    finally:
        Instance.to_data = original_to_data


if __name__ == '__main__':
    tests = [(name, fn) for name, fn in sorted(list(globals().items()))
             if name.startswith('test_') and callable(fn)]
    for name, fn in tests:
        fn()
        print(f"OK  {name}")
    print(f"AIMIP-RP v1.0 — complete suite ({len(tests)} tests) passed.")
