"""
AIMIP-RP v0.5 — Enumerador fase sintética con Fraction exacto.

Alcance y perímetro de independencia:
- Enumeración exhaustiva como oráculo para instancias sintéticas pequeñas (sin treewidth, sin ILP).
- Aritmética racional exacta (Fraction).
- La independencia semántica y algorítmica de v0.5 cubre la lógica de evaluación
  de costos, factibilidad y estrategia de búsqueda (producto cartesiano plano vs.
  backtracking con poda temprana por restricciones) respecto de los métodos del solver.
  El evaluador de referencia opera directamente sobre los datos crudos de instancia.
- La procedencia, generación y construcción de los tensores de entrada
  (D, c, w, adm, d_star) quedan fuera del perímetro de independencia y
  certificación de esta versión.
"""

import heapq
from fractions import Fraction
from itertools import product
from numbers import Rational


# ---------------------------------------------------------------------------
# Modelo
# ---------------------------------------------------------------------------

def _validate_d_star_in_instance(k, d_star):
    for (a, b), val in d_star.items():
        if not (0 <= a < k and 0 <= b < k):
            raise ValueError(f"d*[{a},{b}] fuera de dominio 0..{k - 1}")
        if val is not None and val < 0:
            raise ValueError(f"d*[{a},{b}]={val} < 0 en cierre")


class Instance:
    def __init__(self, n_nodes, states, D, c, w, adm, cost_function='direct',
                 admissibility='restricted', d_star=None, forbidden=None):
        if admissibility not in ('restricted', 'universal'):
            raise ValueError(f"admissibility inválida: {admissibility}")
        if cost_function not in ('direct', 'closure'):
            raise ValueError(f"cost_function inválido: {cost_function}")

        k = len(states)
        if len(D) != n_nodes:
            raise ValueError(f"D tiene {len(D)} filas, se esperaban {n_nodes}")
        for v, row in enumerate(D):
            if len(row) != k:
                raise ValueError(f"D[{v}] tiene {len(row)} entradas, se esperaban {k}")
            for a in range(k):
                if row[a] < 0:
                    raise ValueError(f"D[{v}][{a}]={row[a]} < 0")
        for (a, b), val in c.items():
            if not (0 <= a < k and 0 <= b < k):
                raise ValueError(f"c[{a},{b}] fuera de dominio")
            if val < 0:
                raise ValueError(f"c[{a},{b}]={val} < 0")
        for (u, v), w_uv in w.items():
            if not (0 <= u < n_nodes and 0 <= v < n_nodes):
                raise ValueError(f"w[{u},{v}] fuera de dominio")
            if w_uv < 0:
                raise ValueError(f"w[{u},{v}]={w_uv} < 0")
        if admissibility == 'restricted':
            for e in w.keys():
                if e not in adm:
                    raise ValueError(f"falta adm para arista {e}")
                for a in range(k):
                    for b in range(k):
                        if (a, b) not in adm[e]:
                            raise ValueError(f"falta adm{e}[{a},{b}]")
        if cost_function == 'closure':
            if d_star is None:
                raise ValueError("cost_function=closure requiere d_star")
            _validate_d_star_in_instance(k, d_star)

        self.n = n_nodes
        self.k = k
        self.states = list(states)
        self.D = D
        self.c = c
        self.w = w
        self.adm = adm
        self.cost_function = cost_function
        self.admissibility = admissibility
        self.d_star = d_star
        self.forbidden = set(forbidden) if forbidden else set()

    def is_admissible(self, u, v, a, b):
        if (u, v, a, b) in self.forbidden:
            return False
        if self.cost_function == 'direct' and (a, b) not in self.c:
            return False
        if self.cost_function == 'closure' and self.d_star.get((a, b)) is None:
            return False
        if self.admissibility == 'universal':
            return True
        return self.adm[(u, v)][(a, b)]

    def transition_cost(self, u, v, a, b):
        if self.cost_function == 'direct':
            return self.w[(u, v)] * self.c[(a, b)]
        if self.cost_function == 'closure':
            v_cost = self.d_star.get((a, b))
            if v_cost is None:
                raise ValueError(f"transición ({a},{b}) inalcanzable en cierre")
            return self.w[(u, v)] * v_cost
        raise ValueError(f"cost_function inválido: {self.cost_function}")

    def edges(self):
        return list(self.w.keys())


class Solution:
    def __init__(self, status, cost=None, all_optima=None, truncated=False):
        self.status = status
        self.cost = cost
        self.all_optima = all_optima if all_optima is not None else []
        self.truncated = truncated

    def __repr__(self):
        return (f"Solution({self.status}, cost={self.cost}, "
                f"n_opt={len(self.all_optima)}, trunc={self.truncated})")


# ---------------------------------------------------------------------------
# Cierre
# ---------------------------------------------------------------------------

def compute_closure(c, k):
    for (a, b), v in c.items():
        if v < 0:
            raise ValueError(f"costo negativo en ({a},{b}): {v}")
    d = {(i, j): None for i in range(k) for j in range(k)}
    for i in range(k):
        d[(i, i)] = Fraction(0)
    for (a, b), v in c.items():
        if a == b:
            continue
        if d[(a, b)] is None or v < d[(a, b)]:
            d[(a, b)] = v
    for mid in range(k):
        for i in range(k):
            if d[(i, mid)] is None:
                continue
            for j in range(k):
                if d[(mid, j)] is None:
                    continue
                cand = d[(i, mid)] + d[(mid, j)]
                if d[(i, j)] is None or cand < d[(i, j)]:
                    d[(i, j)] = cand
    return d


def compute_closure_dijkstra(c, k):
    for (a, b), v in c.items():
        if v < 0:
            raise ValueError(f"costo negativo en ({a},{b}): {v}")
    adj = {}
    for (a, b), v in c.items():
        adj.setdefault(a, []).append((b, v))
    result = {}
    for src in range(k):
        dist = [None] * k
        dist[src] = Fraction(0)
        pq = [(Fraction(0), src)]
        while pq:
            du, u = heapq.heappop(pq)
            if dist[u] != du:
                continue
            for (b, v) in adj.get(u, []):
                nd = du + v
                if dist[b] is None or nd < dist[b]:
                    dist[b] = nd
                    heapq.heappush(pq, (nd, b))
        for dst in range(k):
            result[(src, dst)] = dist[dst]
    return result


def _input_symmetric(c, k):
    for i in range(k):
        for j in range(k):
            v_ij = c.get((i, j))
            v_ji = c.get((j, i))
            if (v_ij is None) != (v_ji is None):
                return False
            if v_ij is not None and v_ij != v_ji:
                return False
    return True


def _input_complete(c, k):
    for i in range(k):
        for j in range(k):
            if i != j and c.get((i, j)) is None:
                return False
    return True


def verify_closure(c, d_star, k):
    errors = []

    for (a, b) in d_star.keys():
        if not (0 <= a < k and 0 <= b < k):
            errors.append(f"clave fuera de dominio: ({a},{b})")

    for i in range(k):
        if d_star.get((i, i)) != Fraction(0):
            errors.append(f"d*[{i},{i}] != 0")

    d_indep = compute_closure_dijkstra(c, k)
    for a in range(k):
        for b in range(k):
            given = d_star.get((a, b))
            expected = d_indep[(a, b)]
            if given != expected:
                errors.append(f"d*[{a},{b}]={given} vs dijkstra={expected}")

    for (a, b), v in d_star.items():
        if v is not None and v < 0:
            errors.append(f"d*[{a},{b}] negativa")

    for a in range(k):
        for b in range(k):
            if d_star.get((a, b)) is None:
                continue
            for m in range(k):
                if d_star.get((a, m)) is None or d_star.get((m, b)) is None:
                    continue
                if d_star[(a, b)] > d_star[(a, m)] + d_star[(m, b)]:
                    errors.append(f"triangular violada en ({a},{b}) via {m}")

    for (a, b), v in c.items():
        if d_star.get((a, b)) is None:
            errors.append(f"d*[{a},{b}] ausente pero c[{a},{b}]={v}")
        elif d_star[(a, b)] > v:
            errors.append(f"d*[{a},{b}] > c[{a},{b}]")

    if _input_symmetric(c, k) and _input_complete(c, k):
        for i in range(k):
            for j in range(k):
                if d_star.get((i, j)) != d_star.get((j, i)):
                    errors.append(f"d* no simétrica en ({i},{j})")

    return errors


# ---------------------------------------------------------------------------
# Solver principal e indicadores combinatorios
# ---------------------------------------------------------------------------

def enumerate_exact(inst, max_optima=10000):
    n, k = inst.n, inst.k
    edges = inst.edges()
    best_cost = None
    best_assignments = []
    truncated = False
    for assignment in product(range(k), repeat=n):
        if not all(inst.is_admissible(u, v, assignment[u], assignment[v])
                   for (u, v) in edges):
            continue
        cost = sum((inst.D[v][assignment[v]] for v in range(n)), Fraction(0))
        cost += sum((inst.transition_cost(u, v, assignment[u], assignment[v])
                     for (u, v) in edges), Fraction(0))
        if best_cost is None or cost < best_cost:
            best_cost = cost
            best_assignments = [assignment]
            truncated = False
        elif cost == best_cost:
            if len(best_assignments) < max_optima:
                best_assignments.append(assignment)
            else:
                truncated = True
    if best_cost is None:
        return Solution('INFEASIBLE')
    return Solution('OPTIMAL', best_cost, best_assignments, truncated)


def evaluate(inst, assignment):
    edges = inst.edges()
    return (sum((inst.D[v][assignment[v]] for v in range(inst.n)), Fraction(0)) +
            sum((inst.transition_cost(u, v, assignment[u], assignment[v])
                 for (u, v) in edges), Fraction(0)))


def is_feasible(inst, assignment):
    return all(inst.is_admissible(u, v, assignment[u], assignment[v])
               for (u, v) in inst.edges())


def presence_and_frequency(sol, u, v, a, b):
    """
    Calcula indicadores combinatorios exactos sobre Opt(C) completo (no truncado):
      Presence(e)  = 1{∃ s ∈ Opt(C) : (s[u], s[v]) == (a, b)}
      Frequency(e) = |{s ∈ Opt(C) : (s[u], s[v]) == (a, b)}| / |Opt(C)|
    """
    if sol.status != 'OPTIMAL' or not sol.all_optima:
        return {'presence': 0, 'frequency': Fraction(0)}
    if sol.truncated:
        raise ValueError("presence_and_frequency requiere el conjunto completo Opt(C) sin truncar")
    hits = sum(1 for s in sol.all_optima if (s[u], s[v]) == (a, b))
    total = len(sol.all_optima)
    return {
        'presence': 1 if hits > 0 else 0,
        'frequency': Fraction(hits, total),
    }


# ---------------------------------------------------------------------------
# Ablación
# ---------------------------------------------------------------------------

def ablate(inst, u, v, a, b):
    return Instance(
        inst.n, inst.states, inst.D, inst.c, inst.w, inst.adm,
        inst.cost_function, inst.admissibility, inst.d_star,
        inst.forbidden | {(u, v, a, b)},
    )


def classify_necessity(inst, u, v, a, b):
    orig = enumerate_exact(inst)
    if orig.status != 'OPTIMAL':
        return {'status': 'NOT_APPLICABLE', 'witness': None,
                'ablated_cost': None, 'infeasibility_proof': None}

    ab = ablate(inst, u, v, a, b)
    ab_sol = enumerate_exact(ab)

    if ab_sol.status == 'INFEASIBLE':
        space_size = inst.k ** inst.n
        return {
            'status': 'GLOBAL_FEASIBILITY_NECESSITY',
            'witness': None,
            'ablated_cost': None,
            'infeasibility_proof': {
                'proof_type': 'EXHAUSTIVE_ENUMERATION',
                'assignment_space_size': space_size,
                'assignments_checked': space_size,
                'feasible_assignments_found': 0,
            },
        }

    if ab_sol.cost < orig.cost:
        raise AssertionError(
            f"monotonía violada en ablación de ({u},{v},{a},{b}): "
            f"ablated={ab_sol.cost} < orig={orig.cost}")

    if ab_sol.cost > orig.cost:
        return {'status': 'OPTIMAL_NECESSITY', 'witness': None,
                'ablated_cost': ab_sol.cost, 'infeasibility_proof': None}

    witness = ab_sol.all_optima[0] if ab_sol.all_optima else None
    return {'status': 'ABLATION_NO_INCREASE', 'witness': witness,
            'ablated_cost': ab_sol.cost, 'infeasibility_proof': None}


# ---------------------------------------------------------------------------
# Evaluador, enumerador y verificadores de referencia independientes
# ---------------------------------------------------------------------------

def _validate_reference_assignment(inst, assignment):
    try:
        assignment_length = len(assignment)
    except TypeError:
        raise ValueError("Asignación malformada: se esperaba una secuencia")

    if assignment_length != inst.n:
        raise ValueError(
            f"Asignación malformada: longitud {assignment_length} != inst.n ({inst.n})"
        )

    for idx, state in enumerate(assignment):
        if (
            not isinstance(state, int)
            or isinstance(state, bool)
            or not (0 <= state < inst.k)
        ):
            raise ValueError(
                f"Estado inválido en nodo {idx}: {state!r} "
                f"fuera de 0..{inst.k - 1}"
            )


def _reference_edge_admissible(inst, u, v, a, b):
    """Comprueba factibilidad local de una arista directamente desde datos crudos."""
    if (u, v, a, b) in inst.forbidden:
        return False
    if inst.cost_function == 'direct':
        if (a, b) not in inst.c:
            return False
    elif inst.cost_function == 'closure':
        if inst.d_star is None or inst.d_star.get((a, b)) is None:
            return False
    else:
        raise ValueError(f"cost_function desconocido: {inst.cost_function}")

    if inst.admissibility == 'restricted':
        if not inst.adm[(u, v)][(a, b)]:
            return False
    elif inst.admissibility != 'universal':
        raise ValueError(f"admissibility desconocida: {inst.admissibility}")
    return True


def reference_is_feasible(inst, assignment):
    """Evalúa factibilidad directamente desde los datos crudos de inst, sin métodos."""
    _validate_reference_assignment(inst, assignment)
    for (u, v) in inst.w.keys():
        if not _reference_edge_admissible(inst, u, v, assignment[u], assignment[v]):
            return False
    return True


def reference_evaluate(inst, assignment):
    """
    Precondición: assignment debe ser una secuencia válida de estados en 0..k-1
    con transiciones definidas en los datos de entrada (no verifica admisibilidad).
    """
    _validate_reference_assignment(inst, assignment)
    total = Fraction(0)
    for v in range(inst.n):
        total += inst.D[v][assignment[v]]
    for (u, v), w_uv in inst.w.items():
        a, b = assignment[u], assignment[v]
        if inst.cost_function == 'direct':
            if (a, b) not in inst.c:
                raise ValueError(f"Transición ({a},{b}) ausente en c para arista ({u},{v})")
            step = inst.c[(a, b)]
        elif inst.cost_function == 'closure':
            if inst.d_star is None or inst.d_star.get((a, b)) is None:
                raise ValueError(f"Transición ({a},{b}) inalcanzable en d* para arista ({u},{v})")
            step = inst.d_star[(a, b)]
        else:
            raise ValueError(f"cost_function desconocido: {inst.cost_function}")
        total += w_uv * step
    return total


def reference_enumerate(inst):
    """
    Enumerador de referencia independiente para instancias sintéticas pequeñas:
    - Estrategia: backtracking recursivo (profundidad inst.n) con poda temprana por
      restricciones sobre aristas incidentes (sin cota inferior / branch-and-bound),
      algorítmicamente distinto al producto cartesiano plano de enumerate_exact().
    - Semántica: utiliza exclusivamente _reference_edge_admissible(),
      reference_is_feasible() y reference_evaluate() sobre datos crudos.
    """
    n, k = inst.n, inst.k
    incident = {idx: [] for idx in range(n)}
    for (u, v) in inst.w.keys():
        incident[max(u, v)].append((u, v))

    state = {'best': None, 'optima': []}
    partial = [None] * n

    def backtrack(idx):
        if idx == n:
            asg = tuple(partial)
            if not reference_is_feasible(inst, asg):
                return
            cost = reference_evaluate(inst, asg)
            if state['best'] is None or cost < state['best']:
                state['best'] = cost
                state['optima'] = [asg]
            elif cost == state['best']:
                state['optima'].append(asg)
            return

        for a in range(k):
            partial[idx] = a
            ok = True
            for (u, v) in incident[idx]:
                if not _reference_edge_admissible(inst, u, v, partial[u], partial[v]):
                    ok = False
                    break
            if ok:
                backtrack(idx + 1)
        partial[idx] = None

    backtrack(0)
    if state['best'] is None:
        return Solution('INFEASIBLE')
    return Solution('OPTIMAL', state['best'], state['optima'])


def _reference_exhaustive_infeasibility_audit(inst):
    """
    Recorre explícitamente el espacio cartesiano completo k^n usando
    reference_is_feasible() para auditar el conteo real de exhaustividad.
    """
    checked = 0
    feasible_found = 0
    for assignment in product(range(inst.k), repeat=inst.n):
        checked += 1
        if reference_is_feasible(inst, assignment):
            feasible_found += 1
    return checked, feasible_found


def verify_optimal_solution(inst, sol):
    errors = []

    if not isinstance(sol.truncated, bool):
        errors.append(f"truncated debe ser bool, recibido: {sol.truncated!r}")

    if sol.status == 'INFEASIBLE':
        if sol.cost is not None:
            errors.append(f"INFEASIBLE debe tener cost=None, recibido: {sol.cost}")
        if sol.all_optima:
            errors.append(f"INFEASIBLE debe tener all_optima vacío, recibido: {sol.all_optima}")
        if sol.truncated is not False:
            errors.append("INFEASIBLE debe tener truncated=False")

    for s in sol.all_optima:
        if not reference_is_feasible(inst, s):
            errors.append(f"infactible según referencia: {s}")
            continue
        if reference_evaluate(inst, s) != sol.cost:
            errors.append(f"costo inconsistente según referencia para {s}")

    ref = reference_enumerate(inst)
    if ref.status != sol.status:
        errors.append(f"status: ref={ref.status}, solver={sol.status}")
        return errors
    if ref.cost != sol.cost:
        errors.append(f"óptimo: ref={ref.cost}, solver={sol.cost}")

    if not sol.truncated and ref.status == 'OPTIMAL':
        if set(ref.all_optima) != set(sol.all_optima):
            errors.append(
                f"conjunto de óptimos difiere: ref={len(ref.all_optima)} vs solver={len(sol.all_optima)}"
            )
    return errors


VALID_NECESSITY_STATUSES = {
    'NOT_APPLICABLE',
    'ABLATION_NO_INCREASE',
    'OPTIMAL_NECESSITY',
    'GLOBAL_FEASIBILITY_NECESSITY',
}


def verify_necessity(inst, u, v, a, b, result):
    errors = []

    if not isinstance(result, dict):
        return ["certificado de necesidad debe ser dict"]

    if result.get('status') not in VALID_NECESSITY_STATUSES:
        return [f"estado de necesidad desconocido: {result.get('status')}"]

    if not (isinstance(u, int) and not isinstance(u, bool) and 0 <= u < inst.n):
        return [f"índice de nodo u inválido: {u!r}"]
    if not (isinstance(v, int) and not isinstance(v, bool) and 0 <= v < inst.n):
        return [f"índice de nodo v inválido: {v!r}"]
    if (u, v) not in inst.w:
        return [f"arista ({u},{v}) inexistente en inst.w"]
    if not (isinstance(a, int) and not isinstance(a, bool) and 0 <= a < inst.k):
        return [f"estado a inválido: {a!r}"]
    if not (isinstance(b, int) and not isinstance(b, bool) and 0 <= b < inst.k):
        return [f"estado b inválido: {b!r}"]

    st = result['status']
    if st != 'GLOBAL_FEASIBILITY_NECESSITY' and result.get('infeasibility_proof') is not None:
        errors.append(f"estado {st} no debe incluir infeasibility_proof")

    orig = reference_enumerate(inst)

    if st == 'NOT_APPLICABLE':
        if orig.status != 'INFEASIBLE':
            errors.append("NOT_APPLICABLE pero original factible")
        return errors

    if orig.status != 'OPTIMAL':
        errors.append(f"estado {st} pero original {orig.status}")
        return errors

    ab = ablate(inst, u, v, a, b)
    ab_ref = reference_enumerate(ab)

    if ab_ref.status == 'OPTIMAL' and ab_ref.cost < orig.cost:
        errors.append(f"monotonía violada: ablated={ab_ref.cost} < orig={orig.cost}")

    if st == 'GLOBAL_FEASIBILITY_NECESSITY':
        if ab_ref.status != 'INFEASIBLE':
            errors.append(f"verif: ablated factible con costo {ab_ref.cost}")
        if result.get('ablated_cost') is not None:
            errors.append("GLOBAL_FEASIBILITY_NECESSITY debe tener ablated_cost=None")
        proof = result.get('infeasibility_proof')
        if not isinstance(proof, dict):
            errors.append("falta certificado estructurado de infactibilidad")
        else:
            expected_space = inst.k ** inst.n
            checked, feasible_found = _reference_exhaustive_infeasibility_audit(ab)
            if proof.get('proof_type') != 'EXHAUSTIVE_ENUMERATION':
                errors.append("proof_type inválido")
            if proof.get('assignment_space_size') != expected_space:
                errors.append("assignment_space_size incorrecto")
            if proof.get('assignments_checked') != checked or checked != expected_space:
                errors.append(f"assignments_checked={proof.get('assignments_checked')} != real={checked}")
            if proof.get('feasible_assignments_found') != feasible_found or feasible_found != 0:
                errors.append("feasible_assignments_found debe ser 0")
        return errors

    if st == 'OPTIMAL_NECESSITY':
        if ab_ref.status != 'OPTIMAL':
            errors.append(f"verif: ablated={ab_ref.status}, se reportó OPTIMAL_NECESSITY")
        else:
            if ab_ref.cost <= orig.cost:
                errors.append(f"verif: ablated={ab_ref.cost} <= orig={orig.cost}")
            if result.get('ablated_cost') != ab_ref.cost:
                errors.append(
                    f"ablated_cost reportado={result.get('ablated_cost')} != recalculado={ab_ref.cost}"
                )
        return errors

    # ABLATION_NO_INCREASE
    if ab_ref.status != 'OPTIMAL':
        errors.append(f"verif: ablated={ab_ref.status}, se reportó NO_INCREASE")
        return errors
    if ab_ref.cost != orig.cost:
        errors.append(f"verif: ablated={ab_ref.cost} != orig={orig.cost}")
    if result.get('ablated_cost') != ab_ref.cost:
        errors.append(
            f"ablated_cost reportado={result.get('ablated_cost')} != recalculado={ab_ref.cost}"
        )

    w = result.get('witness')
    if w is None:
        errors.append("NO_INCREASE sin witness")
        return errors

    try:
        _validate_reference_assignment(inst, w)
        if not reference_is_feasible(inst, w):
            errors.append("witness infactible en original según referencia")
            return errors
        if (w[u], w[v]) == (a, b):
            errors.append("witness usa transición ablacionada")
            return errors
        witness_cost = reference_evaluate(inst, w)
    except (ValueError, TypeError, IndexError) as exc:
        errors.append(f"witness malformado: {exc}")
        return errors

    if witness_cost != orig.cost:
        errors.append(f"witness costo={witness_cost} != {orig.cost}")
    return errors


# ---------------------------------------------------------------------------
# Greedy
# ---------------------------------------------------------------------------

def validate_topological_order(inst, order):
    if len(order) != inst.n or set(order) != set(range(inst.n)):
        raise ValueError(f"orden inválido: {order}")
    pos = {v: i for i, v in enumerate(order)}
    for (u, v) in inst.edges():
        if pos[u] >= pos[v]:
            raise ValueError(f"orden no topológico: {u}->{v}")


def greedy_topological(inst, topo_order):
    validate_topological_order(inst, topo_order)
    preds = {v: [] for v in range(inst.n)}
    for (u, v) in inst.edges():
        preds[v].append(u)
    assignment = {}
    for v in topo_order:
        assigned_preds = preds[v]
        best = None
        best_cost = None
        for a in range(inst.k):
            if not all(inst.is_admissible(p, v, assignment[p], a)
                       for p in assigned_preds):
                continue
            cost = inst.D[v][a] + sum(
                (inst.transition_cost(p, v, assignment[p], a) for p in assigned_preds),
                Fraction(0),
            )
            if best_cost is None or cost < best_cost:
                best_cost = cost
                best = a
        if best is None:
            return None
        assignment[v] = best
    result = tuple(assignment[v] for v in range(inst.n))
    if not is_feasible(inst, result):
        raise AssertionError(f"greedy produjo asignación infactible: {result}")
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
    """Descompone la GANANCIA g(S) = C_∅ - C_S (no C directamente).

    Devuelve Δ_S = Σ_{T⊆S} (-1)^(|S|-|T|) g(T), tal que Σ_{T⊆S} Δ_T = g(S) = C_∅ - C_S.
    CONVENCIÓN DE SIGNO: esto NO es el dividendo de Harsanyi estándar
    δ_S = Σ_{T⊆S} (-1)^(|S|-|T|) C(T) (que cumple C(S) = Σ_{T⊆S} δ_T); se tiene
    Δ_S = -δ_S para S ≠ ∅ y Δ_∅ = 0. verify_mobius reconstruye g, no C.
    """
    for S, value in lattice.items():
        if value is None:
            raise ValueError(f"MOBIUS_NOT_APPLICABLE: C_{S} infactible")
    for S in lattice:
        for T in _subsets(S):
            if T not in lattice:
                raise ValueError(f"retículo incompleto: falta {T} ⊂ {S}")
    if () not in lattice:
        raise ValueError("MOBIUS_NOT_APPLICABLE: falta conjunto vacío")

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
    Certifica que deltas es la inversión de Möbius exacta de lattice:
      1. lattice y deltas son dicts con tuplas válidas de índices enteros no booleanos
         sin elementos duplicados ni no-hashables.
      2. Todos los valores son enteros o racionales exactos (int | Rational, excluyendo bool).
      3. Retículo booleano 2^M completo con elemento maximal M único.
      4. Reconstrucción exacta g(S) = C_∅ - C_S = ∑_{T ⊆ S} Δ_T para todo S ⊆ M.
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
# Min-cut binario submodular (B-01)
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
            raise ValueError(f"término no submodular en arista {u}->{v}: Dk={Dk} > 0")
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
# Tests sintéticos, regresión y mutación semántica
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


def test_m01():
    print("\n=== M-01: admisibilidad (no cierre) ===")
    c = _c_m01()
    d_star = compute_closure(c, 3)
    errors = verify_closure(c, d_star, 3)
    assert not errors, errors
    assert d_star[(0, 2)] == Fraction(2) and c[(0, 2)] == Fraction(3)

    C00 = enumerate_exact(_build_m01('direct', 'restricted', d_star))
    C10 = enumerate_exact(_build_m01('direct', 'universal', d_star))
    C01 = enumerate_exact(_build_m01('closure', 'restricted', d_star))
    C11 = enumerate_exact(_build_m01('closure', 'universal', d_star))
    print(f"  C00={C00.cost}  C10={C10.cost}  C01={C01.cost}  C11={C11.cost}")
    assert (C00.cost, C10.cost, C01.cost, C11.cost) == (6, 5, 6, 5)

    for cf, adm_reg, sol in [('direct', 'restricted', C00), ('direct', 'universal', C10),
                             ('closure', 'restricted', C01), ('closure', 'universal', C11)]:
        inst = _build_m01(cf, adm_reg, d_star)
        errs = verify_optimal_solution(inst, sol)
        assert not errs, errs

    d_Adm = C00.cost - C10.cost
    d_Cie = C00.cost - C01.cost
    d_Rel = C00.cost - C11.cost
    d_Int = C10.cost + C01.cost - C00.cost - C11.cost
    print(f"  ΔAdm={d_Adm}  ΔCierre={d_Cie}  ΔRel={d_Rel}  ΔInt={d_Int}")
    assert (d_Adm, d_Cie, d_Rel, d_Int) == (1, 0, 1, 0)

    lattice = {(): C00.cost, (1,): C10.cost, (2,): C01.cost, (1, 2): C11.cost}
    deltas = mobius_decompose(lattice)
    assert verify_mobius(lattice, deltas)
    assert deltas[(1,)] == 1 and deltas[(2,)] == 0 and deltas[(1, 2)] == 0
    print(f"  Möbius: Δ_{{1}}={deltas[(1,)]}  Δ_{{2}}={deltas[(2,)]}  Δ_{{1,2}}={deltas[(1,2)]}")

    inst00 = _build_m01('direct', 'restricted', d_star)
    g = greedy_topological(inst00, [0, 1, 2])
    g_cost = evaluate(inst00, g)
    print(f"  Greedy {g} -> {g_cost}")
    assert g == (1, 2, 0) and g_cost == 7
    print("  [OK]")


def test_b01():
    print("\n=== B-01: min-cut == enumeración (binario submodular simétrico y asimétrico) ===")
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
    print(f"  Caso simétrico: enumeración={best}  min-cut={mc}")
    assert best == mc == Fraction(2)

    # Caso asimétrico sensible a orientación cap[i][j] vs cap[j][i]:
    # V00=0, V01=7, V10=1, V11=0 => Dk = -8 <= 0
    D_asym = {0: (Fraction(2), Fraction(0)),
              1: (Fraction(0), Fraction(3))}
    T_asym = {(0, 1): (Fraction(0), Fraction(7), Fraction(1), Fraction(0))}
    best_asym = None
    for asg in product(range(2), repeat=2):
        cost = D_asym[0][asg[0]] + D_asym[1][asg[1]] + T_asym[(0, 1)][asg[0] * 2 + asg[1]]
        if best_asym is None or cost < best_asym:
            best_asym = cost
    mc_asym = mincut_binary_linear(D_asym, T_asym, [0, 1])
    print(f"  Caso asimétrico: enumeración={best_asym}  min-cut={mc_asym}")
    assert best_asym == mc_asym == Fraction(1)
    print("  [OK]")


def test_m02():
    print("\n=== M-02: cierre explotado con ablación ===")
    c = _c_m01()
    d_star = compute_closure(c, 3)
    assert not verify_closure(c, d_star, 3)

    D = [[Fraction(0),  Fraction(10), Fraction(20)],
         [Fraction(10), Fraction(10), Fraction(0)],
         [Fraction(0),  Fraction(0),  Fraction(0)]]
    w = {(0, 1): Fraction(1), (1, 2): Fraction(1)}
    adm = {
        (0, 1): {(0, 0): False, (0, 1): True,  (0, 2): True,
                 (1, 0): True,  (1, 1): True,  (1, 2): True,
                 (2, 0): True,  (2, 1): True,  (2, 2): True},
        (1, 2): {(0, 0): True,  (0, 1): True,  (0, 2): True,
                 (1, 0): True,  (1, 1): True,  (1, 2): True,
                 (2, 0): True,  (2, 1): True,  (2, 2): True},
    }
    inst_dir = Instance(3, _states3(), D, c, w, adm, 'direct',  'restricted', d_star)
    inst_clo = Instance(3, _states3(), D, c, w, adm, 'closure', 'restricted', d_star)

    sol_dir = enumerate_exact(inst_dir)
    sol_clo = enumerate_exact(inst_clo)
    assert not verify_optimal_solution(inst_dir, sol_dir)
    assert not verify_optimal_solution(inst_clo, sol_clo)
    assert sol_dir.cost == Fraction(3) and sol_clo.cost == Fraction(2)

    nec = classify_necessity(inst_clo, 0, 1, 0, 2)
    assert not verify_necessity(inst_clo, 0, 1, 0, 2, nec)
    assert nec['status'] == 'OPTIMAL_NECESSITY'
    print(f"  direct={sol_dir.cost}  closure={sol_clo.cost}  ablación={nec['status']}")
    print("  [OK]")


def test_regression_freeze():
    print("\n=== Regresión de congelamiento v0.5 ===")

    # R1: verify_closure detecta clave faltante y preserva costos 0
    c_zero = {(0, 1): Fraction(0), (1, 2): Fraction(0)}
    d_zero = compute_closure(c_zero, 3)
    assert not verify_closure(c_zero, d_zero, 3)
    d_missing = dict(d_zero)
    del d_missing[(0, 2)]
    assert any("d*[0,2]=None" in e for e in verify_closure(c_zero, d_missing, 3))
    print("  [OK] R1: cierre con costo 0 y detección de claves faltantes")

    # R2: greedy rechaza orden no topológico
    c = _c_m01()
    d_star = compute_closure(c, 3)
    inst00 = _build_m01('direct', 'restricted', d_star)
    try:
        greedy_topological(inst00, [1, 0, 2])
        assert False, "Debió rechazar orden no topológico"
    except ValueError:
        pass
    print("  [OK] R2: greedy rechaza orden no topológico")

    # R3: mobius_decompose rechaza retículo con None o incompleto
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
    print("  [OK] R3: Möbius rechaza infactibilidad e incompletitud")

    # R4: múltiples óptimos, presencia/frecuencia combinatoria y necesidad parcial
    c_bi = {(0, 0): Fraction(0), (0, 1): Fraction(5),
            (1, 0): Fraction(5), (1, 1): Fraction(0)}
    D_bi = [[Fraction(0), Fraction(0)], [Fraction(0), Fraction(0)]]
    w_bi = {(0, 1): Fraction(1)}
    adm_bi = {(0, 1): {(a, b): True for a in range(2) for b in range(2)}}
    inst_multi = Instance(2, ['A', 'B'], D_bi, c_bi, w_bi, adm_bi, 'direct', 'universal')

    sol_m = enumerate_exact(inst_multi)
    assert set(sol_m.all_optima) == {(0, 0), (1, 1)}
    pf = presence_and_frequency(sol_m, 0, 1, 0, 0)
    assert pf['presence'] == 1 and pf['frequency'] == Fraction(1, 2)

    nec_partial = classify_necessity(inst_multi, 0, 1, 0, 0)
    assert nec_partial['status'] == 'ABLATION_NO_INCREASE'
    assert nec_partial['witness'] == (1, 1)
    assert nec_partial['ablated_cost'] == Fraction(0)
    assert not verify_necessity(inst_multi, 0, 1, 0, 0, nec_partial)
    assert verify_necessity(inst_multi, 0, 1, 0, 0, {'status': 'INVENTADO'})
    print("  [OK] R4: múltiples óptimos, frecuencia combinatoria y necesidad parcial")

    # R5: Instance rechaza d_star con valores negativos o claves fuera de dominio
    try:
        Instance(2, ['A', 'B'], D_bi, c_bi, w_bi, adm_bi, 'closure', 'universal',
                 d_star={(0, 0): Fraction(0), (0, 1): Fraction(-1),
                         (1, 0): Fraction(0), (1, 1): Fraction(0)})
        assert False, "Debió rechazar d_star negativo"
    except ValueError:
        pass
    print("  [OK] R5: Instance valida dominio y no negatividad de d_star")

    # R6: Certificado estructurado de infactibilidad y consistencia de Solution('INFEASIBLE')
    adm_block = {(0, 1): {(a, b): False for a in range(2) for b in range(2)}}
    inst_inf = Instance(2, ['A', 'B'], D_bi, c_bi, w_bi, adm_block, 'direct', 'restricted')
    sol_inf = enumerate_exact(inst_inf)
    assert not verify_optimal_solution(inst_inf, sol_inf)

    bad_inf = Solution('INFEASIBLE', cost=Fraction(123), all_optima=[], truncated=False)
    assert any("cost=None" in e for e in verify_optimal_solution(inst_inf, bad_inf))

    adm_only_00 = {(0, 1): {(0, 0): True, (0, 1): False, (1, 0): False, (1, 1): False}}
    inst_gfn = Instance(2, ['A', 'B'], D_bi, c_bi, w_bi, adm_only_00, 'direct', 'restricted')
    nec_gfn = classify_necessity(inst_gfn, 0, 1, 0, 0)
    assert nec_gfn['status'] == 'GLOBAL_FEASIBILITY_NECESSITY'
    assert not verify_necessity(inst_gfn, 0, 1, 0, 0, nec_gfn)

    corrupted_proof = dict(nec_gfn)
    corrupted_proof['infeasibility_proof'] = {'proof_type': 'FAKE'}
    assert verify_necessity(inst_gfn, 0, 1, 0, 0, corrupted_proof)
    print("  [OK] R6: consistencia de INFEASIBLE y validación de certificado de infactibilidad")

    # R7: verify_mobius detecta coeficientes individuales manipulados aunque la suma coincida
    lat_2 = {(): Fraction(10), (1,): Fraction(7), (2,): Fraction(6), (1, 2): Fraction(2)}
    deltas_ok = mobius_decompose(lat_2)
    assert verify_mobius(lat_2, deltas_ok)
    deltas_compensated = dict(deltas_ok)
    deltas_compensated[(1,)] += Fraction(1)
    deltas_compensated[(2,)] -= Fraction(1)
    assert not verify_mobius(lat_2, deltas_compensated)
    print("  [OK] R7: verify_mobius verifica reconstrucción g(S) en todo el retículo")

    # R8: verify_necessity rechaza entradas y witness malformados sin lanzar excepciones
    assert verify_necessity(inst_multi, 99, 1, 0, 0, nec_partial)
    assert verify_necessity(inst_multi, 0, 1, 0, 0, {
        'status': 'ABLATION_NO_INCREASE',
        'ablated_cost': Fraction(0),
        'witness': (0,),
    })
    print("  [OK] R8: verify_necessity maneja entradas y witnesses malformados de forma controlada")

    # R9: verify_mobius rechaza dimensiones duplicadas, elementos no hashables/no-int y tipos inválidos
    assert not verify_mobius({(): Fraction(10), (1, 1): Fraction(5)}, {(): Fraction(0), (1, 1): Fraction(5)})
    assert not verify_mobius({(): Fraction(10), (0.5,): Fraction(5)}, {(): Fraction(0), (0.5,): Fraction(5)})
    assert not verify_mobius({(): Fraction(10), (True,): Fraction(5)}, {(): Fraction(0), (True,): Fraction(5)})
    assert not verify_mobius("no_es_dict", deltas_ok)
    assert not verify_mobius(lat_2, "no_es_dict")
    assert not verify_mobius({(): "10", (1,): Fraction(7), (2,): Fraction(6), (1, 2): Fraction(2)}, deltas_ok)
    assert not verify_mobius({(): True, (1,): Fraction(7), (2,): Fraction(6), (1, 2): Fraction(2)}, deltas_ok)
    print("  [OK] R9: verify_mobius rechaza dimensiones duplicadas, no hashables y tipos inválidos")

    # R10: verify_necessity captura TypeError e IndexError y NO llama a reference_evaluate si es infactible
    assert verify_necessity(inst_multi, 0, 1, 0, 0, {
        'status': 'ABLATION_NO_INCREASE',
        'ablated_cost': Fraction(0),
        'witness': 12345,  # no iterable -> TypeError controlado
    })

    class _IndexErrorSeq:
        def __len__(self):
            return 2

        def __getitem__(self, idx):
            raise IndexError("fallo de indexación simulado")

    assert verify_necessity(inst_multi, 0, 1, 0, 0, {
        'status': 'ABLATION_NO_INCREASE',
        'ablated_cost': Fraction(0),
        'witness': _IndexErrorSeq(),  # IndexError controlado
    })

    # Comprobar que reference_evaluate no se invoca cuando el witness es infactible
    adm_block_01 = {(0, 1): {(0, 0): True, (0, 1): False, (1, 0): True, (1, 1): True}}
    inst_r10 = Instance(2, ['A', 'B'], D_bi, c_bi, w_bi, adm_block_01, 'direct', 'restricted')
    eval_calls = []
    orig_ref_eval = globals()['reference_evaluate']
    try:
        def _spy_eval(inst_arg, asg_arg):
            eval_calls.append(asg_arg)
            return orig_ref_eval(inst_arg, asg_arg)

        globals()['reference_evaluate'] = _spy_eval
        errs_infeas_w = verify_necessity(inst_r10, 0, 1, 0, 0, {
            'status': 'ABLATION_NO_INCREASE',
            'ablated_cost': Fraction(0),
            'witness': (0, 1),  # longitud válida, pero infactible en inst_r10
        })
        assert any("witness infactible" in e for e in errs_infeas_w)
        assert (0, 1) not in eval_calls, f"reference_evaluate evaluó el witness infactible: {eval_calls}"
    finally:
        globals()['reference_evaluate'] = orig_ref_eval
    print("  [OK] R10: captura TypeError/IndexError y omite reference_evaluate en witness infactible")


def test_semantic_mutation_detection():
    """
    La independencia semántica de v0.5 cubre la lógica de evaluación de costos,
    factibilidad y estrategia de búsqueda (producto cartesiano vs. backtracking
    con poda temprana por restricciones) respecto de los métodos del solver.
    El evaluador de referencia opera directamente sobre los datos crudos de instancia.
    La procedencia, generación y construcción de los tensores de entrada
    (D, c, w, adm, d_star) quedan fuera del perímetro de independencia y
    certificación de esta versión.
    """
    print("\n=== Test de Mutación Semántica y Validación de Entradas ===")
    c = _c_m01()
    d_star = compute_closure(c, 3)
    inst = _build_m01('direct', 'restricted', d_star)

    # 1. Validación estricta de secuencias y dominio en ambos evaluadores de referencia
    for bad_asg in [
        None,
        123,
        (0, 1),
        (0, 1, 2, 0),
        (0, True, 0),
        (0, -1, 0),
        (0, 99, 0),
    ]:
        for evaluator in (reference_is_feasible, reference_evaluate):
            try:
                evaluator(inst, bad_asg)
            except ValueError:
                pass
            else:
                raise AssertionError(
                    f"{evaluator.__name__} aceptó asignación malformada: {bad_asg!r}"
                )

    # 2. Mutación deliberada en Instance.transition_cost
    original_method = Instance.transition_cost
    try:
        Instance.transition_cost = (
            lambda self, u, v, a, b: original_method(self, u, v, a, b) + Fraction(100)
        )
        corrupted_sol = enumerate_exact(inst)
        assert corrupted_sol.cost == Fraction(206)

        errs = verify_optimal_solution(inst, corrupted_sol)
        assert any("óptimo: ref=6, solver=206" in e for e in errs), (
            f"El verificador no detectó la mutación semántica de costo: {errs}"
        )
    finally:
        Instance.transition_cost = original_method

    # 3. Mutación deliberada en Instance.is_admissible
    original_admissible = Instance.is_admissible
    try:
        Instance.is_admissible = lambda self, u, v, a, b: True
        corrupted_feasibility_sol = enumerate_exact(inst)
        assert corrupted_feasibility_sol.cost == Fraction(5)

        errs_feas = verify_optimal_solution(inst, corrupted_feasibility_sol)
        assert any("infactible según referencia" in e or "óptimo: ref=6, solver=5" in e
                   for e in errs_feas), (
            f"El verificador no detectó la mutación de factibilidad: {errs_feas}"
        )
    finally:
        Instance.is_admissible = original_admissible

    clean_sol = enumerate_exact(inst)
    assert not verify_optimal_solution(inst, clean_sol)
    print("  [OK] Entradas malformadas rechazadas y mutaciones de costo y factibilidad detectadas")


if __name__ == '__main__':
    test_m01()
    test_b01()
    test_m02()
    test_regression_freeze()
    test_semantic_mutation_detection()
    print("\nAIMIP-RP v0.5 — suite completa ejecutada sin errores.")
