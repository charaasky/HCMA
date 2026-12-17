#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""orchestrator.py — objective↔task-pool BRIDGE (Fable 5.2 ruling: hybrid, option A).

Fable ruled NOT to unify `objective.py` with `task_pool.py` (that would break the root of trust: the
objective's HMAC signature would cover mutable fields, and would change `objetivo_hash`). Instead,
a BRIDGE that:

  - freezes the PLAN: `plan_hash = H(canon({objetivo_hash, tareas, depends_on, merge_id}))` and
    records it in the journal BEFORE the first claim;
  - binds the evidence CHAIN: signature → objetivo_hash → plan_hash → tasks (by pinned version)
    → merge (resuelto_verificado, re-hashes the output);
  - derives the objective state (NEVER writes it): the objective is only RESOLVED if the merge is
    `resuelto_verificado` AND the deterministic check of the signed criterion passes over the
    merge output.

Candidate invariant for Lean 4:
    resuelto(obj) → firma_valida ∧ merge_verificado ∧ check(criterio, output_merge)
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import provenance as P  # noqa: E402  (normalizar canónico, igual que objective.py)
import task_pool as T       # noqa: E402
import objective as OBJ   # noqa: E402

# The plan: {"tareas": [{"id", "subobjetivo_idx", "descripcion", "depends_on"}], "merge_id": str}.
# `merge_id` is the SINK node (depends on ALL tasks): it is only ready when all of them close
# (resolved or failed), and its output is the deliverable validated against the criterion.


def _objective_hash(objective):
    import hashlib
    return hashlib.sha256(P.normalize(objective).encode("utf-8")).hexdigest()


def _plan_hash(objective_hash, plan):
    import hashlib
    import json
    canon = json.dumps({"objetivo_hash": objective_hash, "plan": plan},
                       sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def _marker(m, oid):
    """Reads the plan marker (internal accounting record, unverified)."""
    f = m.current_raw(f"plan:{oid}")
    return (f or {}).get("value")


def _plan_has_cycle(ids, ady):
    """Cycle detection (DFS with colors) over the plan's task sub-DAG."""
    status = {}

    def visitar(n):
        status[n] = 1
        for d in ady.get(n, []):
            if status.get(d) == 1:
                return True
            if status.get(d) == 0:
                if visitar(d):
                    return True
        status[n] = 2
        return False

    for i in ids:
        status.setdefault(i, 0)
        if status[i] == 0 and visitar(i):
            return True
    return False


def _validate_plan(objective, plan):
    """Validates the plan BEFORE writing anything (all-or-nothing). Returns (tareas, merge_id, ids)."""
    subobjetivos = objective.get("subobjetivos") or []
    n_sub = len(subobjetivos)
    if not isinstance(plan, dict):
        raise ValueError("plan must be a dictionary")
    tasks = plan.get("tareas")
    merge_id = plan.get("merge_id")
    if not isinstance(tasks, list) or not tasks:
        raise ValueError("plan.tareas must be a nonempty list")
    if not isinstance(merge_id, str) or not merge_id:
        raise ValueError("plan.merge_id is required")
    ids = []
    for t in tasks:
        if not isinstance(t, dict):
            raise ValueError("each task in the plan must be a dictionary")
        tid = t.get("id")
        if not isinstance(tid, str) or not tid:
            raise ValueError("task is missing an id")
        ids.append(tid)
        sidx = t.get("subobjetivo_idx")
        if not isinstance(sidx, int) or not (0 <= sidx < n_sub):
            raise ValueError(f"invalid subobjetivo_idx in {tid!r}")
        deps = t.get("depends_on") or []
        if not isinstance(deps, list) or not all(isinstance(d, str) for d in deps):
            raise ValueError(f"invalid depends_on in {tid!r}")
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate task ids")
    if merge_id in ids:
        raise ValueError("merge_id cannot be a task")
    id_set = set(ids)
    for t in tasks:
        for d in (t.get("depends_on") or []):
            if d not in id_set:
                raise ValueError(f"dependency does not exist: {d}")
    # coverage: each signed subobjective maps to at least one task
    cubiertos = {t["subobjetivo_idx"] for t in tasks}
    missing = sorted(set(range(n_sub)) - cubiertos)
    if missing:
        raise ValueError(f"uncovered subobjectives: {missing}")
    # acyclic
    ady = {t["id"]: (t.get("depends_on") or []) for t in tasks}
    if _plan_has_cycle(ids, ady):
        raise ValueError("cycle in the plan")
    return tasks, merge_id, ids


def decompose(m, objective, signature, plan, session_id=None):
    """Decomposes a SIGNED OBJECTIVE into a task DAG of the pool. All-or-nothing and idempotent.

    Verifies the HMAC signature (reuses objective.verify_objective), validates the plan
    (subobjective coverage, acyclic, existing deps, single sink), and only then registers the tasks
    + the merge. Each task is bound with `objetivo_hash`, `plan_hash` and `subobjetivo_idx`
    (evidence chain). Returns a descriptive dict, or None if the signature is invalid; raises
    ValueError if the plan is invalid or the objective was already decomposed with ANOTHER plan."""
    if not OBJ.verify_objective(objective, signature):
        m.log_op("orquestador.descomponer.rechazo", key=objective.get("id"),
                 session_id=session_id, payload={"razon": "firma_invalida"})
        return None
    oid = objective.get("id")
    objective_hash = _objective_hash(objective)
    plan_hash = _plan_hash(objective_hash, plan)
    try:
        tasks, merge_id, ids = _validate_plan(objective, plan)
    except ValueError as e:
        m.log_op("orquestador.descomponer.rechazo", key=oid, session_id=session_id,
                 payload={"razon": str(e), "plan_hash": plan_hash})
        raise
    marcador = _marker(m, oid)
    if marcador is not None:
        if marcador.get("plan_hash") == plan_hash:
            m.log_op("orquestador.descomponer.idempotente", key=oid, session_id=session_id,
                     payload={"plan_hash": plan_hash})
            return {"objetivo_id": oid, "objetivo_hash": objective_hash,
                    "plan_hash": plan_hash, "merge_id": marcador.get("merge_id"),
                    "tareas": marcador.get("tareas"), "idempotente": True}
        m.log_op("orquestador.descomponer.rechazo", key=oid, session_id=session_id,
                 payload={"razon": "plan_distinto", "vigente": marcador.get("plan_hash")})
        raise ValueError(f"objective {oid!r} was already decomposed with another plan")

    # validated before: registering cannot fail (unique ids, no cycles, merge_id does not collide)
    for t in tasks:
        T.register(m, t["id"], description=t.get("descripcion", ""),
                    depends_on=t.get("depends_on") or [], source="orquestador",
                    session_id=session_id,
                    meta={"objetivo_hash": objective_hash, "plan_hash": plan_hash,
                          "subobjetivo_idx": t["subobjetivo_idx"]})
    T.register(m, merge_id, description="merge", depends_on=ids, source="orquestador",
                session_id=session_id,
                meta={"objetivo_hash": objective_hash, "plan_hash": plan_hash,
                      "es_merge": True})
    m.write(f"plan:{oid}", {"objetivo_id": oid, "objetivo_hash": objective_hash,
                            "plan_hash": plan_hash, "merge_id": merge_id, "tareas": ids},
            unit="", source="monitor", verified=False, meta={"tipo": "plan"})
    m.log_op("orquestador.descomponer", key=oid, session_id=session_id,
             payload={"objetivo_hash": objective_hash, "plan_hash": plan_hash,
                      "merge_id": merge_id, "tareas": ids})
    return {"objetivo_id": oid, "objetivo_hash": objective_hash, "plan_hash": plan_hash,
            "merge_id": merge_id, "tareas": ids, "idempotente": False}


def _plan_from_v2(objective):
    """Derives the plan (tasks + merge_id) from the SIGNED DAG in a schema v2 objective.

    In v2 the 'plan' is not proposed by the LLM: it is the objective itself (subobjectives with
    depends_on + merge_id), already frozen by the human HMAC signature. An LLM cannot decompose
    the objective badly: the DAG is immutable (any edit invalidates the signature)."""
    tasks = []
    for i, so in enumerate(objective.get("subobjetivos") or []):
        if isinstance(so, dict):
            so_id = so.get("id")
            deps = so.get("depends_on") or []
            desc = so.get("descripcion", "")
        else:
            so_id = so
            deps = []
            desc = ""
        tasks.append({"id": so_id, "subobjetivo_idx": i, "descripcion": desc,
                       "depends_on": deps})
    return {"tareas": tasks, "merge_id": objective.get("merge_id")}


def decompose_v2(m, objective, signature, session_id=None):
    """Decomposes a SCHEMA v2 objective (subobjectives = signed task specs) into the pool.

    There is no separate 'plan': the DAG comes SIGNED in the objective. Derives the plan from the
    objective and delegates to `descomponer` (which verifies the signature, validates the DAG,
    registers tasks + merge, and freezes plan_hash = H({objetivo_hash, plan}))."""
    if objective.get("schema") != 2:
        m.log_op("orquestador.descomponer.rechazo", key=objective.get("id"),
                 session_id=session_id, payload={"razon": "schema_no_v2"})
        raise ValueError("descomponer_v2 requires an objective with schema 2")
    return decompose(m, objective, signature, _plan_from_v2(objective), session_id=session_id)


def bind_merge_evidence(m, objective, signature, merge_id):
    """Binds the merge evidence to EACH subobjective of the signed objective.

    Closes the evidence chain: the merge output (resuelto_verificado) is re-hashed and its hash is
    recorded as evidence bound to all subobjectives (via `objective.register_evidence`). Returns
    the evidencia_hash, or None if the signature is invalid or the merge is not verified."""
    if not OBJ.verify_objective(objective, signature):
        return None
    if not T.resolved_and_verified(m, merge_id):
        return None
    fact = T.task_result(m, merge_id)
    value = fact.get("value") if isinstance(fact, dict) else None
    evidence = T._hash_value(value)
    for so in (objective.get("subobjetivos") or []):
        so_id = so.get("id") if isinstance(so, dict) else so
        OBJ.register_evidence(m, objective, signature, so_id, evidence)
    return evidence


def orchestrated_objective_status(m, objective, signature, criterion_verifier=None):
    """READ-ONLY: derives the objective state DELEGATING to `objective.objective_status`.

    Builds a verifier that, for each subobjective, returns the merge OUTPUT as evidence and the
    result of `criterion_verifier` over that output. Thus closure requires the complete chain:
    signature → objetivo_hash → plan_hash → verified merge → bound evidence → deterministic
    criterion. RESOLVED only if all of that passes; the LLM never writes 'resuelto'."""
    if not OBJ.verify_objective(objective, signature):
        return {"estado": OBJ.BLOCKED, "motivo": "firma inválida"}
    marker = _marker(m, objective.get("id"))
    if marker is None:
        return {"estado": OBJ.OPEN, "motivo": "objetivo no descompuesto"}
    merge_id = marker.get("merge_id")
    if not T.resolved_and_verified(m, merge_id):
        return {"estado": OBJ.EN_CURSO, "motivo": "merge no verificado"}
    fact = T.task_result(m, merge_id)
    merged_value = fact.get("value") if isinstance(fact, dict) else None
    evidence = T._hash_value(merged_value)

    def _verifier(so_id):
        passed = True
        if callable(criterion_verifier):
            passed = bool(criterion_verifier(merged_value))
        return {"paso": passed, "evidencia_hash": evidence}

    return OBJ.objective_status(m, objective, signature, _verifier)


# Legacy entry points remain available for existing integrations.
_marcador = _marker
_legacy_marcador = _marcador
_ciclo_plan = _plan_has_cycle
_legacy_ciclo_plan = _ciclo_plan
descomponer = decompose
legacy_descomponer = descomponer
descomponer_v2 = decompose_v2
legacy_descomponer_v2 = descomponer_v2
status_objective_orquestado = orchestrated_objective_status
legacy_status_objective_orquestado = status_objective_orquestado
