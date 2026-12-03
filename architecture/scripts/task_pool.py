#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""task_pool.py — TASK POOL with dependencies (DAG) + atomic claim.

Minimal core for "N concurrent agents take tasks from a pool". Answers the design question: "does
each agent take whichever it wants, or in order if it must". Answer: an agent can take any READY task
(dependencies resolved); the "in order" is imposed by the `depends_on` DAG (topological order), not
a FIFO queue.

Each task lives in governed memory under `tarea:<id>` with:
  {id, descripcion, estado, depends_on, agent_id}
  estado ∈ {pendiente, en_curso, resuelto, fallida}.

ATOMICITY INVARIANT: `take_task()` does NOT use a lock; the race "two agents take the same task" is
resolved because the only one that runs `take_task()` is the MONITOR (single-writer, one process/
thread). The read-check-write of `take_task()` is atomic WITHIN a monitor op. Outside that invariant,
`take_task()` is not thread-safe (it must be serialized, which is exactly what the monitor does).

Fable 5.2 ruling (5 steps) — implemented state:
  1. ownership + legal transitions + CAS + cycle          ✅
  2. traceability: journal (`log_op`) + session registry ✅ (sessions.py)
  3. evidence: `resolve` requires resultado_ref + hash; `fail` as a 1st-class result ✅
  4. reclaim: `release_session` (disconnection) + fencing by claim version ✅
  5. data flow: `inputs` (dep results by pinned version); merge = sink node ✅
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

PENDING = "pendiente"
IN_PROGRESS = "en_curso"
RESOLVED = "resuelto"
FAILED = "fallida"

TASK_PREFIX = "tarea:"


def _make_key(id):
    return TASK_PREFIX + id


def _fact(m, id):
    """Full fact (value + version) of the task, or None. The version feeds the CAS."""
    return m.current_raw(_make_key(id))


def _read_task(m, id):
    """Reads the task's raw value (internal bookkeeping: does not filter by authority)."""
    f = _fact(m, id)
    return f.get("value") if f else None


def _write(m, id, value, source):
    return m.write(_make_key(id), value, unit="", source=source, verified=False,
                   meta={"tipo": "tarea"})


def _write_cas(m, id, value, expected_version, source):
    """Version CAS (Fable ruling): writes ONLY if the version did not change since reading.
    Returns the new version, or None if it lost the race."""
    return m.write_cas(_make_key(id), value, expected_version, unit="", source=source,
                       verified=False, meta={"tipo": "tarea"})


def register(m, id, description="", depends_on=(), source="orquestador", session_id=None,
              meta=None):
    """Registers a PENDING task. Rejects a duplicate id or if it introduces a CYCLE in the DAG.

    `depends_on` = ids of tasks that must be RESOLVED before this one is claimable. Allows forward
    references (a not-yet-registered dep); the cycle is detected when registering the dep (when its
    `depends_on` points back to this task).

    `meta` (optional dict) is merged into the value (e.g. the orchestrator binds `objetivo_hash`,
    `plan_hash`, `subobjetivo_idx` for the objective→plan→task evidence chain).

    Fable ruling (step 2, traceability): each op —including REJECTION for duplicate/cycle— is
    recorded in the journal (`log_op`) with its `session_id`. `session_id` is injected by the
    monitor; `registered_by` falls back to `fuente` if there is no session (backward
    compatibility)."""
    if _read_task(m, id) is not None:
        m.log_op("tarea.registrar.rechazo", key=id, session_id=session_id,
                 payload={"razon": "duplicado"})
        raise ValueError(f"task already registered: {id}")
    deps = list(depends_on)
    if _has_cycle(m, id, deps):
        m.log_op("tarea.registrar.rechazo", key=id, session_id=session_id,
                 payload={"razon": "ciclo", "depends_on": deps})
        raise ValueError(f"cycle detected while registering {id} (a dependency transitively depends on {id})")
    registered_by = session_id or source
    value = {"id": id, "descripcion": description, "estado": PENDING,
             "depends_on": deps, "agent_id": None, "registered_by": registered_by}
    if meta:
        value.update(meta)
    version = _write(m, id, value, source)
    m.log_op("tarea.registrar", key=id, session_id=session_id,
             payload={"descripcion": description, "depends_on": deps,
                      "registered_by": registered_by, "version": version})
    return _make_key(id)


def _has_cycle(m, new_id, deps):
    """Does any of `deps` depend (transitively) on `new_id`? DFS over `depends_on`."""
    stack = list(deps)
    visited = set()
    while stack:
        d = stack.pop()
        if d == new_id:
            return True
        if d in visited:
            continue
        visited.add(d)
        t = _read_task(m, d)
        if t:
            stack.extend(t.get("depends_on", []))
    return False


def status(m, id):
    """Current task state (or None if it does not exist)."""
    t = _read_task(m, id)
    return t.get("estado") if t else None


def ready(m, id):
    """Is the task claimable? = pendiente AND all its dependencies in TERMINAL state (resolved or
    failed). A failed dependency does NOT hang the DAG: the dependent can proceed and consult
    `dependencies_resolved` to know which one failed."""
    t = _read_task(m, id)
    if t is None or t.get("estado") != PENDING:
        return False
    return all((_read_task(m, d) or {}).get("estado") in (RESOLVED, FAILED)
               for d in t.get("depends_on", []))


def ready_lists(m, ids=None):
    """Ids of tasks ready to claim (pendiente + resolved deps)."""
    if ids is None:
        ids = [k[len(TASK_PREFIX):] for k in m.raw_keys(TASK_PREFIX)]
    return [i for i in ids if ready(m, i)]


def take_task(m, id, session_id):
    """Atomic claim: pendiente+ready → en_curso, with version CAS.

    Returns True if THIS caller won the task; False if it was already claimed, resolved, not-ready
    or lost the version race. `session_id` is the identity the monitor assigns. Each outcome (won
    or rejection) is recorded in the journal (`log_op`, Fable ruling step 2)."""
    f = _fact(m, id)
    if f is None:
        m.log_op("tarea.tomar.rechazo", key=id, session_id=session_id,
                 payload={"razon": "inexistente"})
        return False
    t = f.get("value")
    if t.get("estado") != PENDING:
        m.log_op("tarea.tomar.rechazo", key=id, session_id=session_id,
                 payload={"razon": "estado", "estado": t.get("estado")})
        return False
    if not ready(m, id):
        m.log_op("tarea.tomar.rechazo", key=id, session_id=session_id,
                 payload={"razon": "no_ready", "depends_on": t.get("depends_on", [])})
        return False
    t = dict(t)
    t["estado"] = IN_PROGRESS
    t["agent_id"] = session_id
    version = _write_cas(m, id, t, f["version"], "monitor")
    if version is None:
        m.log_op("tarea.tomar.rechazo", key=id, session_id=session_id,
                 payload={"razon": "carrera_version"})
        return False
    m.log_op("tarea.tomar", key=id, session_id=session_id,
             payload={"agent_id": session_id, "version": version})
    return True


def resolve(m, id, session_id, result_ref, evidence_hash):
    """Marks RESOLVED with evidence (Fable ruling step 3). OWNERSHIP + CAS.

    `resultado_ref` = {key, version} of a fact in governed memory (the task OUTPUT).
    `evidencia_hash` = canonical hash of that output (captured by the orchestrator, not the agent).
    Rejects if there is no result/evidence (anti 'false resolved' that propagates through the DAG).
    Each outcome is recorded in the journal (`log_op`, Fable ruling step 2)."""
    def _rejection(reason, **extra):
        m.log_op("tarea.resolver.rechazo", key=id, session_id=session_id,
                 payload={"razon": reason, **extra})
        return False
    if not isinstance(result_ref, dict) or "key" not in result_ref \
            or "version" not in result_ref:
        return _rejection("resultado_ref_invalido")
    if not isinstance(evidence_hash, str) or not evidence_hash:
        return _rejection("evidencia_faltante")
    f = _fact(m, id)
    if f is None:
        return _rejection("inexistente")
    t = f.get("value")
    if t.get("estado") != IN_PROGRESS:
        return _rejection("estado", estado=t.get("estado"))
    if t.get("agent_id") != session_id:
        return _rejection("no_dueno", agent_id=t.get("agent_id"))
    t = dict(t)
    t["estado"] = RESOLVED
    t["agent_id"] = None
    t["resolved_by"] = session_id
    t["resultado_ref"] = result_ref
    t["evidencia_hash"] = evidence_hash
    version = _write_cas(m, id, t, f["version"], "monitor")
    if version is None:
        return _rejection("carrera_version")
    m.log_op("tarea.resolver", key=id, session_id=session_id,
             payload={"resultado_ref": result_ref, "evidencia_hash": evidence_hash,
                      "resolved_by": session_id, "version": version})
    return True


def fail(m, id, session_id, reason=""):
    """Marks FAILED (a failure is a first-class result, not a lying 'resuelto').
    OWNERSHIP + CAS. Unblocks dependents like resolved (avoids hanging the DAG). Each outcome is
    recorded in the journal (`log_op`, Fable ruling step 2)."""
    def _rejection(rejection_reason, **extra):
        m.log_op("tarea.fallar.rechazo", key=id, session_id=session_id,
                 payload={"razon": rejection_reason, **extra})
        return False
    f = _fact(m, id)
    if f is None:
        return _rejection("inexistente")
    t = f.get("value")
    if t.get("estado") != IN_PROGRESS:
        return _rejection("estado", estado=t.get("estado"))
    if t.get("agent_id") != session_id:
        return _rejection("no_dueno", agent_id=t.get("agent_id"))
    t = dict(t)
    t["estado"] = FAILED
    t["agent_id"] = None
    t["resolved_by"] = session_id
    t["motivo"] = reason
    version = _write_cas(m, id, t, f["version"], "monitor")
    if version is None:
        return _rejection("carrera_version")
    m.log_op("tarea.fallar", key=id, session_id=session_id,
             payload={"resolved_by": session_id, "motivo": reason, "version": version})
    return True


def release_session(m, session_id, reason="desconexion"):
    """RECLAIM (Fable ruling step 4): returns the IN_PROGRESS tasks of `session_id` to PENDING.

    Called when the monitor sees an agent socket die (lazy lease: evaluated at the disconnection
    event, NOT with timers). Each task returns to `pendiente` with an explicit reason.

    FENCING = the claim version: the transition uses version CAS, so a zombie retaining the old
    claim version can NOT resolve after the reclaim (its CAS fails: the version already advanced).
    Returns the list of released ids."""
    liberadas = []
    for id in [k[len(TASK_PREFIX):] for k in m.raw_keys(TASK_PREFIX)]:
        f = _fact(m, id)
        if f is None:
            continue
        t = f.get("value")
        if not t or t.get("estado") != IN_PROGRESS or t.get("agent_id") != session_id:
            continue
        new_value = dict(t)
        new_value["estado"] = PENDING
        new_value["agent_id"] = None
        new_value["reclaimed_by"] = session_id
        new_value["motivo_reclaim"] = reason
        version = _write_cas(m, id, new_value, f["version"], "monitor")
        if version is None:
            m.log_op("tarea.reclaim.rechazo", key=id, session_id=session_id,
                     payload={"razon": "carrera_version"})
            continue
        m.log_op("tarea.reclaim", key=id, session_id=session_id,
                 payload={"motivo": reason, "version": version})
        liberadas.append(id)
    return liberadas


def _hash_value(value):
    import hashlib
    import json
    canon = json.dumps(value, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def task_result(m, id):
    """Reads the OUTPUT of a resolved task (the fact resultado_ref points to), or None."""
    t = _read_task(m, id)
    if not t or t.get("estado") != RESOLVED:
        return None
    ref = t.get("resultado_ref")
    if not isinstance(ref, dict):
        return None
    return m.get_version(ref.get("key"), ref.get("version"))


def resolved_and_verified(m, id):
    """DERIVED (not stored, Fable ruling): a resolved task is VERIFIED only if its resultado_ref
    points to an existing fact whose value hashes to the recorded evidencia_hash. The agent does
    not write 'resuelto'; here it is CHECKED against the bound evidence."""
    t = _read_task(m, id)
    if not t or t.get("estado") != RESOLVED:
        return False
    ref = t.get("resultado_ref")
    if not isinstance(ref, dict):
        return False
    f = m.get_version(ref.get("key"), ref.get("version"))
    if f is None:
        return False
    return _hash_value(f.get("value")) == t.get("evidencia_hash")


def dependencies_resolved(m, id):
    """List (dep_id, estado) of a task's dependencies (for audit)."""
    t = _read_task(m, id)
    if t is None:
        return []
    return [(d, status(m, d)) for d in t.get("depends_on", [])]


def inputs(m, id):
    """DATA FLOW (Fable ruling step 5): FIXED results of the dependencies.

    Each dep is read by its `resultado_ref` (PINNED version), not by `current()` (which could
    advance after this task started). Returns [{dep, estado, resultado}] where `resultado` is the
    value of the fact `resultado_ref` points to (None if the dep failed or has no output).

    MERGE = sink node: a task whose `depends_on` are the subtasks, and whose `resolver` records
    the combined output. `inputs` is what that node consumes to produce the merge."""
    t = _read_task(m, id)
    if t is None:
        return []
    output = []
    for d in t.get("depends_on", []):
        output.append({
            "dep": d,
            "estado": status(m, d),
            "resultado": task_result(m, d),
        })
    return output


if __name__ == "__main__":
    from sqlite_memory import HCMAMemorySQLite
    m = HCMAMemorySQLite(":memory:")

    def _resolve_demo(tid, ses):
        v = m.write(f"resultado:{tid}", {"valor": 1}, unit="", source="calculadora",
                    verified=True)
        ref = {"key": f"resultado:{tid}", "version": v}
        return resolve(m, tid, ses, ref, _hash_value({"valor": 1}))

    register(m, "c", "calcular X", depends_on=("a", "b"))
    register(m, "a", "datos de entrada")
    register(m, "b", "modelo")
    print("ready c (a,b pendientes):", ready(m, "c"))
    print("tomar a:", take_task(m, "a", "s1"), "| resolver a (dueño s1):", _resolve_demo("a", "s1"))
    print("tomar b:", take_task(m, "b", "s2"), "| resolver b (dueño s2):", _resolve_demo("b", "s2"))
    print("ready c (a,b resueltos):", ready(m, "c"))
    print("listas_ready:", ready_lists(m))
    print("tomar c:", take_task(m, "c", "s1"))
    # second claim must fail (already en_curso)
    print("tomar c de nuevo (debe False):", take_task(m, "c", "s2"))
    # ownership: another agent cannot resolve c
    print("resolver c por s2 (debe False, no es dueño):", _resolve_demo("c", "s2"))
    # cycle (forward reference): x depends on y, then y depends on x → cycle
    try:
        register(m, "x", depends_on=("y",))   # forward ref, OK
        register(m, "y", depends_on=("x",))   # cycle x→y→x → must fail
        print("ERROR: no detectó ciclo")
    except ValueError as e:
        print("OK ciclo:", e)
    # duplicate
    try:
        register(m, "a", depends_on=())
        print("ERROR: no detectó duplicado")
    except ValueError as e:
        print("OK duplicado:", e)
