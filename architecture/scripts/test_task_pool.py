#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_task_pool.py — pool de tareas: DAG + claim + ownership + CAS + evidencia + fallida."""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import task_pool as T                             # noqa: E402

PASS = 0
FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ✅ {name}")
    else:
        FAIL += 1
        print(f"  ❌ {name}  {detail}")
    return cond


def fresh():
    return HCMAMemorySQLite(":memory:")


def _ref(m, key, value):
    """Escribe un resultado como fact y devuelve (resultado_ref, evidencia_hash)."""
    v = m.write(key, value, unit="", source="calculadora", verified=True)
    return {"key": key, "version": v}, T._hash_value(value)


print("=" * 70)
print("[1] register + ready (dependencies impose ordering)")
print("=" * 70)
m = fresh()
T.register(m, "c", depends_on=("a", "b"))
T.register(m, "a")
T.register(m, "b")
check("1a. c is NOT ready (a and b pending)", T.ready(m, "c") is False)
check("1b. a and b ready (no dependencies)", T.ready(m, "a") and T.ready(m, "b"))

print("\n[2] claim + atomicity (CAS)")
print("=" * 70)
check("2a. claim a → True", T.take_task(m, "a", "s1") is True)
check("2b. claim a again → False", T.take_task(m, "a", "s2") is False)
check("2c. a state = in progress", T.status(m, "a") == T.IN_PROGRESS)
check("2d. agent_id a = s1", (T._read_task(m, "a") or {}).get("agent_id") == "s1")

print("\n[3] resolve WITH EVIDENCE (ownership + derived verification)")
print("=" * 70)
ref_a, hash_a = _ref(m, "resultado:a", {"valor": 42})
check("3a. resolve a without evidence → False", T.resolve(m, "a", "s1", None, None) is False)
check("3b. resolve a (owner s1 + evidence) → True",
      T.resolve(m, "a", "s1", ref_a, hash_a) is True)
check("3c. resolve a as s2 → False (already resolved/not owner)",
      T.resolve(m, "a", "s2", ref_a, hash_a) is False)
check("3d. verified resolution of a → True", T.resolved_and_verified(m, "a") is True)
check("3e. result a returns the fact", (T.task_result(m, "a") or {}).get("value") == {"valor": 42})
check("3f. resolved_by a = s1 (auditable)", (T._read_task(m, "a") or {}).get("resolved_by") == "s1")

print("\n[4] failure is a first-class result")
print("=" * 70)
ref_b, hash_b = _ref(m, "resultado:b", {"valor": 7})
check("4a. claim b (s2) → True", T.take_task(m, "b", "s2") is True)
check("4b. fail b (s2) → True", T.fail(m, "b", "s2", reason="timeout") is True)
check("4c. b state = failed", T.status(m, "b") == T.FAILED)
check("4d. c ready (a resolved, b failed; DAG advances)", T.ready(m, "c") is True)

print("\n[5] nonmatching evidence → NOT verified")
print("=" * 70)
m2 = fresh()
T.register(m2, "a")
T.take_task(m2, "a", "s1")
ref, _ = _ref(m2, "resultado:a", {"valor": 42})
# hash FALSO: no matchea el value del fact
T.resolve(m2, "a", "s1", ref, "0" * 64)
check("5a. verified resolution with fake hash → False", T.resolved_and_verified(m2, "a") is False)

print("\n[6] cycles (self + forward)")
print("=" * 70)
m3 = fresh()
try:
    T.register(m3, "self", depends_on=("self",))
    check("6a. self-cycle A→A detected", False)
except ValueError:
    check("6a. self-cycle A→A detected", True)
m4 = fresh()
T.register(m4, "x", depends_on=("y",))
try:
    T.register(m4, "y", depends_on=("x",))
    check("6b. forward cycle x→y→x detected", False)
except ValueError:
    check("6b. forward cycle x→y→x detected", True)

print("\n[7] duplicate and pending dependency")
print("=" * 70)
m5 = fresh()
T.register(m5, "a")
try:
    T.register(m5, "a")
    check("7a. duplicate rejected", False)
except ValueError:
    check("7a. duplicate rejected", True)
T.register(m5, "z", depends_on=("w",))
check("7b. z never ready (missing dependency)", T.ready(m5, "z") is False)

print("\n[8] traceability (operation journal, Fable step 2)")
print("=" * 70)

def _journal(mm):
    rows = mm.conn.execute(
        "SELECT seq, op, key, payload FROM facts_log ORDER BY seq").fetchall()
    return [dict(r) for r in rows]

m6 = fresh()
T.take_task(m6, "no_existe", "s1")                 # tomar que PIERDE (inexistente)
T.register(m6, "x", depends_on=("y",))          # forward ref OK
try:
    T.register(m6, "y", depends_on=("x",))      # ciclo → rechazo
    check("8z. cycle NOT detected", False)
except ValueError:
    pass
j = _journal(m6)
ops = [r["op"] for r in j]
check("8a. claiming a missing task is journaled", "tarea.tomar.rechazo" in ops)
check("8b. cycle rejection is journaled", "tarea.registrar.rechazo" in ops)
seqs = [r["seq"] for r in j]
check("8c. sequence increases monotonically (unique)",
      seqs == sorted(seqs) and len(seqs) == len(set(seqs)))

m7 = fresh()
T.register(m7, "a", session_id="sess:1")
check("8d. registered_by = session_id when a session exists",
      (T._read_task(m7, "a") or {}).get("registered_by") == "sess:1")

print("\n[9] reclaim (release_session, dictamen Fable paso 4)")
print("=" * 70)
m8 = fresh()
T.register(m8, "a")
T.register(m8, "b")
T.take_task(m8, "a", "s1")
T.take_task(m8, "b", "s2")  # otra sesión, no debe tocarla
check("9a. release s1 returns ['a']", T.release_session(m8, "s1") == ["a"])
check("9b. a returns to pending", T.status(m8, "a") == T.PENDING)
check("9c. agent_id a = None", (T._read_task(m8, "a") or {}).get("agent_id") is None)
check("9d. b remains in progress (not owned by s1)", T.status(m8, "b") == T.IN_PROGRESS)
# fencing: el zombi s1 (claim viejo) no puede resolver a tras el reclaim
ref_a, hash_a = _ref(m8, "resultado:a", {"valor": 1})
check("9e. zombie s1 cannot resolve a after reclaim",
      T.resolve(m8, "a", "s1", ref_a, hash_a) is False)
check("9f. a is ready again", T.ready(m8, "a") is True)
check("9g. s2 can claim a now", T.take_task(m8, "a", "s2") is True)
check("9h. release a session without tasks → []", T.release_session(m8, "nadie") == [])

print("\n[10] data flow (inputs, Fable step 5)")
print("=" * 70)
m9 = fresh()
T.register(m9, "a")
T.register(m9, "b")
T.register(m9, "merge", depends_on=("a", "b"))
T.take_task(m9, "a", "s1")
ref_a, hash_a = _ref(m9, "resultado:a", {"x": 1})
T.resolve(m9, "a", "s1", ref_a, hash_a)
T.take_task(m9, "b", "s2")
ref_b, hash_b = _ref(m9, "resultado:b", {"y": 2})
T.resolve(m9, "b", "s2", ref_b, hash_b)
ins = T.inputs(m9, "merge")
by_dep = {i["dep"]: i for i in ins}
check("10a. merge receives two inputs", len(ins) == 2)
check("10b. input a = pinned result version",
      (by_dep.get("a", {}).get("resultado") or {}).get("value") == {"x": 1})
check("10c. input b = pinned result",
      (by_dep.get("b", {}).get("resultado") or {}).get("value") == {"y": 2})
check("10d. dependency state is resolved", all(i["estado"] == T.RESOLVED for i in ins))
# un dep FALLIDA: su resultado es None pero no cuelga el flujo
m10 = fresh()
T.register(m10, "a")
T.register(m10, "m", depends_on=("a",))
T.take_task(m10, "a", "s1")
T.fail(m10, "a", "s1", reason="sin datos")
check("10e. failed dependency → result None, failed state",
      T.inputs(m10, "m")[0]["resultado"] is None
      and T.inputs(m10, "m")[0]["estado"] == T.FAILED)

print(f"\nRESULT: {PASS} PASS / {FAIL} FAIL")
sys.exit(1 if FAIL else 0)
