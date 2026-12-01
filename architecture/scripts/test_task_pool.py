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
print("[1] registrar + ready (dependencias imponen orden)")
print("=" * 70)
m = fresh()
T.register(m, "c", depends_on=("a", "b"))
T.register(m, "a")
T.register(m, "b")
check("1a. c NO ready (a,b pendientes)", T.ready(m, "c") is False)
check("1b. a y b ready (sin deps)", T.ready(m, "a") and T.ready(m, "b"))

print("\n[2] tomar (claim) + atomicidad (CAS)")
print("=" * 70)
check("2a. tomar a → True", T.take_task(m, "a", "s1") is True)
check("2b. tomar a de nuevo → False", T.take_task(m, "a", "s2") is False)
check("2c. estado a = en_curso", T.status(m, "a") == T.EN_CURSO)
check("2d. agent_id a = s1", (T._leer(m, "a") or {}).get("agent_id") == "s1")

print("\n[3] resolver CON EVIDENCIA (ownership + verificado derivado)")
print("=" * 70)
ref_a, hash_a = _ref(m, "resultado:a", {"valor": 42})
check("3a. resolver a sin evidencia → False", T.resolve(m, "a", "s1", None, None) is False)
check("3b. resolver a (dueño s1 + evidencia) → True",
      T.resolve(m, "a", "s1", ref_a, hash_a) is True)
check("3c. resolver a por s2 → False (ya resuelto/no dueño)",
      T.resolve(m, "a", "s2", ref_a, hash_a) is False)
check("3d. resuelto_verificado a → True", T.resolved_and_verified(m, "a") is True)
check("3e. resultado a devuelve el fact", (T.task_result(m, "a") or {}).get("value") == {"valor": 42})
check("3f. resolved_by a = s1 (auditable)", (T._leer(m, "a") or {}).get("resolved_by") == "s1")

print("\n[4] fallida es resultado de primera clase")
print("=" * 70)
ref_b, hash_b = _ref(m, "resultado:b", {"valor": 7})
check("4a. tomar b (s2) → True", T.take_task(m, "b", "s2") is True)
check("4b. fallar b (s2) → True", T.fallar(m, "b", "s2", reason="timeout") is True)
check("4c. estado b = fallida", T.status(m, "b") == T.FALLIDA)
check("4d. c ready (a resuelto, b fallida cierra DAG)", T.ready(m, "c") is True)

print("\n[5] evidencia que no matchea → NO verificado")
print("=" * 70)
m2 = fresh()
T.register(m2, "a")
T.take_task(m2, "a", "s1")
ref, _ = _ref(m2, "resultado:a", {"valor": 42})
# hash FALSO: no matchea el value del fact
T.resolve(m2, "a", "s1", ref, "0" * 64)
check("5a. resuelto_verificado con hash falso → False", T.resolved_and_verified(m2, "a") is False)

print("\n[6] ciclos (self + forward)")
print("=" * 70)
m3 = fresh()
try:
    T.register(m3, "self", depends_on=("self",))
    check("6a. self-ciclo A→A detectado", False)
except ValueError:
    check("6a. self-ciclo A→A detectado", True)
m4 = fresh()
T.register(m4, "x", depends_on=("y",))
try:
    T.register(m4, "y", depends_on=("x",))
    check("6b. forward x→y→x detectado", False)
except ValueError:
    check("6b. forward x→y→x detectado", True)

print("\n[7] duplicado y dep pendiente")
print("=" * 70)
m5 = fresh()
T.register(m5, "a")
try:
    T.register(m5, "a")
    check("7a. duplicado rechazado", False)
except ValueError:
    check("7a. duplicado rechazado", True)
T.register(m5, "z", depends_on=("w",))
check("7b. z nunca ready (dep inexistente)", T.ready(m5, "z") is False)

print("\n[8] trazabilidad (journal de ops, dictamen Fable paso 2)")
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
    check("8z. ciclo NO detectado", False)
except ValueError:
    pass
j = _journal(m6)
ops = [r["op"] for r in j]
check("8a. tomar inexistente queda en journal", "tarea.tomar.rechazo" in ops)
check("8b. registrar con ciclo queda en journal", "tarea.registrar.rechazo" in ops)
seqs = [r["seq"] for r in j]
check("8c. seq monótono creciente (único)",
      seqs == sorted(seqs) and len(seqs) == len(set(seqs)))

m7 = fresh()
T.register(m7, "a", session_id="sess:1")
check("8d. registered_by = session_id cuando hay sesión",
      (T._leer(m7, "a") or {}).get("registered_by") == "sess:1")

print("\n[9] reclaim (release_session, dictamen Fable paso 4)")
print("=" * 70)
m8 = fresh()
T.register(m8, "a")
T.register(m8, "b")
T.take_task(m8, "a", "s1")
T.take_task(m8, "b", "s2")  # otra sesión, no debe tocarla
check("9a. liberar s1 devuelve ['a']", T.release_session(m8, "s1") == ["a"])
check("9b. a vuelve a pendiente", T.status(m8, "a") == T.PENDING)
check("9c. agent_id a = None", (T._leer(m8, "a") or {}).get("agent_id") is None)
check("9d. b sigue en_curso (no era de s1)", T.status(m8, "b") == T.EN_CURSO)
# fencing: el zombi s1 (claim viejo) no puede resolver a tras el reclaim
ref_a, hash_a = _ref(m8, "resultado:a", {"valor": 1})
check("9e. zombi s1 no resuelve a tras reclaim",
      T.resolve(m8, "a", "s1", ref_a, hash_a) is False)
check("9f. a ready de nuevo", T.ready(m8, "a") is True)
check("9g. s2 puede tomar a ahora", T.take_task(m8, "a", "s2") is True)
check("9h. liberar sesión sin tareas → []", T.release_session(m8, "nadie") == [])

print("\n[10] flujo de datos (inputs, dictamen Fable paso 5)")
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
check("10a. merge recibe 2 inputs", len(ins) == 2)
check("10b. input a = resultado fijado (versión pinneada)",
      (by_dep.get("a", {}).get("resultado") or {}).get("value") == {"x": 1})
check("10c. input b = resultado fijado",
      (by_dep.get("b", {}).get("resultado") or {}).get("value") == {"y": 2})
check("10d. estado de deps resuelto", all(i["estado"] == T.RESUELTO for i in ins))
# un dep FALLIDA: su resultado es None pero no cuelga el flujo
m10 = fresh()
T.register(m10, "a")
T.register(m10, "m", depends_on=("a",))
T.take_task(m10, "a", "s1")
T.fallar(m10, "a", "s1", reason="sin datos")
check("10e. dep fallida → resultado None, estado fallida",
      T.inputs(m10, "m")[0]["resultado"] is None
      and T.inputs(m10, "m")[0]["estado"] == T.FALLIDA)

print(f"\nRESULT: {PASS} PASS / {FAIL} FAIL")
sys.exit(1 if FAIL else 0)
