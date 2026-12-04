#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_refinement_lean.py — R3 (refinement) por CONFORMANCIA: el código Python satisface las
MISMAS propiedades que los teoremas Lean de `spec/lean/HCMA.lean`.

No es una prueba formal de que el Python "refina" la spec (eso requeriría verificar
hashlib/json/SQLite, fuera de alcance). Es el puente honesto: cada teorema Lean tiene acá una
aserción EJECUTADA sobre el código real, mapeada por nombre. Si una aserción falla, el teorema no
se cumple en la implementación (y viceversa, la conformancia no sustituye al type-check de Lean).

Mapeo teorema ↔ aserción:
  - chainHead_append            -> el head es fold de sha256(prev ++ "|" ++ payload); prefijo no se recomputa
  - tamper_changes_head         -> cambiar un payload/hash cambia el head (fingerprint)
  - verify_valid                -> cadena sana => verify() ok
  - tamper_breaks_validity      -> editar un hash => cadena_rota
  - head_eq_chainHead           -> head == fold sobre los payloads
  - I1_authority                -> authority=1 ⟹ verified=1 ∧ stale=0
  - I11_untrusted_never_canonical -> fuente no confiable nunca authority=1
  - I1_single_authority_per_key -> a lo sumo UN authority=1 por key
"""
import os, sys, tempfile, json, hashlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sqlite_memory import HCMAMemorySQLite, TRUSTED_SOURCES


def _tmp():
    return os.path.join(tempfile.mkdtemp(), "hcma.db")


PASS = 0
FAIL = 0


def check(theorem, name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ✅ [{theorem}] {name}")
    else:
        FAIL += 1
        print(f"  ❌ [{theorem}] {name}  {detail}")
    return cond


# ── I3: cadena de hash (chainHead_append / head_eq_chainHead / verify_valid) ──
m = HCMAMemorySQLite(_tmp())
m.write("a", 1, source="usuario", verified=True)
m.write("b", 2, source="calculadora", verified=True, derived_from={"a": 1})

rows = m.conn.execute("SELECT seq, payload, hash FROM facts_log ORDER BY seq").fetchall()
# chainHead_append / head_eq_chainHead: head = fold de sha256(prev ++ "|" ++ payload)
prev = ""
ok_fold = True
for r in rows:
    recomputed = hashlib.sha256((prev + "|" + r["payload"]).encode()).hexdigest()
    if recomputed != r["hash"]:
        ok_fold = False
        break
    prev = r["hash"]
check("chainHead_append", "head = fold de sha256(prev ++ '|' ++ payload) sobre facts_log", ok_fold)

# verify_valid: cadena sana => ok
r = m.verify()
check("verify_valid", "verify() de una cadena sana => ok", r["ok"] is True, r.get("problemas"))

# tamper_breaks_validity / tamper_changes_head: editar un hash rompe la cadena
m.conn.execute("UPDATE facts_log SET hash='deadbeef' WHERE seq=1")
m.conn.commit()
r = m.verify()
check("tamper_breaks_validity", "editar un hash => cadena_rota",
      (not r["ok"]) and any(p["tipo"] == "cadena_rota" for p in r["problemas"]), r)
m.close()

# ── I1 / I11: autoridad ──
m2 = HCMAMemorySQLite(_tmp())
# I11_untrusted_never_canonical / I11_agent_cannot_force: modelo (no confiable) NO gana autoridad
m2.write("dato:modelo", {"x": 1}, source="modelo", verified=True)
f = m2.current("dato:modelo")
check("I11_untrusted_never_canonical", "source='modelo' verified=True NO gana autoridad", f is None)

# I1_authority: todo authority=1 cumple verified=1 ∧ stale=0
m2.write("z", 3, source="usuario", verified=True)
rows = m2.conn.execute("SELECT verified, stale FROM facts WHERE authority=1").fetchall()
check("I1_authority", "∀ authority=1: verified=1 ∧ stale=0",
      all(r["verified"] == 1 and r["stale"] == 0 for r in rows), rows)

# I1_single_authority_per_key: a lo sumo UN authority=1 por key
m2.write("z", 4, source="usuario", verified=True)  # pisa la autoridad previa de 'z'
dups = m2.conn.execute(
    "SELECT key, COUNT(*) c FROM facts WHERE authority=1 GROUP BY key HAVING c > 1").fetchall()
check("I1_single_authority_per_key", "a lo sumo UN authority=1 por key (tras rewrite)", not dups, dups)
m2.close()

print(f"\nRESULT: {PASS} PASS / {FAIL} FAIL  (conformance R3: spec/lean/HCMA.lean ↔ sqlite_memory.py)")
sys.exit(1 if FAIL else 0)
