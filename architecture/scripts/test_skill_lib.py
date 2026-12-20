#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Test end-to-end del subsistema skill_lib sobre HCMAMemorySQLite.

Verifica el contrato acordado con Fable:
  register_spec -> propose_impl -> evaluate -> activate -> executable_skills,
con los invariantes I2/I3/I7/I8/I11-I16 en el comportamiento real.

NO toca hcma_v64.py ni paper6_osf/. Uso:
    PYTHONPATH=.deps \
      python3 architecture/scripts/test_skill_lib.py
"""

import os
import sys
import tempfile

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import skill_lib  # noqa: E402


def _mk():
    fd, path = tempfile.mkstemp(suffix=".db", prefix="hcma_skill_")
    os.close(fd)
    return HCMAMemorySQLite(path)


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


# ── especificación autocontenida de un skill "doble" ─────────────────────────
SPEC_DOBLE = {
    "nombre": "duplicar",
    "inputs": [{"nombre": "x", "unidad": "1"}],
    "outputs": [{"nombre": "y", "unidad": "1", "tolerancia": {"tipo": "abs", "valor": 1e-6}}],
    "tests_dorados": [
        {"id": "cero", "inputs": {"x": 0}, "esperado": {"y": 0}},
        {"id": "tres", "inputs": {"x": 3}, "esperado": {"y": 6}},
    ],
}
CODE_GOOD = "def calcular(inputs):\n    return {'y': inputs['x'] * 2}\n"
CODE_BAD = "def calcular(inputs):\n    return {'y': inputs['x'] * 3}\n"  # falla 'tres' (3*3=9 != 6)


m = _mk()

# 1. spec sin tests dorados => rechazada
spec_empty = dict(SPEC_DOBLE, tests_dorados=[])
try:
    skill_lib.register_spec(m, "doblar", spec_empty)
    check("spec sin tests dorados es rechazada", False)
except ValueError:
    check("spec sin tests dorados es rechazada", True)

# 2. registrar spec válido
v_spec = skill_lib.register_spec(m, "doblar", SPEC_DOBLE)
check("register_spec writes a verified specification (human source)", v_spec is not None)

# 3. proponer impl buena compila y queda unverified
v_impl, h = skill_lib.propose_impl(m, "doblar", CODE_GOOD)
check("propose_impl devuelve (version, impl_hash)",
      isinstance(v_impl, int) and isinstance(h, str) and len(h) == 64)
impl_fact = m.get_version("skill:doblar:impl", v_impl)
check("impl queda unverified (I1)", impl_fact is not None and not impl_fact["verified"])

# 4. idempotencia de propose_impl (mismo hash -> misma versión) I3
n_before = m.conn.execute("SELECT COUNT(*) FROM facts WHERE key='skill:doblar:impl'").fetchone()[0]
v_impl2, h2 = skill_lib.propose_impl(m, "doblar", CODE_GOOD)
n_after = m.conn.execute("SELECT COUNT(*) FROM facts WHERE key='skill:doblar:impl'").fetchone()[0]
check("propose_impl idempotente por hash (I3)",
      v_impl == v_impl2 and h == h2 and n_before == n_after,
      f"{v_impl}->{v_impl2}, {n_before}->{n_after}")

# 5. evaluar impl buena -> ok, todos los tests pasan
res = skill_lib.evaluate(m, "doblar", v_impl)
check("evaluar impl buena produce ok (todos pasan)", res.get("todos_ok") is True, str(res))
ok = m.current(f"skill:doblar:ok:{h}")
check("ok:<impl_hash> es canónico", ok is not None)
check("ok value lleva impl_hash + spec_hash + n_casos (I8)",
      ok["value"].get("impl_hash") == h and ok["value"].get("n_casos") == 2
      and isinstance(ok["value"].get("spec_hash"), str))

# 6. completitud de linaje (I7): ok deriva de TODOS los test:*
test_keys = [f"test:doblar:{h}:cero", f"test:doblar:{h}:tres"]
check("ok deriva de TODOS los tests (I7)",
      set(ok["derived_from"].keys()) == set(test_keys),
      f"{sorted(ok['derived_from'].keys())}")

# 7. tests registrados, ambos pass=true
for tk in test_keys:
    t = m.current(tk)
    check(f"test {tk.split(':')[-1]} es verified y pass", t is not None and t["value"]["pass"])

# 8. idempotencia de evaluar (I14): reevaluar no reescribe ok
ok_before = ok["version"]
res2 = skill_lib.evaluate(m, "doblar", v_impl)
ok_after = m.current(f"skill:doblar:ok:{h}")
check("evaluar idempotente por (impl_hash, spec_version) (I14)",
      res2.get("reusado") is True and ok_after["version"] == ok_before)

# 9. proponer impl mala NO desactiva la buena (P1 de Fable)
v_bad, h_bad = skill_lib.propose_impl(m, "doblar", CODE_BAD)
res_bad = skill_lib.evaluate(m, "doblar", v_bad)
check("evaluar impl mala no produce ok (no promoción parcial, I11)",
      res_bad.get("ok_version") is None and res_bad.get("todos_ok") is False)
ok_bueno = m.current(f"skill:doblar:ok:{h}")
check("la impl buena sigue vigente pese a candidato malo",
      ok_bueno is not None and not ok_bueno["stale"])

# 10. tests que fallan SÍ se registran (I: 'la calculadora corrió esto')
t_bad = m.current(f"test:doblar:{h_bad}:tres")
check("test fallido se registra con pass=false",
      t_bad is not None and t_bad["value"]["pass"] is False)

# 11. mutar spec invalida ok (stale transitivo) — hueco 2 confirmado
skill_lib.register_spec(m, "doblar", dict(SPEC_DOBLE, nombre="duplicar-v2"))
ok_despues = m.current(f"skill:doblar:ok:{h}")
check("mutar spec deja stale al ok (auto-invalidación)", ok_despues is None)

# 12. activate + executable_skills
v_impl3, h3 = skill_lib.propose_impl(m, "doblar", CODE_GOOD)
clean_memory = _mk()  # spec nueva porque la anterior la mutamos arriba
skill_lib.register_spec(clean_memory, "doblar", SPEC_DOBLE)
v_i, hh = skill_lib.propose_impl(clean_memory, "doblar", CODE_GOOD)
skill_lib.evaluate(clean_memory, "doblar", v_i)
skill_lib.activate(clean_memory, "doblar", hh)
ej = skill_lib.executable_skills(clean_memory)
check("executable_skills() lista el skill con su impl_hash (I2)",
      "doblar" in ej and hh in ej["doblar"], str(ej))
active = clean_memory.current("skill:doblar:activo")
check("activo apunta a la impl (deriva del ok)", active is not None
      and active["value"].get("impl_hash") == hh)

# ── (#249) I3: idempotencia por (impl_hash, spec_version_objetivo, entrypoint) ──
m249 = _mk()
skill_lib.register_spec(m249, "doblar", SPEC_DOBLE)
vA, hA = skill_lib.propose_impl(m249, "doblar", CODE_GOOD)
vA2, hA2 = skill_lib.propose_impl(m249, "doblar", CODE_GOOD)
check("misma spec -> misma versión (no-op)", vA == vA2 and hA == hA2, f"{vA} vs {vA2}")
nA = m249.conn.execute("SELECT COUNT(*) FROM facts WHERE key='skill:doblar:impl'").fetchone()[0]
check("misma spec no reescribe impl", nA == 1, nA)

# bump de spec (nueva versión): mismo código debe crear NUEVA versión apuntando a la spec nueva
v_spec2 = skill_lib.register_spec(m249, "doblar", dict(SPEC_DOBLE, nombre="duplicar-v2"))
vB, hB = skill_lib.propose_impl(m249, "doblar", CODE_GOOD)
check("spec nueva -> nueva versión de impl (no reusa la vieja)", vB != vA, f"{vB} vs {vA}")
fb = m249.get_version("skill:doblar:impl", vB)
check("impl nueva apunta a la spec nueva (spec_version_objetivo)",
      fb is not None and fb["value"].get("spec_version_objetivo") == v_spec2,
      None if fb is None else fb["value"].get("spec_version_objetivo"))
check("impl nueva conserva el mismo impl_hash (código idéntico)",
      fb is not None and fb["value"].get("impl_hash") == hA)

# ── (#249) _compare rechaza NaN/inf (única fuente de verdad) ──
ok_nan, det_nan = skill_lib._compare({"y": float("nan")}, {"y": 6.0}, {"y": ("abs", 1e-6)})
check("_compare rechaza NaN", ok_nan is False and "non-finite" in det_nan, det_nan)
ok_inf, det_inf = skill_lib._compare({"y": float("inf")}, {"y": 6.0}, {"y": ("abs", 1e-6)})
check("_compare rechaza inf", ok_inf is False and "non-finite" in det_inf, det_inf)

# (#249) _compare fail-closed si obtained no es dict (None/escalar), sin TypeError
ok_nd, det_nd = skill_lib._compare(None, {"y": 6.0}, {"y": ("abs", 1e-6)})
check("_compare obtained no-dict -> False (sin TypeError)",
      ok_nd is False and "not a dictionary" in det_nd, det_nd)

print(f"\nRESULT: {PASS} PASS / {FAIL} FAIL")
sys.exit(1 if FAIL else 0)
