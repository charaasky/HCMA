#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Test de integración del grado de confianza end-to-end (cierra el fallo CVT).

Demuestra el agujero que encontramos: un test dorado SIN fuente canónica solo produce
`ok` de grado 'conforme' (verifica conformidad, NO validez). Solo con una `fuente:<fid>`
independiente el `ok` pasa a 'canonico'. Esto es I11/I15 en acción.

Uso:
    PYTHONPATH=/home/charasky/Documentos/HMC/.deps \
      python3 architecture/scripts/test_grade_e2e.py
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
    fd, path = tempfile.mkstemp(suffix=".db", prefix="hcma_grado_")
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


CODE = "def calcular(inputs):\n    return {'y': inputs['x'] * 2}\n"


# ── spec con test dorado SIN fuente (el caso del CVT) ────────────────────────
SPEC_WITHOUT_SOURCE = {
    "nombre": "duplicar",
    "inputs": [{"nombre": "x", "unidad": "1"}],
    "outputs": [{"nombre": "y", "unidad": "1", "tolerancia": {"tipo": "abs", "valor": 1e-6}}],
    "tests_dorados": [
        {"id": "c1", "inputs": {"x": 3}, "esperado": {"y": 6}},  # esperado SIN fuente
    ],
}

m = _mk()
skill_lib.register_spec(m, "doblar", SPEC_WITHOUT_SOURCE, source="ingeniero")
v_impl, h = skill_lib.propose_impl(m, "doblar", CODE)
res = skill_lib.evaluate(m, "doblar", v_impl)
g = skill_lib.skill_grade(m, "doblar", h)
check("ok sin fuente -> grado 'conforme' (NO canonico)", g == "conforme", f"grado={g}")
check("pero evaluar sigue reportando todos_ok (conformidad ok)", res["todos_ok"] is True)

# ── ahora con fuente canónica independiente ─────────────────────────────────
spec_with_source = dict(SPEC_WITHOUT_SOURCE)
spec_with_source["tests_dorados"] = [
    {"id": "c1", "inputs": {"x": 3}, "esperado": {"y": 6}, "fuente": ["fuente:tabla_dup"]},
]
m2 = _mk()
skill_lib.register_source(m2, "tabla_dup", "tabla_fabricante", "catálogo X, tabla de duplicación")
skill_lib.register_spec(m2, "doblar", spec_with_source, source="ingeniero")
v2, h2 = skill_lib.propose_impl(m2, "doblar", CODE)
skill_lib.evaluate(m2, "doblar", v2)
g2 = skill_lib.skill_grade(m2, "doblar", h2)
check("ok con fuente:* -> grado 'canonico'", g2 == "canonico", f"grado={g2}")

# ── colapso de la fuente degrada el ok ─────────────────────────────────────
skill_lib.register_source(m2, "tabla_dup", "tabla_fabricante", "catálogo X v2 (corregido)")
g3 = skill_lib.skill_grade(m2, "doblar", h2)
check("colapso de fuente:* degrada ok de 'canonico' a 'conforme'", g3 != "canonico", f"grado={g3}")

# ── executable_skills() particiona por grado computado ────────────────────────────
ej = skill_lib.executable_skills(m)
check("executable_skills() expone grado 'conforme' computado",
      ej.get("doblar", {}).get(h, {}).get("grado") == "conforme", str(ej))

print(f"\nRESULT: {PASS} PASS / {FAIL} FAIL")
sys.exit(1 if FAIL else 0)
