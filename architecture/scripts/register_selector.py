#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Registra el skill `selector_capacitor` en la memoria HCMA (spec + impl + evaluar).

Deploy del selector de capacitores (cuantizar) al dashboard: escribe la spec humana
(SPEC_SELECTOR, fuente ingeniero), propone la impl autocontenida y la evalúa contra
los tests dorados.

La impl es `def calcular(inputs)` autocontenida (solo math + builtins seguros del
sandbox de skill_lib) que reproduce cuantizar: suma alcanzable con mínimas piezas en
banda (Fable §7duodecies), luego sub-dimensionar en empate. Verificada contra cuantizar:
barrido 0.1 uF en [50,842] -> 0 discrepancias de suma/n_piezas.

USO:
    # verificación en DB temporal (no toca producción):
    python3 register_selector.py --dry-run

    # deploy real (escribe el store del monitor; requiere sudo):
    sudo python3 register_selector.py
"""
import argparse
import os
import sys
import tempfile

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from sqlite_memory import HCMAMemoriaSQLite  # noqa: E402
import skill_lib  # noqa: E402
import component_selector as selector_componentes  # noqa: E402

SKILL_ID = "selector_capacitor"
DB_PROD = "/var/lib/hcma-monitor/store/memoria.db"

CODIGO_SELECTOR = '''\
def calcular(inputs):
    C = float(inputs["C_ideal"])
    tol = 0.05
    max_piezas = 8
    serie = [5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 55, 60, 70, 80, 100]
    best = {0: 0}
    frontier = {0}
    for k in range(1, max_piezas + 1):
        nxt = set()
        for s in frontier:
            for p in serie:
                ns = s + p
                if ns not in best and ns not in nxt:
                    nxt.add(ns)
        for ns in nxt:
            best[ns] = k
        frontier = nxt
        if not frontier:
            break
    lo = C * (1.0 - tol)
    hi = C * (1.0 + tol)
    in_band = [s for s in best if lo <= s <= hi]
    if in_band:
        s = min(in_band, key=lambda x: (best[x], abs(x - C), x))
    else:
        s = min(best, key=lambda x: (abs(x - C), best[x], x))
    error = abs(s - C) / C if C else 0.0
    return {"valor_comercial_uF": round(float(s), 2),
            "n_piezas": best[s],
            "dentro_de_tolerancia": error <= tol}
'''


def registrar(db_path, crear_esquema=False):
    m = HCMAMemoriaSQLite(db_path, crear_esquema=crear_esquema)
    v_spec = skill_lib.registrar_spec(m, SKILL_ID, selector_componentes.SPEC_SELECTOR,
                                      fuente="ingeniero")
    v_impl, h = skill_lib.proponer_impl(m, SKILL_ID, CODIGO_SELECTOR)
    res = skill_lib.evaluar(m, SKILL_ID, v_impl)
    grado = skill_lib.grado_skill(m, SKILL_ID, h)
    return v_spec, v_impl, h, res, grado


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=DB_PROD, help="ruta del store HCMA")
    ap.add_argument("--dry-run", action="store_true",
                    help="usar DB temporal (no toca producción)")
    a = ap.parse_args()

    if a.dry_run:
        fd, db = tempfile.mkstemp(suffix=".db", prefix="hcma_selector_reg_")
        os.close(fd)
    else:
        db = a.db

    v_spec, v_impl, h, res, grado = registrar(db, crear_esquema=a.dry_run)
    print(f"spec  v{v_spec}")
    print(f"impl  v{v_impl}  hash={h}")
    print(f"eval  todos_ok={res.get('todos_ok')}")
    print(f"grado {grado}")

    if a.dry_run:
        os.unlink(db)
    return 0 if res.get("todos_ok") else 1


if __name__ == "__main__":
    sys.exit(main())
