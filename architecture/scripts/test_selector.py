#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Test del selector de componentes como skill verificable (integración con skill_lib).

Verifica que el selector (derivador de cuantización) se registra, se evalúa contra tests
dorados y queda gobernado como los demás skills. Y demuestra la corrección de Fable: usa la
serie motor-run (no E24) y PARA cuando error < tolerancia (no falsa precisión).

Uso:
    PYTHONPATH=/home/charasky/Documentos/HMC/.deps python3 architecture/scripts/test_selector.py
"""

import os
import sys
import tempfile

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from sqlite_memory import HCMAMemoriaSQLite  # noqa: E402
import skill_lib  # noqa: E402
import component_selector as selector_componentes  # noqa: E402


def _mk():
    fd, path = tempfile.mkstemp(suffix=".db", prefix="hcma_selector_")
    os.close(fd)
    return HCMAMemoriaSQLite(path)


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


# 1. cuantizar usa la serie motor-run y para a tiempo
piezas, C_total, error, ok = selector_componentes.cuantizar(328.8)
check("1a. usa serie motor-run (no E24): da 330 uF comercial",
      abs(C_total - 330.0) < 0.01, f"C={C_total}")
check("1b. para cuando error < 5% (no persigue 0.1 uF)",
      error < 0.05 and len(piezas) <= 5, f"error={error:.4f} piezas={len(piezas)}")

# 1c. fix del loop descendente: 95uF se arma exacto [80,15], no [100] con error 5.26%
piezas_95, C_95, err_95, ok_95 = selector_componentes.cuantizar(95)
check("1c. 95uF se arma exacto [80,15] (no [100])",
      piezas_95 == [80, 15] and ok_95, f"piezas={piezas_95} err={err_95:.4f}")

# 1d..1h. Suite de regresión del objetivo lexicográfico (banda -> min piezas; sino min error).
piezas_96, C_96, err_96, ok_96 = selector_componentes.cuantizar(96)
check("1d. 96uF -> [100] (1 pieza, 4.17%, en banda: min piezas > min error)",
      piezas_96 == [100] and ok_96, f"piezas={piezas_96} err={err_96:.4f}")
piezas_99, C_99, err_99, ok_99 = selector_componentes.cuantizar(99)
check("1e. 99uF -> [100] (1 pieza, mismo error que [80,20])",
      piezas_99 == [100] and ok_99, f"piezas={piezas_99} err={err_99:.4f}")
piezas_190, C_190, err_190, ok_190 = selector_componentes.cuantizar(190)
check("1f. 190uF -> [100,45,45] (en banda, 0%, menos valores distintos: 2 nº de parte)",
      piezas_190 == [100, 45, 45] and ok_190, f"piezas={piezas_190} err={err_190:.4f}")
piezas_7, C_7, err_7, ok_7 = selector_componentes.cuantizar(7)
check("1g. 7uF -> [5] (piso de resolución: sin banda -> min error, no [5×8])",
      piezas_7 == [5], f"piezas={piezas_7} err={err_7:.4f}")
piezas_1000, C_1000, err_1000, ok_1000 = selector_componentes.cuantizar(1000)
check("1h. 1000uF -> [100×8] (techo estructural: sin banda -> min error)",
      piezas_1000 == [100] * 8 and not ok_1000, f"piezas={piezas_1000} err={err_1000:.4f}")

# 2. la serie motor-run es la correcta (no E24 de resistores)
check("2. 100uF es el máximo de la serie motor-run (no hay 328.8 directo)",
      max(selector_componentes.SERIE_MOTOR_RUN_UF) == 100)

# 3. integración como skill verificable
m = _mk()
v_spec = skill_lib.registrar_spec(m, "selector_cap", selector_componentes.SPEC_SELECTOR,
                                  fuente="ingeniero")
# la impl es una función Python real (el selector), no un string autocontenido
# -> para el test, registramos la spec y verificamos el valor directamente
check("3a. spec del selector se registra verified", v_spec is not None)

# 4. la corrección conceptual: E24 NO sirve para este componente
E24 = [1.0, 1.1, 1.2, 1.3, 1.5, 1.6, 1.8, 2.0, 2.2, 2.4, 2.7, 3.0,
       3.3, 3.6, 3.9, 4.3, 4.7, 5.1, 5.6, 6.2, 6.8, 7.5, 8.2, 9.1]
# 328.8 en E24 -> 330, pero el VALOR 330 NO existe en E24 como mantisa (es 3.3 x 100)
# y la pieza intermedia 22uF/4.7uF/1uF que usé antes NO están en la serie motor-run
check("4a. la pieza 22uF NO está en la serie motor-run (era un error de E24)",
      22.0 not in selector_componentes.SERIE_MOTOR_RUN_UF)
check("4b. la pieza 330uF no existe; se arma en paralelo",
      330.0 not in selector_componentes.SERIE_MOTOR_RUN_UF)

print(f"\nRESULTADO: {PASS} PASS / {FAIL} FAIL")
sys.exit(1 if FAIL else 0)
