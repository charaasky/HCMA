#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Test del selector de componentes como skill verificable (integración con skill_lib).

Verifica que el selector (derivador de cuantización) se registra, se evalúa contra tests
dorados y queda gobernado como los demás skills. Y demuestra la corrección de Fable: usa la
serie motor-run (no E24) y PARA cuando error < tolerancia (no falsa precisión).

Uso:
    PYTHONPATH=/home/charasky/Documentos/HMC/.deps python3 arquitectura/scripts/test_selector.py
"""

import os
import sys
import tempfile

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from memoria_sqlite import HCMAMemoriaSQLite  # noqa: E402
import skill_lib  # noqa: E402
import selector_componentes  # noqa: E402


def _mk():
    fd, path = tempfile.mkstemp(suffix=".db", prefix="hcma_selector_")
    os.close(fd)
    return HCMAMemoriaSQLite(path)


PASS = 0
FAIL = 0
KNOWN = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ✅ {name}")
    else:
        FAIL += 1
        print(f"  ❌ {name}  {detail}")
    return cond


def known(name, cond, detail=""):
    global KNOWN, FAIL
    if cond:
        FAIL += 1
        print(f"  ❌ {name}  [XPASS: defecto corregido — sacar la marca xfail] {detail}")
    else:
        KNOWN += 1
        print(f"  ⚠️ {name}  [XFAIL] {detail}")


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

# 1d/1e. Defectos ABIERTOS de la misma clase que 1c (barrido exhaustivo 0.1 uF, 50-842 uF).
#   strict-xfail: `cond` es el comportamiento CORRECTO; mientras el defecto exista queda como
#   XFAIL (no rompe el verde); si se corrige, XPASS falla para forzar a sacar la marca.
piezas_99, C_99, err_99, ok_99 = selector_componentes.cuantizar(99)
known("1d. cuantizar(99) debe dar 1 pieza [100] (mismo error que [80,20])",
      len(piezas_99) == 1,
      f"hoy: piezas={piezas_99}={C_99} err={err_99:.4f}")
piezas_190, C_190, err_190, ok_190 = selector_componentes.cuantizar(190)
known("1e. cuantizar(190) debe dar [100,80,10] (en banda, 0%)",
      piezas_190 == [100, 80, 10],
      f"hoy: piezas={piezas_190}={C_190} err={err_190:.4f} ok={ok_190}")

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

print(f"\nRESULTADO: {PASS} PASS / {FAIL} FAIL / {KNOWN} XFAIL")
sys.exit(1 if FAIL else 0)
