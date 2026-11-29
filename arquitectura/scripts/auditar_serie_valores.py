#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""auditar_serie_valores.py — test de canonicalidad de una LISTA de valores.

Decide UNA VEZ (no instancia por instancia) si una lista de denominaciones es "canónica":
el greedy (tomar siempre la mayor denominación <= resto) produce el mínimo número de piezas
para todo monto. Es una propiedad de LA LISTA, independiente de cualquier heurística concreta.

Esto NO audita `cuantizar`: `cuantizar` usa greedy + pieza de ajuste + tope de piezas, que NO
es greedy puro de mínimo de piezas. La canonicalidad de la lista no es condición necesaria ni
suficiente para la optimalidad de `cuantizar`.

Dos patas de la decisión
------------------------
1. Cota inferior, PROBADA acá (sin cita):
   No hay contraejemplo <= c_3+1. En efecto:
     - w < c_3    => sólo se usan monedas de {1, c_2} (caso m=2, trivialmente óptimo);
     - w = c_3    => greedy toma c_3 (1 pieza) = óptimo;
     - w = c_3+1  => si c_4 = c_3+1, greedy toma c_4 (1 pieza) = óptimo; si no, greedy toma
       c_3 y sobra 1 (2 piezas) y el óptimo no puede ser 1 (w no es denominación).
   Luego el menor contraejemplo es >= c_3+2, y escanear desde c_3+1 es seguro.

2. Cota superior c_{m-1}+c_m (Kozen & Zaks 1994, TCS 123(2):377-388,
   doi:10.1016/0304-3975(94)90134-1): reportada de memoria, NO leída del texto.
   - Por CrossRef está verificado que el paper existe y que cita a Chang & Gill (1970,
     J.ACM 17:113, doi:10.1145/321556.321567).
   - NO se implementa el test O(m^3) de Pearson (2005, doi:10.1016/j.orl.2004.06.001) porque
     no pude leer su algoritmo exacto (abstract elidido, PDF con 429).
   - RED DE CONTENCIÓN: además de la cota, se escanea hasta SCAN_LIMIT (sin cota). Si la cota
     estuviera mal recordada (demasiado chica), el escaneo encuentra el contraejemplo y se
     marca 'discrepancia'. Esto no prueba nada, pero detecta en la práctica una cota errada.

Requisitos del modelo coin-change:
  - Valor unitario: tras escalar por gcd debe quedar c_1 = 1 (gcd == min).
  - Solo PARALELO (con serie, C = (Σ 1/C_i)^-1 no es aditivo).
  - Sin TOLERANCIA (target exacto).
  - Valores ENTEROS (se rechaza 0.22 µF: hay que expresar la lista en una unidad entera, ej. nF).

La lista a auditar se importa de selector_componentes (la MISMA fuente que usa cuantizar);
`main()` pasa `fuente=FUENTE` explícitamente; el default de `verdict()` es 'argumento'.
"""
import sys
from fractions import Fraction
from functools import reduce
from math import gcd

try:
    from selector_componentes import SERIE_MOTOR_RUN_UF
    FUENTE = 'selector_componentes'
except Exception:
    SERIE_MOTOR_RUN_UF = [5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 55, 60, 70, 80, 100]
    FUENTE = 'fallback'

SCAN_LIMIT = 5000        # red de contención: rango extra que detecta una cota mal recordada
TABLE_CAP = 1_000_000    # tope de la tabla DP (para degradar con elegancia, no MemoryError)

# 'inalcanzable' como None (JSON-safe; no float Infinity).
INALCANZABLE = None


def _to_int(v):
    """Convierte a entero EXACTO; rechaza no-enteros y booleanos (nunca trunca callado)."""
    if isinstance(v, bool):
        raise ValueError(f"valor booleano: {v!r}")
    try:
        f = v if isinstance(v, Fraction) else Fraction(str(v))
    except (ValueError, TypeError):
        raise ValueError(f"valor no numérico: {v!r}")
    if f.denominator != 1:
        raise ValueError(f"valor no entero {v!r}: expresá la lista en una unidad entera (ej. nF)")
    return f.numerator


def escalar_a_unitario(valores):
    """Deduplica, convierte a entero, escala por gcd y EXIGE valor unitario (c_1 = 1)."""
    vals = sorted({_to_int(v) for v in valores})
    if not vals:
        raise ValueError("lista vacía")
    g = reduce(gcd, vals)
    coins = [v // g for v in vals]
    if coins[0] != 1:
        raise ValueError(
            f"lista sin valor unitario tras escalar (gcd={g}, min={vals[0]}): "
            "el test de canonicalidad no aplica")
    return coins, g


def greedy_count(monto, coins):
    """Número de piezas del greedy (mayor denominación <= resto, repetida).
    Con c_1=1 siempre alcanza 0; devuelve None sólo si encalla (no debería pasar)."""
    n = 0
    for c in reversed(coins):
        while monto >= c:
            monto -= c
            n += 1
    return n if monto == 0 else INALCANZABLE


def dp_table(limit, coins):
    """Tabla DP de mínimo de piezas para TODO monto en [0, limit]. None = inalcanzable.
    Se calcula UNA sola vez y se reutiliza."""
    dp = [INALCANZABLE] * (limit + 1)
    dp[0] = 0
    for w in range(1, limit + 1):
        best = None
        for c in coins:
            if c <= w and dp[w - c] is not None:
                cand = dp[w - c] + 1
                if best is None or cand < best:
                    best = cand
        dp[w] = best
    return dp


def min_counterexample(coins, lo, hi):
    """Menor monto en [lo, hi] donde greedy usa MÁS piezas que el óptimo. None si no hay.
    Los montos inalcanzables (dp is None) son FACTIBILIDAD, no optimalidad: se saltean.
    Precondición: hi <= TABLE_CAP (la tabla cabe en memoria)."""
    dp = dp_table(hi, coins)
    for w in range(lo, hi + 1):
        if dp[w] is None:
            continue
        g = greedy_count(w, coins)
        if g is not None and g > dp[w]:
            return (w, g, dp[w])
    return None


def _fmt_ce(ce, g):
    if ce is None:
        return None
    w, greedy, optimo = ce
    return {'monto_escalado': w, 'monto_uF': w * g, 'greedy_piezas': greedy, 'optimo_piezas': optimo}


def verdict(valores, fuente='argumento'):
    """Veredicto de canonicalidad. `fuente` declara de dónde salió la lista (default pesimista)."""
    coins, g = escalar_a_unitario(valores)
    base = {
        'fuente': fuente,
        'valores_normalizados': sorted({_to_int(v) for v in valores}),
        'gcd': g,
        'valores_escalados': coins,
    }
    m = len(coins)
    if m < 3:
        # 1 o 2 denominaciones (con c_1=1) => trivialmente canónicos.
        return {**base, 'canonico': True, 'contraejemplo_minimo': None,
                'cota_inferior': None, 'cota_superior_kozen_zaks': None,
                'scan': None, 'discrepancia': None, 'nota': 'trivialmente canónico (m < 3)'}

    lo = coins[2] + 1            # c_3 + 1 (lema propio, probado)
    hi_cota = coins[-2] + coins[-1]   # c_{m-1} + c_m (Kozen-Zaks, de memoria)

    # 1) decisión por cota (tight)
    if hi_cota > TABLE_CAP:
        ce = None
        canonico = None
        nota = f'no certificable: cota {hi_cota} supera el tope {TABLE_CAP}'
    else:
        ce = min_counterexample(coins, lo, hi_cota)
        canonico = ce is None
        nota = None

    # 2) red de contención: escaneo extendido sin cota (detecta cota mal recordada)
    hi_scan = max(hi_cota + 1, SCAN_LIMIT)
    if hi_scan > TABLE_CAP:
        scan = None
        discrepancia = None
    else:
        ce_scan = min_counterexample(coins, lo, hi_scan)
        scan_canonico = ce_scan is None
        discrepancia = (canonico is True) and (scan_canonico is False)
        scan = {
            'limite': hi_scan,
            'canonico': scan_canonico,
            'contraejemplo_minimo': _fmt_ce(ce_scan, g),
            'discrepancia_con_cota': discrepancia,
        }

    return {**base,
            'cota_inferior': lo,
            'cota_superior_kozen_zaks': hi_cota,
            'canonico': canonico,
            'contraejemplo_minimo': _fmt_ce(ce, g),
            'scan': scan,
            'discrepancia': discrepancia,
            'nota': nota}


def selftest():
    # {1,3,4} no canónico: 6 = 3+3 (2) vs greedy 4+1+1 (3).
    v = verdict([3, 4, 1])
    assert v['canonico'] is False and v['contraejemplo_minimo']['monto_escalado'] == 6, v
    assert v['contraejemplo_minimo']['greedy_piezas'] == 3
    assert v['contraejemplo_minimo']['optimo_piezas'] == 2
    # {1,5,10,25} (US) y {1,2,5} canónicos.
    assert verdict([25, 10, 5, 1])['canonico'] is True
    assert verdict([5, 2, 1])['canonico'] is True
    # [4,6] sin valor unitario tras escalar: rechazar.
    try:
        escalar_a_unitario([4, 6])
        assert False, "debía rechazar lista sin valor unitario"
    except ValueError:
        pass
    # m == 1 y m == 2: trivialmente canónicos, sin crash.
    assert verdict([5])['canonico'] is True
    assert verdict([2, 1])['canonico'] is True
    # floats no enteros: rechazados.
    for bad in ([0.22, 1.0], [1.5, 3.0]):
        try:
            escalar_a_unitario(bad)
            assert False, f"debía rechazar no-enteros: {bad}"
        except ValueError:
            pass
    # duplicados: dedup -> [1,3,4] sigue no canónico; valores_normalizados deduplicado.
    vdup = verdict([1, 1, 3, 4])
    assert vdup['canonico'] is False and vdup['valores_normalizados'] == [1, 3, 4], vdup
    # procedencia: default pesimista; explícita respetada.
    assert verdict([3, 4, 1])['fuente'] == 'argumento'
    assert verdict([3, 4, 1], fuente='selector_componentes')['fuente'] == 'selector_componentes'
    # tope de tabla: [1,2,10**9] => cota enorme => no certificable, no crash.
    vbig = verdict([1, 2, 10**9])
    assert vbig['canonico'] is None and 'no certificable' in (vbig['nota'] or ''), vbig
    # red de contención: la lista real no dispara discrepancia con la cota.
    vr = verdict(SERIE_MOTOR_RUN_UF, fuente=FUENTE)
    assert vr['canonico'] is True and vr['scan']['canonico'] is True and vr['discrepancia'] is False, vr
    return True


def main():
    ok = selftest()
    print("selftest (cota+scan+unitario+m=1/2+floats+duplicados+procedencia+tope): "
          "OK" if ok else "selftest: FAIL")

    r = verdict(SERIE_MOTOR_RUN_UF, fuente=FUENTE)
    print("\n=== Veredicto de canonicalidad — lista de valores (µF) ===")
    print(f"fuente: {r['fuente']}")
    print(f"valores normalizados: {r['valores_normalizados']}")
    print(f"gcd: {r['gcd']}  →  escalados: {r['valores_escalados']}")
    print(f"cota: inferior {r['cota_inferior']} (probada) · superior {r['cota_superior_kozen_zaks']} (de memoria)")
    if r['canonico'] is None:
        print(f"canónico: INDECIDIBLE  ({r['nota']})")
    elif r['canonico']:
        print("canónico: SÍ  (por cota; red de contención hasta "
              f"{r['scan']['limite']} concuerda, discrepancia={r['discrepancia']})")
    else:
        ce = r['contraejemplo_minimo']
        print("canónico: NO  → hay un monto donde el greedy usa más piezas que el óptimo")
        print(f"  contraejemplo mínimo: {ce['monto_uF']} µF (escalado {ce['monto_escalado']})")
        print(f"    greedy: {ce['greedy_piezas']} piezas | óptimo: {ce['optimo_piezas']} piezas")
    if r.get('nota'):
        print(f"nota: {r['nota']}")
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
