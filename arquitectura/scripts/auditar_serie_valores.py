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

Teoría (Kozen & Zaks 1994, "Optimal bounds for the change-making problem",
TCS 123(2):377-388, doi:10.1016/0304-3975(94)90134-1):
  - Si el greedy NO es óptimo, el menor contraejemplo x cumple  c_3 + 1 <= x < c_{m-1} + c_m,
    y la cota superior es ÓPTIMA (tight). La búsqueda es finita y chica.
  - PROCEDENCIA de esa afirmación: por CrossRef está verificado que el paper existe (título,
    autores Kozen/Zaks, volumen/páginas/DOI) y que cita a Chang & Gill (1970, J.ACM 17:113,
    doi:10.1145/321556.321567). El enunciado EXACTO de la cota tight (c_3+1 .. c_{m-1}+c_m)
    NO fue leído del texto completo: se reporta de memoria. Un tercero debería contrastarlo
    contra el abstract antes de apoyarse en el veredicto universal.

Requisitos del modelo coin-change:
  - Valor unitario: tras escalar por gcd debe quedar c_1 = 1 (gcd == min). Si no, algunos
    montos son inalcanzables y greedy puede "encallar"; el test no aplica.
  - Solo PARALELO (con serie, C = (Σ 1/C_i)^-1 no es aditivo).
  - Sin TOLERANCIA (target exacto; una banda es subset-sum aproximado).
  - Valores ENTEROS (se rechaza 0.22 µF: hay que expresar la lista en una unidad entera, ej. nF).

La lista a auditar se importa de selector_componentes (la MISMA fuente que usa cuantizar);
`main()` pasa `fuente=FUENTE` explícitamente; el default de `verdict()` es 'argumento'
(pesimista: no declara procedencia que no recibió).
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

# 'inalcanzable' como None (no float): si el veredicto se serializa a JSON, queda null válido,
# no `Infinity` (que no es JSON estándar).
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
    Se calcula UNA sola vez y se reutiliza (no se recompone por monto)."""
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
    Los montos inalcanzables (dp is None) son FACTIBILIDAD, no optimalidad: se saltean."""
    dp = dp_table(hi, coins)
    for w in range(lo, hi + 1):
        if dp[w] is None:
            continue
        g = greedy_count(w, coins)
        if g is not None and g > dp[w]:
            return (w, g, dp[w])
    return None


def verdict(valores, fuente='argumento'):
    """Veredicto de canonicalidad con contraejemplo mínimo, si existe.

    `fuente` declara de dónde salió la lista; el default es el pesimista 'argumento'."""
    coins, g = escalar_a_unitario(valores)
    m = len(coins)
    if m < 3:
        # 1 denominación (=1) o 2 denominaciones {1, c}: trivialmente canónicos (ver greedy).
        return {
            'fuente': fuente,
            'valores_originales': sorted({_to_int(v) for v in valores}),
            'gcd': g,
            'valores_escalados': coins,
            'canonico': True,
            'contraejemplo_minimo': None,
            'cota_inferior': None,
            'cota_superior_kozen_zaks': None,
            'limite_chequeado': None,
            'nota': 'trivialmente canónico (menos de 3 denominaciones)',
        }
    lo = coins[2] + 1            # c_3 + 1 (cota inferior de Kozen-Zaks)
    hi = coins[-2] + coins[-1]   # c_{m-1} + c_m (cota superior, tight)
    ce = min_counterexample(coins, lo, hi)   # chequea [lo, hi] inclusive
    return {
        'fuente': fuente,
        'valores_originales': sorted({_to_int(v) for v in valores}),
        'gcd': g,
        'valores_escalados': coins,
        'cota_inferior': lo,
        'cota_superior_kozen_zaks': hi,
        'limite_chequeado': hi,
        'canonico': ce is None,
        'contraejemplo_minimo': None if ce is None else {
            'monto_escalado': ce[0],
            'monto_uF': ce[0] * g,
            'greedy_piezas': ce[1],
            'optimo_piezas': ce[2],
        },
    }


def selftest():
    # {1,3,4} no canónico: 6 = 3+3 (2) vs greedy 4+1+1 (3). c_3=4 -> lo=5, hi=7.
    v = verdict([3, 4, 1])
    assert v['canonico'] is False and v['contraejemplo_minimo']['monto_escalado'] == 6, v
    assert v['contraejemplo_minimo']['greedy_piezas'] == 3
    assert v['contraejemplo_minimo']['optimo_piezas'] == 2
    # {1,5,10,25} (US) y {1,2,5} canónicos.
    assert verdict([25, 10, 5, 1])['canonico'] is True
    assert verdict([5, 2, 1])['canonico'] is True
    # [4,6] NO tiene valor unitario tras escalar (gcd=2, min=4): debe rechazar.
    try:
        escalar_a_unitario([4, 6])
        assert False, "debía rechazar lista sin valor unitario"
    except ValueError:
        pass
    # m == 1: trivialmente canónico, sin crash.
    assert verdict([5])['canonico'] is True
    # floats no enteros: rechazados, no truncados.
    for bad in ([0.22, 1.0], [1.5, 3.0]):
        try:
            escalar_a_unitario(bad)
            assert False, f"debía rechazar no-enteros: {bad}"
        except ValueError:
            pass
    # duplicados: dedup -> [1,3,4] sigue siendo no canónico (contraejemplo 6).
    vdup = verdict([1, 1, 3, 4])
    assert vdup['canonico'] is False and vdup['valores_escalados'] == [1, 3, 4], vdup
    # procedencia: default pesimista; la explícita se respeta.
    assert verdict([3, 4, 1])['fuente'] == 'argumento'
    assert verdict([3, 4, 1], fuente='selector_componentes')['fuente'] == 'selector_componentes'
    return True


def main():
    ok = selftest()
    print("selftest (canonicalidad + unitario + m=1 + floats + duplicados + procedencia): "
          "OK" if ok else "selftest: FAIL")

    r = verdict(SERIE_MOTOR_RUN_UF, fuente=FUENTE)
    print("\n=== Veredicto de canonicalidad — lista de valores (µF) ===")
    print(f"fuente de la lista: {r['fuente']}")
    print(f"valores originales: {r['valores_originales']}")
    print(f"gcd: {r['gcd']}  →  valores escalados: {r['valores_escalados']}")
    print(f"cota Kozen–Zaks: [{r['cota_inferior']}, {r['cota_superior_kozen_zaks']})  "
          f"(chequeado [{r['cota_inferior']}, {r['limite_chequeado']}] inclusive)")
    if r['canonico']:
        print("canónico: SÍ  → el greedy de mínimo de piezas es óptimo en el rango acotado por teorema")
    else:
        ce = r['contraejemplo_minimo']
        print("canónico: NO  → hay un monto donde el greedy usa más piezas que el óptimo")
        print(f"  contraejemplo mínimo: {ce['monto_uF']} µF (escalado {ce['monto_escalado']})")
        print(f"    greedy: {ce['greedy_piezas']} piezas | óptimo: {ce['optimo_piezas']} piezas")
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
