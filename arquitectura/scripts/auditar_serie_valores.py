#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""auditar_serie_valores.py — test de canonicalidad de una LISTA de valores.

Decide UNA VEZ (no instancia por instancia) si una lista de denominaciones es "canónica":
el greedy (tomar siempre la mayor denominación <= resto) produce el mínimo número de piezas
para todo monto. Es una propiedad de LA LISTA, independiente de cualquier heurística concreta.

Esto NO audita `cuantizar`: `cuantizar` usa greedy + pieza de ajuste + tope de piezas, que NO
es greedy puro de mínimo de piezas. La canonicalidad de la lista no es condición necesaria ni
suficiente para la optimalidad de `cuantizar`. Es otra pregunta: "¿el greedy de mínimo de
piezas es óptimo sobre esta lista?".

Teoría (Kozen & Zaks 1994, "Optimal bounds for the change-making problem",
TCS 123(2):377-388, doi:10.1016/0304-3975(94)90134-1):
  - Si el greedy NO es óptimo, el menor contraejemplo x cumple  c_3 + 1 <= x < c_{m-1} + c_m.
  - La cota superior c_{m-1}+c_m es ÓPTIMA (tight); la búsqueda es finita y chica.
  - (Kozen–Zaks mejoran la cota de Chang & Gill 1970, que era O(c_m^2).)

Requisitos del modelo coin-change:
  - Valor unitario: tras escalar por gcd debe quedar c_1 = 1 (gcd == min). Si no, algunos
    montos son inalcanzables y greedy puede "encallar"; el test no aplica.
  - Solo PARALELO (con serie, C = (Σ 1/C_i)^-1 no es aditivo).
  - Sin TOLERANCIA (target exacto; una banda es subset-sum aproximado).

La lista a auditar se importa de selector_componentes (la MISMA fuente que usa cuantizar); el
resultado declara de dónde salió ('fuente').
"""
import sys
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


def escalar_a_unitario(valores):
    """Escala por gcd y EXIGE valor unitario (gcd == min => c_1 = 1)."""
    valores = sorted(int(v) for v in valores)
    g = reduce(gcd, valores)
    coins = [v // g for v in valores]
    if coins[0] != 1:
        raise ValueError(
            f"lista sin valor unitario tras escalar (gcd={g}, min={valores[0]}): "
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


def verdict(valores):
    """Veredicto de canonicalidad con contraejemplo mínimo, si existe."""
    coins, g = escalar_a_unitario(valores)
    m = len(coins)
    lo = coins[2] + 1 if m >= 3 else 1           # c_3 + 1 (cota inferior de Kozen-Zaks)
    hi = coins[-2] + coins[-1]                   # c_{m-1} + c_m (cota superior, tight)
    ce = min_counterexample(coins, lo, hi)       # chequea [lo, hi] inclusive (+1 por off-by-one)
    return {
        'fuente': FUENTE,
        'valores_originales': [int(v) for v in valores],
        'gcd': g,
        'valores_escalados': coins,
        'cota_inferior': lo,
        'cota_superior_kozen_zaks': coins[-2] + coins[-1],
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
    # [4,6] NO tiene valor unitario tras escalar (gcd=2, min=4): debe rechazar, no inventar.
    try:
        escalar_a_unitario([4, 6])
        assert False, "debía rechazar lista sin valor unitario"
    except ValueError:
        pass
    return True


def main():
    ok = selftest()
    print("selftest (canonicalidad + unitario): OK" if ok else "selftest: FAIL")

    r = verdict(SERIE_MOTOR_RUN_UF)
    print("\n=== Veredicto de canonicalidad — lista de valores (µF) ===")
    print(f"fuente de la lista: {r['fuente']}")
    print(f"valores originales: {r['valores_originales']}")
    print(f"gcd: {r['gcd']}  →  valores escalados: {r['valores_escalados']}")
    print(f"cota Kozen–Zaks: [{r['cota_inferior']}, {r['cota_superior_kozen_zaks']})  "
          f"(chequeado hasta {r['limite_chequeado']} inclusive)")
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
