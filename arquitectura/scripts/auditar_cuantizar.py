#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""auditar_cuantizar.py — test de canonicalidad del sistema de valores de `cuantizar`.

Decide UNA VEZ (no instancia por instancia) si la heurística greedy de empaquetado de
capacitores (`selector_componentes.cuantizar`) es óptima en número de piezas para TODO target,
sobre la lista real de valores comerciales.

Teoría
------
- Un sistema de monedas es "canonical" si el greedy (tomar siempre la mayor moneda <= resto)
  produce el mínimo número de monedas para todo monto. Referencia: Wikipedia "Change-making
  problem"; Pearson (2005, Operations Research Letters 33(3):231-234, doi:10.1016/j.orl.2004.06.001)
  da un test de canonicalidad en tiempo polinomial.
- Kozen & Zaks (1994, "Optimal bounds for the change-making problem", TCS 123(2):377-388,
  doi:10.1016/0304-3975(94)90134-1) MEJORAN la cota de Chang & Gill (1970): si el greedy NO es
  óptimo, el menor contraejemplo está acotado por una función de los c_i (del orden de c_m^2).
  Acá NO confiamos en la cota exacta: chequeamos hasta un límite de seguridad 20·c_m, que la
  supera holgadamente para esta lista.
- Este script NO implementa el test O(m^3) de Pearson: compara greedy vs DP (Wright 1975)
  sobre el rango acotado por Kozen–Zaks y, además, hasta un límite de seguridad mayor, para
  que el veredicto sobre ESTA lista no dependa de un off-by-one en la cota citada.

Caveats (los tres que rompen el modelo coin-change)
---------------------------------------------------
1. Solo PARALELO. Si se admite serie, C = (Σ 1/C_i)^-1 y deja de ser aditivo (ya no es coin-change).
2. Sin TOLERANCIA. Si el target es una banda, es subset-sum aproximado, no coin-change exacto.
3. Requiere valor UNITARIO. La serie real (µF) se escala por gcd=5 para obtener c_1 = 1; el
   test de canonicalidad vale sobre los múltiplos de 5 µF.

La heurística real `cuantizar` además usa "partes grandes + una pieza de ajuste" y un tope de
piezas, así que NO es greedy puro de mínimo de monedas: este veredicto responde la pregunta
"¿el greedy de mínimo de piezas es óptimo sobre esta lista?", que es condición necesaria para
que la intuición de `cuantizar` (pocas piezas) no deje contraejemplos.
"""
import sys
from functools import reduce
from math import gcd

try:
    from selector_componentes import SERIE_MOTOR_RUN_UF
except Exception:  # pragma: no cover - fallback autocontenido
    SERIE_MOTOR_RUN_UF = [5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 55, 60, 70, 80, 100]

INF = float('inf')


def escalar_a_unitario(valores):
    """Escala por gcd para obtener c_1 = 1 (requisito del test de canonicalidad)."""
    valores = sorted(int(v) for v in valores)
    g = reduce(gcd, valores)
    return [v // g for v in valores], g


def greedy_count(monto, coins):
    """Número de monedas que usa el greedy (mayor moneda <= resto, repetida)."""
    n = 0
    for c in reversed(coins):
        while monto >= c:
            monto -= c
            n += 1
    return n if monto == 0 else INF


def dp_min_coins(monto, coins):
    """Mínimo número de monedas por DP (unbounded coin-change, Wright 1975)."""
    dp = [INF] * (monto + 1)
    dp[0] = 0
    for w in range(1, monto + 1):
        for c in coins:
            if c <= w and dp[w - c] != INF:
                if dp[w - c] + 1 < dp[w]:
                    dp[w] = dp[w - c] + 1
    return dp[monto]


def min_counterexample(coins, limit):
    """Menor monto en [1, limit] donde greedy usa MÁS monedas que el óptimo; None si no hay."""
    for w in range(1, limit + 1):
        g = greedy_count(w, coins)
        d = dp_min_coins(w, coins)
        if g > d:
            return (w, g, d)
    return None


def verdict(valores, safety_mult=20):
    """Veredicto de canonicalidad con contraejemplo mínimo, si existe."""
    coins, g = escalar_a_unitario(valores)
    c_m = coins[-1]
    c_m1 = coins[-2]
    bound_kz = c_m1 + c_m                 # estimación floja (la cota real es O(c_m^2))
    safety = max(bound_kz + 1, safety_mult * c_m)   # margen anti off-by-one
    ce = min_counterexample(coins, safety)
    return {
        'valores_originales': [int(v) for v in valores],
        'gcd': g,
        'valores_escalados': coins,
        'cota_kozen_zaks': bound_kz,
        'limite_chequeado': safety,
        'canonico': ce is None,
        'contraejemplo_minimo': None if ce is None else {
            'monto_escalado': ce[0],
            'monto_uF': ce[0] * g,
            'greedy_monedas': ce[1],
            'optimo_monedas': ce[2],
        },
    }


def selftest():
    # {1,3,4} es el contraejemplo clásico NO canónico: 6 = 3+3 (2) vs greedy 4+1+1 (3).
    v = verdict([3, 4, 1])
    assert v['canonico'] is False and v['contraejemplo_minimo']['monto_escalado'] == 6, v
    assert v['contraejemplo_minimo']['greedy_monedas'] == 3
    assert v['contraejemplo_minimo']['optimo_monedas'] == 2
    # {1,5,10,25} (US) y {1,2,5} son canónicos.
    assert verdict([25, 10, 5, 1])['canonico'] is True
    assert verdict([5, 2, 1])['canonico'] is True
    return True


def main():
    ok = selftest()
    print("selftest (canonicalidad): OK" if ok else "selftest: FAIL")

    r = verdict(SERIE_MOTOR_RUN_UF)
    print("\n=== Veredicto de canonicalidad — serie de capacitores motor-run ===")
    print(f"valores originales (µF): {r['valores_originales']}")
    print(f"gcd: {r['gcd']}")
    print(f"valores escalados (÷{r['gcd']}): {r['valores_escalados']}")
    print(f"cota floja de referencia (c_{{m-1}}+c_m; la real es O(c_m²)): {r['cota_kozen_zaks']}")
    print(f"límite chequeado (margen seguridad): {r['limite_chequeado']}")
    if r['canonico']:
        print("canónico: SÍ  → el greedy de mínimo de piezas es óptimo en todo el rango chequeado")
        print("  (no hay contraejemplo; el greedy no deja piezas de más sobre esta lista)")
    else:
        ce = r['contraejemplo_minimo']
        print("canónico: NO  → hay un target donde el greedy usa más piezas que el óptimo")
        print(f"  contraejemplo mínimo: {ce['monto_uF']} µF (escalado {ce['monto_escalado']})")
        print(f"    greedy: {ce['greedy_monedas']} piezas | óptimo: {ce['optimo_monedas']} piezas")
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
