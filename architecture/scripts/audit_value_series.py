#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""audit_value_series.py — test de canonicalidad de una LISTA de valores.

Decide UNA VEZ (no instancia por instancia) si una lista de denominaciones es "canónica":
el greedy (tomar siempre la mayor denominación <= resto) produce el mínimo número de piezas
para todo amount. Es una propiedad de LA LISTA, independiente de cualquier heurística concreta.

Esto NO audita `cuantizar`: `cuantizar` usa greedy + pieza de ajuste + tope de piezas, que NO
es greedy puro de mínimo de piezas. La canonicalidad de la lista no es condición necesaria ni
suficiente para la optimalidad de `cuantizar`.

Cotas (una probada, dos de procedencia declarada) y corroboración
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
   - RED DE CONTENCIÓN: además de la cota, se escanea hasta un límite relativo a c_m
     (por defecto max(hi_cota+1, 2·c_m²)). Si la cota estuviera mal recordada, el escaneo
     encuentra el contraejemplo y se marca 'discrepancia'. No prueba, pero detecta en la
     práctica una cota errada.

3. Cota superior de Chang & Gill (1970, J.ACM 17:113, doi:10.1145/321556.321567):
   c_m·(c_m·c_{m-1} + c_m − 3·c_{m-1}) / c_{m-1} — fórmula de fuente secundaria, NO leída
   del paper. Para esta lista (c_m=20, c_{m-1}=16) da 365. Es una segunda cota superior de
   procedencia distinta a Kozen-Zaks (36).
   Lema (propio, álgebra): C&G = c_m² + c_m²/c_{m-1} − 3c_m, luego 2c_m² − C&G =
   c_m²(1 − 1/c_{m-1}) + 3c_m > 0 para c_{m-1} ≥ 2 (siempre, con m ≥ 3 y c₁=1). El escaneo
   por defecto (2c_m²) cubre la cota de Chang & Gill para toda lista válida. (Condicional a
   que la FÓRMULA de C&G sea correcta — fuente secundaria; la comparación entre cotas es
   álgebra propia, no un recuerdo.)

Referencias (bibliografía exacta, todas sin leer el texto — ACM/Elsevier eliden abstract):
  - Chang & Gill 1970, J.ACM 17(1):113-122, doi:10.1145/321556.321567 (cota del menor contraejemplo).
  - Kozen & Zaks 1994, TCS 123(2):377-388, doi:10.1016/0304-3975(94)90134-1 (cota tight c_{m-1}+c_m).
  - Pearson 2005, Oper. Res. Lett. 33(3):231-234, doi:10.1016/j.orl.2004.06.001 (test O(m^3) sin cota).
  - Chang, Lena & Korsh 1976, J.ACM 23(3):418-422, doi:10.1145/321958.321961 (canonicalidad directa).

Requisitos del modelo coin-change:
  - Valor unitario: tras escalar por gcd debe quedar c_1 = 1 (gcd == min).
  - Solo PARALELO (con serie, C = (Σ 1/C_i)^-1 no es aditivo).
  - Sin TOLERANCIA (target exacto).
  - Valores enteros POSITIVOS (se rechaza 0, negativos y 0.22 µF: hay que expresar la lista en
    una unidad entera, ej. nF).

La lista a auditar se importa de selector_componentes (la MISMA fuente que usa cuantizar);
`main()` pasa `fuente=FUENTE` explícitamente; el default de `verdict()` es 'argumento'.
"""
import sys
from fractions import Fraction
from functools import reduce
from math import gcd

try:
    from component_selector import SERIE_MOTOR_RUN_UF
    FUENTE = 'selector_componentes'
except Exception:
    SERIE_MOTOR_RUN_UF = [5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 55, 60, 70, 80, 100]
    FUENTE = 'fallback'

SCAN_MULT = 2          # factor relativo de la red de contención: hi_scan >= 2 · c_m²
TABLE_CAP = 1_000_000  # tope de la tabla DP (degradación elegante, no MemoryError)

# 'inalcanzable' como None (JSON-safe; no float Infinity).
INALCANZABLE = None


def _to_int(v):
    """Convierte a entero EXACTO y POSITIVO; rechaza no-enteros, booleanos y no-positivos."""
    if isinstance(v, bool):
        raise ValueError(f"valor booleano: {v!r}")
    try:
        f = v if isinstance(v, Fraction) else Fraction(str(v))
    except (ValueError, TypeError):
        raise ValueError(f"valor no numérico: {v!r}")
    if f <= 0:
        raise ValueError(f"valor no positivo: {v!r}")
    if f.denominator != 1:
        raise ValueError(f"valor no entero {v!r}: expresá la lista en una unidad entera (ej. nF)")
    return f.numerator


def escalar_a_unitario(valores):
    """Deduplica, convierte a entero positivo, escala por gcd y EXIGE valor unitario (c_1 = 1)."""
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


def greedy_count(amount, coins):
    """Número de piezas del greedy, O(len(coins)) por llamada (divmod, no resta de a una)."""
    n = 0
    for c in reversed(coins):
        q, amount = divmod(amount, c)
        n += q
    return n if amount == 0 else INALCANZABLE


def dp_table(limit, coins):
    """Tabla DP de mínimo de piezas para TODO amount en [0, limit]. None = inalcanzable."""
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


def _min_ce(dp, coins, lo, hi):
    """Menor amount en [lo, hi] donde greedy usa MÁS piezas que el óptimo, reusando una tabla `dp`.
    Los montos inalcanzables (dp is None) son FACTIBILIDAD, no optimalidad: se saltean."""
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
    return {'monto_escalado': w, 'monto_original': w * g, 'greedy_piezas': greedy, 'optimo_piezas': optimo}

def _cota_chang_gill(coins):
    """Cota superior de Chang & Gill (1970) — fórmula de fuente secundaria, NO leída del paper.

    c_m · (c_m·c_{m-1} + c_m − 3·c_{m-1}) / c_{m-1}
    """
    c_m = coins[-1]
    c_m1 = coins[-2]
    return Fraction(c_m * (c_m * c_m1 + c_m - 3 * c_m1), c_m1)


def verdict(valores, fuente='argumento', scan_hi=None):
    """Veredicto de canonicalidad. `fuente` declara de dónde salió la lista (default pesimista).
    `scan_hi` es un PISO para la red de contención (nunca menor que la cota): si es None, se
    usa max(hi_cota+1, 2·c_m²)."""
    coins, g = escalar_a_unitario(valores)
    base = {
        'fuente': fuente,
        'valores_normalizados': sorted({_to_int(v) for v in valores}),
        'gcd': g,
        'valores_escalados': coins,
    }
    m = len(coins)
    if m < 3:
        return {**base, 'canonico': True, 'contraejemplo_minimo': None,
                'cota_inferior': None, 'cota_superior_kozen_zaks': None,
                'cota_chang_gill': None,
                'scan': None, 'discrepancia': None, 'nota': 'trivialmente canónico (m < 3)'}

    lo = coins[2] + 1                # c_3 + 1 (lema propio, probado)
    hi_cota = coins[-2] + coins[-1]  # c_{m-1} + c_m (Kozen-Zaks, de memoria)
    c_m = coins[-1]
    cg = _cota_chang_gill(coins)     # Chang & Gill (fuente secundaria)
    if scan_hi is None:
        scan_hi = max(hi_cota + 1, SCAN_MULT * c_m * c_m)
        # Lema propio: 2·c_m² > C&G (c_{m-1} ≥ 2). El scan por defecto cubre Chang & Gill.
        if scan_hi < cg:
            raise RuntimeError(f'scan por defecto no cubre la cota de Chang & Gill: {scan_hi} < {cg}')
    else:
        scan_hi = _to_int(scan_hi)        # valida tipo (rechaza 100.5, bool, no-positivos)
    hi_scan = max(scan_hi, hi_cota + 1)   # nunca menor que la cota (evita IndexError)

    # Una sola tabla DP para ambos veredictos cuando cabe.
    if hi_scan <= TABLE_CAP:
        dp = dp_table(hi_scan, coins)
        ce_scan = _min_ce(dp, coins, lo, hi_scan)
        # la cota es un prefijo del scan: si el contraejemplo mínimo cae dentro de la cota, es el mismo.
        ce_cota = ce_scan if (ce_scan is not None and ce_scan[0] <= hi_cota) else None
        canonico = ce_cota is None
        scan_canonico = ce_scan is None
        discrepancia = canonico and not scan_canonico
        scan = {'limite': hi_scan, 'canonico': scan_canonico,
                'contraejemplo_minimo': _fmt_ce(ce_scan, g),
                'discrepancia_con_cota': discrepancia}
        nota = None
    elif hi_cota <= TABLE_CAP:
        # la cota cabe pero la red de contención no: declararlo, no silenciarlo.
        dp = dp_table(hi_cota, coins)
        ce_cota = _min_ce(dp, coins, lo, hi_cota)
        canonico = ce_cota is None
        scan = None
        discrepancia = None
        nota = f'red de contención omitida: hi_scan {hi_scan} supera TABLE_CAP {TABLE_CAP}'
    else:
        canonico = None
        ce_cota = None
        scan = None
        discrepancia = None
        nota = f'no certificable: cota {hi_cota} supera TABLE_CAP {TABLE_CAP}'

    return {**base,
            'cota_inferior': lo,
            'cota_superior_kozen_zaks': hi_cota,
            'cota_chang_gill': cg,
            'canonico': canonico,
            'contraejemplo_minimo': _fmt_ce(ce_cota, g),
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
    # no-positivos: rechazados (0 y negativos).
    for bad in ([0], [0, 5], [-1, 5]):
        try:
            escalar_a_unitario(bad)
            assert False, f"debía rechazar no-positivos: {bad}"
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
    # red de contención omitida (hi_scan > TABLE_CAP pero hi_cota cabe): nota declarada, no crash.
    vskip = verdict([1, 2, 1000])
    assert vskip['canonico'] is True and vskip['scan'] is None and 'omitida' in (vskip['nota'] or ''), vskip
    # scan_hi como piso: si es menor que la cota, se pisa a hi_cota+1 (no IndexError).
    vscan = verdict(SERIE_MOTOR_RUN_UF, fuente=FUENTE, scan_hi=10)
    assert vscan['canonico'] is True and vscan['scan'] is not None and vscan['scan']['limite'] >= 36, vscan
    # scan_hi no entero: rechazado (no TypeError).
    try:
        verdict([1, 2, 5], scan_hi=100.5)
        assert False, "debía rechazar scan_hi no entero"
    except ValueError:
        pass
    # red de contención: la lista real no dispara discrepancia (con escaneo relativo por defecto).
    vr = verdict(SERIE_MOTOR_RUN_UF, fuente=FUENTE)
    assert vr['canonico'] is True and vr['scan']['canonico'] is True and vr['discrepancia'] is False, vr
    assert vr['cota_chang_gill'] == 365, vr
    return True


def main():
    ok = selftest()
    print("selftest (cota+scan+unitario+m=1/2+floats+no-positivos+duplicados+procedencia+tope+omitida+scan_hi): "
          "OK" if ok else "selftest: FAIL")

    r = verdict(SERIE_MOTOR_RUN_UF, fuente=FUENTE)
    print("\n=== Veredicto de canonicalidad — lista de valores (µF) ===")
    print(f"fuente: {r['fuente']}")
    print(f"valores normalizados: {r['valores_normalizados']}")
    print(f"gcd: {r['gcd']}  →  escalados: {r['valores_escalados']}")
    print(f"cota: inferior {r['cota_inferior']} (probada) · Kozen-Zaks {r['cota_superior_kozen_zaks']} (de memoria) · "
          f"Chang-Gill {r['cota_chang_gill']} (fuente secundaria)")
    if r['canonico'] is None:
        print(f"canónico: INDECIDIBLE  ({r['nota']})")
    elif r['canonico']:
        if r['scan']:
            print(f"canónico: SÍ  (por cota; escaneo hasta {r['scan']['limite']} concuerda, "
                  f"discrepancia={r['discrepancia']})")
        else:
            print(f"canónico: SÍ  (por cota; {r['nota']})")
    else:
        ce = r['contraejemplo_minimo']
        print("canónico: NO  → hay un monto donde el greedy usa más piezas que el óptimo")
        print(f"  contraejemplo mínimo: {ce['monto_original']} µF (escalado {ce['monto_escalado']})")
        print(f"    greedy: {ce['greedy_piezas']} piezas | óptimo: {ce['optimo_piezas']} piezas")
    if r.get('nota'):
        print(f"nota: {r['nota']}")
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
