#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Test whether a list of coin denominations is canonical.

A list is canonical when greedy selection (always choosing the largest denomination no greater
than the remainder) gives the minimum number of pieces for every amount. This is a property of
THE LIST, not a particular heuristic. It does not audit ``cuantizar``, which adds an adjustment
piece and a piece limit; canonicality is neither necessary nor sufficient for its optimality.

Bounds and corroboration:
1. The lower bound is proved here: there is no counterexample at or below c_3+1. Below c_3,
   only {1, c_2} is used and greedy is optimal. At c_3 it uses one piece. At c_3+1 it either
   uses c_4 in one piece or c_3 and 1 in two pieces, which cannot be improved to one piece.
   The smallest counterexample is therefore at least c_3+2; scanning from c_3+1 is safe.
2. The upper bound c_{m-1}+c_m (Kozen & Zaks 1994, doi:10.1016/0304-3975(94)90134-1)
   is recalled from memory, not read from the paper. CrossRef confirms the paper exists and
   cites Chang & Gill (1970, doi:10.1145/321556.321567). Pearson's O(m^3) test (2005,
   doi:10.1016/j.orl.2004.06.001) is not implemented because its exact algorithm was not read.
   As a safety net, scan to at least max(hi_bound+1, 2*c_m²). A counterexample beyond the bound
   is flagged as a discrepancy; this is not a proof but can expose a misremembered bound.
3. The Chang & Gill upper bound, from a secondary source and not the paper, is
   c_m*(c_m*c_{m-1}+c_m-3*c_{m-1})/c_{m-1}. It gives 365 for c_m=20, c_{m-1}=16.
   Algebraically, 2*c_m² minus this bound is c_m²*(1-1/c_{m-1})+3*c_m > 0 for c_{m-1}>=2.
   Thus the default scan covers this bound for valid lists, conditional on the formula being correct.

References: Chang & Gill 1970, J.ACM 17(1):113-122; Kozen & Zaks 1994, TCS 123(2):377-388;
Pearson 2005, Oper. Res. Lett. 33(3):231-234; Chang, Lena & Korsh 1976, J.ACM 23(3):418-422,
doi:10.1145/321958.321961. The papers were not read directly.

The coin-change model requires c_1=1 after scaling by gcd, PARALLEL connection only, no tolerance,
and positive integers. Express fractional values in an integer unit such as nF. The list comes from
component_selector, the same source as the quantizer; main passes its source explicitly.
"""
import sys
from fractions import Fraction
from functools import reduce
from math import gcd

try:
    from component_selector import SERIE_MOTOR_RUN_UF
    SOURCE = 'selector_componentes'
except Exception:
    SERIE_MOTOR_RUN_UF = [5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 55, 60, 70, 80, 100]
    SOURCE = 'fallback'

SCAN_MULT = 2          # relative safety-net factor: hi_scan >= 2 · c_m²
TABLE_CAP = 1_000_000  # DP table cap (graceful degradation, not MemoryError)

# Represent unreachable values as None (JSON-safe; no float Infinity).
UNREACHABLE = None


def _to_int(v):
    """Convert to an EXACT POSITIVE integer; reject non-integers, booleans and non-positive values."""
    if isinstance(v, bool):
        raise ValueError(f"boolean value: {v!r}")
    try:
        f = v if isinstance(v, Fraction) else Fraction(str(v))
    except (ValueError, TypeError):
        raise ValueError(f"non-numeric value: {v!r}")
    if f <= 0:
        raise ValueError(f"non-positive value: {v!r}")
    if f.denominator != 1:
        raise ValueError(f"non-integer value {v!r}: express the list in an integer unit (e.g. nF)")
    return f.numerator


def scale_to_unit(values):
    """Deduplicate positive integers, scale by gcd and REQUIRE a unit value (c_1 = 1)."""
    vals = sorted({_to_int(v) for v in values})
    if not vals:
        raise ValueError("empty list")
    g = reduce(gcd, vals)
    coins = [v // g for v in vals]
    if coins[0] != 1:
        raise ValueError(
            f"list lacks a unit value after scaling (gcd={g}, min={vals[0]}): "
            "the canonicality test does not apply")
    return coins, g


def greedy_count(amount, coins):
    """Greedy piece count, O(len(coins)) per call using divmod rather than repeated subtraction."""
    n = 0
    for c in reversed(coins):
        q, amount = divmod(amount, c)
        n += q
    return n if amount == 0 else UNREACHABLE


def dp_table(limit, coins):
    """Minimum piece count for EVERY amount in [0, limit]; None means unreachable."""
    dp = [UNREACHABLE] * (limit + 1)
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
    """Smallest amount in [lo, hi] where greedy uses MORE pieces than optimal, reusing `dp`.
    Skip unreachable amounts (dp is None): they concern feasibility, not optimality."""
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

def _chang_gill_bound(coins):
    """Chang & Gill (1970) upper bound, from a secondary source; the paper was NOT read.

    c_m · (c_m·c_{m-1} + c_m − 3·c_{m-1}) / c_{m-1}
    """
    c_m = coins[-1]
    c_m1 = coins[-2]
    return Fraction(c_m * (c_m * c_m1 + c_m - 3 * c_m1), c_m1)


def verdict(values, source='argumento', scan_hi=None):
    """Canonicality verdict. `source` declares the list provenance (conservative default).
    `scan_hi` is a floor for the safety net, never below the bound. If None, use
    max(hi_cota+1, 2·c_m²)."""
    coins, g = scale_to_unit(values)
    base = {
        'fuente': source,
        'valores_normalizados': sorted({_to_int(v) for v in values}),
        'gcd': g,
        'valores_escalados': coins,
    }
    m = len(coins)
    if m < 3:
        return {**base, 'canonico': True, 'contraejemplo_minimo': None,
                'cota_inferior': None, 'cota_superior_kozen_zaks': None,
                'cota_chang_gill': None,
                'scan': None, 'discrepancia': None, 'nota': 'trivially canonical (m < 3)'}

    lo = coins[2] + 1                # c_3 + 1 (proved above)
    hi_cota = coins[-2] + coins[-1]  # c_{m-1} + c_m (Kozen-Zaks, recalled from memory)
    c_m = coins[-1]
    cg = _chang_gill_bound(coins)     # Chang & Gill (secondary source)
    if scan_hi is None:
        scan_hi = max(hi_cota + 1, SCAN_MULT * c_m * c_m)
        # As shown above, 2·c_m² > C&G (c_{m-1} ≥ 2), so the default scan covers it.
        if scan_hi < cg:
            raise RuntimeError(f'default scan does not cover the Chang & Gill bound: {scan_hi} < {cg}')
    else:
        scan_hi = _to_int(scan_hi)        # reject fractional, boolean and non-positive values
    hi_scan = max(scan_hi, hi_cota + 1)   # never below the bound (avoids IndexError)

    # Use one DP table for both verdicts when it fits.
    if hi_scan <= TABLE_CAP:
        dp = dp_table(hi_scan, coins)
        ce_scan = _min_ce(dp, coins, lo, hi_scan)
        # The bound is a scan prefix; a counterexample within it is the same minimum.
        ce_cota = ce_scan if (ce_scan is not None and ce_scan[0] <= hi_cota) else None
        canonical = ce_cota is None
        scan_is_canonical = ce_scan is None
        discrepancia = canonical and not scan_is_canonical
        scan = {'limite': hi_scan, 'canonico': scan_is_canonical,
                'contraejemplo_minimo': _fmt_ce(ce_scan, g),
                'discrepancia_con_cota': discrepancia}
        nota = None
    elif hi_cota <= TABLE_CAP:
        # The bound fits but the safety net does not; report this explicitly.
        dp = dp_table(hi_cota, coins)
        ce_cota = _min_ce(dp, coins, lo, hi_cota)
        canonical = ce_cota is None
        scan = None
        discrepancia = None
        nota = f'safety net omitted: hi_scan {hi_scan} exceeds TABLE_CAP {TABLE_CAP}'
    else:
        canonical = None
        ce_cota = None
        scan = None
        discrepancia = None
        nota = f'cannot certify: bound {hi_cota} exceeds TABLE_CAP {TABLE_CAP}'

    return {**base,
            'cota_inferior': lo,
            'cota_superior_kozen_zaks': hi_cota,
            'cota_chang_gill': cg,
            'canonico': canonical,
            'contraejemplo_minimo': _fmt_ce(ce_cota, g),
            'scan': scan,
            'discrepancia': discrepancia,
            'nota': nota}


def selftest():
    # {1,3,4} is not canonical: 6 = 3+3 (2) vs greedy 4+1+1 (3).
    v = verdict([3, 4, 1])
    assert v['canonico'] is False and v['contraejemplo_minimo']['monto_escalado'] == 6, v
    assert v['contraejemplo_minimo']['greedy_piezas'] == 3
    assert v['contraejemplo_minimo']['optimo_piezas'] == 2
    # {1,5,10,25} (US) and {1,2,5} are canonical.
    assert verdict([25, 10, 5, 1])['canonico'] is True
    assert verdict([5, 2, 1])['canonico'] is True
    # Reject [4,6], which has no unit value after scaling.
    try:
        scale_to_unit([4, 6])
        assert False, "should reject a list without a unit value"
    except ValueError:
        pass
    # m == 1 and m == 2 are trivially canonical, without crashing.
    assert verdict([5])['canonico'] is True
    assert verdict([2, 1])['canonico'] is True
    # Reject non-integer floats.
    for bad in ([0.22, 1.0], [1.5, 3.0]):
        try:
            scale_to_unit(bad)
            assert False, f"should reject non-integers: {bad}"
        except ValueError:
            pass
    # Reject zero and negative values.
    for bad in ([0], [0, 5], [-1, 5]):
        try:
            scale_to_unit(bad)
            assert False, f"should reject non-positive values: {bad}"
        except ValueError:
            pass
    # Deduplication leaves [1,3,4] non-canonical and removes duplicate normalized values.
    vdup = verdict([1, 1, 3, 4])
    assert vdup['canonico'] is False and vdup['valores_normalizados'] == [1, 3, 4], vdup
    # The default source is conservative; an explicit source is preserved.
    assert verdict([3, 4, 1])['fuente'] == 'argumento'
    assert verdict([3, 4, 1], source='selector_componentes')['fuente'] == 'selector_componentes'
    # Huge bounds above the table cap cannot be certified, without crashing.
    vbig = verdict([1, 2, 10**9])
    assert vbig['canonico'] is None and 'cannot certify' in (vbig['nota'] or ''), vbig
    # Report an omitted safety net when hi_scan exceeds the cap but the bound fits.
    vskip = verdict([1, 2, 1000])
    assert vskip['canonico'] is True and vskip['scan'] is None and 'omitted' in (vskip['nota'] or ''), vskip
    # Clamp the scan floor to hi_cota+1 if it is lower than the bound.
    vscan = verdict(SERIE_MOTOR_RUN_UF, source=SOURCE, scan_hi=10)
    assert vscan['canonico'] is True and vscan['scan'] is not None and vscan['scan']['limite'] >= 36, vscan
    # Reject a non-integer scan_hi.
    try:
        verdict([1, 2, 5], scan_hi=100.5)
        assert False, "should reject a non-integer scan_hi"
    except ValueError:
        pass
    # The actual list shows no discrepancy in the default safety-net scan.
    vr = verdict(SERIE_MOTOR_RUN_UF, source=SOURCE)
    assert vr['canonico'] is True and vr['scan']['canonico'] is True and vr['discrepancia'] is False, vr
    assert vr['cota_chang_gill'] == 365, vr
    return True


def main():
    ok = selftest()
    print("selftest (bounds+scan+unit+m=1/2+floats+non-positive+duplicates+source+cap+omission+scan_hi): "
          "OK" if ok else "selftest: FAIL")

    r = verdict(SERIE_MOTOR_RUN_UF, source=SOURCE)
    print("\n=== Canonicality verdict — value list (µF) ===")
    print(f"source: {r['fuente']}")
    print(f"normalized values: {r['valores_normalizados']}")
    print(f"gcd: {r['gcd']}  →  scaled: {r['valores_escalados']}")
    print(f"bounds: lower {r['cota_inferior']} (proved) · Kozen-Zaks {r['cota_superior_kozen_zaks']} (from memory) · "
          f"Chang-Gill {r['cota_chang_gill']} (secondary source)")
    if r['canonico'] is None:
        print(f"canonical: UNDETERMINED  ({r['nota']})")
    elif r['canonico']:
        if r['scan']:
            print(f"canonical: YES (by bound; scan up to {r['scan']['limite']} agrees, "
                  f"discrepancy={r['discrepancia']})")
        else:
            print(f"canonical: YES (by bound; {r['nota']})")
    else:
        ce = r['contraejemplo_minimo']
        print("canonical: NO → greedy uses more pieces than optimal for an amount")
        print(f"  minimum counterexample: {ce['monto_original']} µF (scaled {ce['monto_escalado']})")
        print(f"    greedy: {ce['greedy_piezas']} pieces | optimal: {ce['optimo_piezas']} pieces")
    if r.get('nota'):
        print(f"note: {r['nota']}")
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
