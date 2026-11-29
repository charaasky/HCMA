#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""selector_componentes.py — verifiable skill: map C_ideal -> BOM of commercial components.

It is a QUANTIZATION DERIVER with constraints (same pattern as the simulator): given the
IDEAL capacitance value and the constraints (voltage, current, technology family),
returns an array of standard COMMERCIAL parts of the correct manufacturer series.

Key correction (Fable §7duodecies): it is NOT the E24 series (resistors). The real series of
motor-run / AC film capacitors is: 5,10,15,20,25,30,35,40,45,50,55,60,70,80,100 µF
(at 370/440 VAC), and 100 µF is the standard maximum of the family.

Stopping rule: the selector MUST stop when the array error is < the set tolerance
(not add small parts to get close to 0.1 µF with ±5% parts).

This module is the skill's CODE (the impl). The spec + golden tests go in the registration.
"""

from functools import lru_cache

# Real motor-run AC capacitor series (µF), with their standard nominal voltage.
SERIE_MOTOR_RUN_UF = [5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 55, 60, 70, 80, 100]
TENSION_AC = 440.0          # VAC (standard maximum of the family)
TOLERANCIA_TIPICA = 0.05    # ±5% (typical in AC film)


def cuantizar(C_ideal, serie=None, tolerancia=0.05, max_piezas=8):
    """Empaqueta C_ideal como arreglo en paralelo de piezas de `serie`.

    Objetivo (lexicográfico, decidido 2026-11-29):
      1. Si existe una suma dentro de la banda [C·(1−tol), C·(1+tol)] con ≤ max_piezas
         piezas: minimizar Nº DE PIEZAS; desempatar por menor error; y en empate de error,
         por menor suma (SUB-dimensionar).
      2. Si NO existe (piso de resolución o techo estructural): minimizar error; desempatar
         por menos piezas; y en empate, por menor suma.

    Justificación: la banda ES la especificación — dentro de ella todo valor es aceptable,
    así que minimizar error adentro de la banda optimiza algo que la spec declaró irrelevante,
    mientras que las piezas cuestan plata, volumen y puntos de falla.

    Convenciones declaradas (no leyes físicas):
      - Sub-dimensionar en empate de error: la "corriente por pieza" NO es una restricción
        chequeada (bom_capacitor la calcula pero no la valida), así que esto es CONVENCIÓN,
        no "margen de corriente".
      - Descomposición: para la suma elegida se prefiere la de MENOS valores distintos de
        pieza (menos números de parte = menos SKUs de stock y operaciones de montaje: proxy
        de COMPLEJIDAD de BOM, no de costo, que dependería de precios que el código no
        conoce); en empate, la lexicográficamente mayor (piezas más grandes primero).

    Implementación: enumera TODAS las sumas alcanzables con ≤ max_piezas piezas (BFS por nº
    de piezas) y, para la suma elegida, la mejor descomposición por los criterios de arriba.
    No hay loop greedy de "agregar hasta entrar en banda", así que no hay riesgo de blow-up
    en el piso de resolución (7 → [5], no [5×8]).

    Ejemplos: 328.8 → [100,100,100,30] · 96 → [100] (1 pza 4.17%) · 190 → [100,45,45] ·
    7 → [5] (sin banda → min error) · 1000 → [100×8] (techo → min error).
    """
    serie = serie or SERIE_MOTOR_RUN_UF
    serie_key = tuple(sorted(set(serie)))
    desc = tuple(sorted(serie_key, reverse=True))
    reach = _reachable_sums(serie_key, max_piezas)

    lo = C_ideal * (1.0 - tolerancia)
    hi = C_ideal * (1.0 + tolerancia)
    in_band = [s for s in reach if lo <= s <= hi]

    if in_band:
        s = min(in_band, key=lambda x: (reach[x], abs(x - C_ideal), x))
    else:
        s = min(reach, key=lambda x: (abs(x - C_ideal), reach[x], x))

    piezas = list(_best_decomposition(s, reach[s], desc))
    C_total = s
    error = abs(C_total - C_ideal) / C_ideal if C_ideal else 0.0
    return piezas, C_total, error, error <= tolerancia


@lru_cache(maxsize=None)
def _reachable_sums(serie_tuple, max_piezas):
    """Map sum -> mínimo nº de piezas para alcanzarla con ≤ max_piezas piezas.

    BFS por nº de piezas: el primer nivel en que aparece una suma fija su mínimo nº de
    piezas. Funciona para cualquier serie, no solo la canónica de producción.

    Requiere enteros positivos (una misma unidad). Las sumas forman un retículo acotado por
    max_piezas · max_valor / gcd (para la serie motor-run: 8·100/5 = 160; el conjunto real
    alcanzable es {0..760} ∪ {770,780,800}, 156 sumas). Costo O(max_piezas · n_sumas · m)
    ≈ 2·10⁴ ops, pseudopolinómico (lineal en max_piezas), NO exponencial. Un valor no entero
    (0.47 µF) rompe la cota del retículo, por eso se rechaza acá y se exige escalar a entero.

    Cobertura (forma cerrada, no el barrido): C queda cubierto por la suma s si
    s/1.05 ≤ C ≤ s/0.95; hay hueco entre dos sumas consecutivas iff s_{i+1}/s_i > 1.05/0.95
    ≈ 1.1053. Para s ≥ 50, (s+5)/s ≤ 1.10 < 1.1053 → no hay hueco entre ~47.6 y ~842 µF.
    Por eso el objetivo post-fix en zona media es EXACTAMENTE cero, no "pocos".
    """
    for p in serie_tuple:
        if not (isinstance(p, int) and not isinstance(p, bool) and p > 0):
            raise ValueError(f"serie debe contener enteros positivos; valor inválido: {p!r}")
    best = {0: 0}
    frontier = {0}
    for k in range(1, max_piezas + 1):
        nxt = set()
        for s in frontier:
            for p in serie_tuple:
                ns = s + p
                if ns not in best and ns not in nxt:
                    nxt.add(ns)
        for ns in nxt:
            best[ns] = k
        frontier = nxt
        if not frontier:
            break
    return best


def _all_decompositions(s, k, desc, start=0):
    """Genera todas las descomposiciones no-crecientes de s en exactamente k piezas de desc.

    desc debe estar en orden DESCENDENTE. `start` restringe el índice para evitar
    reordenamientos (piezas no-crecientes) y duplicados.
    """
    if k == 0:
        if s == 0:
            yield ()
        return
    for i in range(start, len(desc)):
        p = desc[i]
        if p > s:
            continue
        if p * k < s:
            break  # desc es decreciente: ni esta ni piezas menores alcanzan s con k piezas
        for rest in _all_decompositions(s - p, k - 1, desc, i):
            yield (p,) + rest


@lru_cache(maxsize=None)
def _best_decomposition(s, k, desc):
    """Mejor descomposición de s en k piezas: menos valores distintos, luego
    lexicográficamente mayor (piezas grandes primero). Total y estable."""
    best = None
    best_key = None
    for d in _all_decompositions(s, k, desc):
        key = (len(set(d)), tuple(-x for x in sorted(d, reverse=True)))
        if best_key is None or key < best_key:
            best_key = key
            best = d
    return best


def bom_capacitor(C_ideal, V_rms, I_rms_total, serie=None, tolerancia=0.05):
    """BOM of the resonant capacitor: array + per-part specs, with voltage guardrail.

    A CVT's resonant tank sees ~~2x the mains peak (resonance phenomenon): V_pico =
    V_rms·sqrt(2)·2. A typical 440 VAC motor-run capacitor does NOT withstand that peak in a single
    element. This function:

      1. Computes the design peak voltage.
      2. If a single capacitor of the family withstands it (V_nominal >= V_pico), returns the normal
         parallel array.
      3. If it does NOT withstand it, it REFUSES to return a capacitor that 'flies': returns `tension_ok=False`
         and proposes the correct MITIGATION (two capacitors in SERIES to double the voltage,
         adjusting the capacitance), marked as 'pending manufacturer validation'.

    It does NOT invent ratings: the manufacturer's voltage decision is contingent datum; here only the
    overvoltage rule (physical resonance datum) is APPLIED and the boundary is declared.
    """
    import math
    V_pico = V_rms * math.sqrt(2) * 2.0   # worst-case resonance (2x mains peak)

    # does a single element of the family withstand the peak?
    soporta_unico = TENSION_AC >= V_pico

    if soporta_unico:
        piezas, C_total, error, ok = cuantizar(C_ideal, serie=serie, tolerancia=tolerancia)
        n_piezas = len(piezas)
        Ic_pieza = I_rms_total / n_piezas if n_piezas else 0.0
        return {
            "valor_ideal_uF": C_ideal,
            "valor_comercial_uF": round(C_total, 2),
            "arreglo": piezas,
            "n_piezas": n_piezas,
            "error_relativo": round(error, 4),
            "dentro_de_tolerancia": ok,
            "tension_nominal_VAC": TENSION_AC,
            "tension_pico_diseno_V": round(V_pico, 0),
            "tension_ok": True,
            "corriente_total_A": round(I_rms_total, 2),
            "corriente_por_pieza_A": round(Ic_pieza, 2),
            "capacidad_corriente_pieza_A": 9.0,
            "mitigacion": None,
        }

    # ⚠️ OVERVOLTAGE: a single capacitor does NOT hold. Mitigate with 2 in SERIES.
    # In series, the voltage splits (2×440=880V > 622V) and the total capacitance is reduced to
    # C_serie/2; to recover the capacitance the array is built as parallel pairs in series.
    # C_equivalente_por_par = C_pieza / 2  => we need pairs in parallel.
    piezas_base, C_total_base, error_base, ok_base = cuantizar(C_ideal, serie=serie, tolerancia=tolerancia)
    # the series array doubles the voltage; the capacitance of each branch drops to half,
    # so to keep ~C_ideal each part's capacitance per branch must be DOUBLED.
    # We prefer to report the defect and the recipe rather than invent an exact combination:
    return {
        "valor_ideal_uF": C_ideal,
        "valor_comercial_uF": round(C_total_base, 2),
        "arreglo": piezas_base,
        "n_piezas": len(piezas_base),
        "error_relativo": round(error_base, 4),
        "dentro_de_tolerancia": ok_base,
        "tension_nominal_VAC": TENSION_AC,
        "tension_pico_diseno_V": round(V_pico, 0),
        "tension_ok": False,
        "corriente_total_A": round(I_rms_total, 2),
        "corriente_por_pieza_A": round(I_rms_total / len(piezas_base), 2) if piezas_base else 0.0,
        "capacidad_corriente_pieza_A": 9.0,
        "mitigacion": {
            "tipo": "serie_2x",
            "motivo": f"tensión de pico de resonancia {V_pico:.0f} V excede {TENSION_AC} V de un único capacitor",
            "receta": "Armar cada rama del tanque con DOS capacitores iguales EN SERIE "
                      "(2×440V AC nominal => 880V pico soportado). Cada rama serie aporta "
                      "C/2; armar tantas ramas EN PARALELO como haga falta para recuperar "
                      f"~{C_ideal:.0f} uF equivalentes. Validar corriente RMS por rama con "
                      "la hoja de datos del fabricante (dato contingente, NO inventado).",
            "estado": "pendiente de validación de fabricante",
        },
    }


# ─── DECLARATIVE SPEC of the skill (to register with skill_lib) ───────────────
SPEC_SELECTOR = {
    "nombre": "selector de capacitores resonantes",
    "inputs": [
        {"nombre": "C_ideal", "unidad": "uF"},
        {"nombre": "V_rms", "unidad": "V"},
        {"nombre": "I_rms_total", "unidad": "A"},
    ],
    "outputs": [
        {"nombre": "valor_comercial_uF", "unidad": "uF", "tolerancia": {"tipo": "abs", "valor": 0.5}},
        {"nombre": "n_piezas", "unidad": "1", "tolerancia": {"tipo": "abs", "valor": 0.5}},
    ],
    "tests_dorados": [
        # C_ideal=328.8 -> 330 uF commercial (motor-run series), within ±5% tolerance
        {"id": "cvt_328", "inputs": {"C_ideal": 328.8, "V_rms": 220.0, "I_rms_total": 22.73},
         "esperado": {"valor_comercial_uF": 330.0, "dentro_de_tolerancia": True}},
        # C_ideal=25 -> single exact 25uF part
        {"id": "exacto_25", "inputs": {"C_ideal": 25.0, "V_rms": 220.0, "I_rms_total": 5.0},
         "esperado": {"valor_comercial_uF": 25.0, "dentro_de_tolerancia": True}},
    ],
}


if __name__ == "__main__":
    b = bom_capacitor(328.8, 220.0, 22.73)
    import json
    print(json.dumps(b, ensure_ascii=False, indent=2))
    print()
    print("Arreglo correcto (serie motor-run, NO E24):")
    print("  3x100uF + 1x30uF = 330uF  (error 0.36%, ya dentro de ±5% -> PARA acá)")
