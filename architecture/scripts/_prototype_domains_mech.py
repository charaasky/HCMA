# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Prototype v3 declarative mechanical/electromechanical domains (pullup bar, motor, winding)."""
import math

from _prototype_llm import G


# ═══════════════════════════════════════════════════════════════════════════════
# DOMAINS (add a declarative domain here without changing the core)
# ═══════════════════════════════════════════════════════════════════════════════

# ── Domain 1: pull-up bar ─────────────────────────────────────────────────
def calc_pullup_bar(inputs):
    m = float(inputs["masa_kg"])
    L = float(inputs["luz_m"])
    k = float(inputs.get("factor_dinamico", 2.0))
    fy = float(inputs.get("fy_mpa", 235.0))
    P = m * G * k
    M_nm = P * L / 4.0
    V_n = P / 2.0
    fb = 0.66 * fy
    W_mm3 = M_nm * 1000.0 / fb
    return [
        {"name": "carga_diseno_kN", "value": round(P / 1000.0, 3), "unit": "kN"},
        {"name": "momento_maximo_kNm", "value": round(M_nm / 1000.0, 3), "unit": "kN·m"},
        {"name": "cortante_kN", "value": round(V_n / 1000.0, 3), "unit": "kN"},
        {"name": "seccion_requerida_cm3", "value": round(W_mm3 / 1000.0, 2), "unit": "cm3"},
    ]


SECTIONS = [
    {"id": "tubo_42.4x3.2", "W_cm3": 3.6,  "peso_kg_m": 3.14,  "cat": "tubo"},
    {"id": "tubo_48.3x3.2", "W_cm3": 4.8,  "peso_kg_m": 3.56,  "cat": "tubo"},
    {"id": "tubo_60.3x3.6", "W_cm3": 8.6,  "peso_kg_m": 5.03,  "cat": "tubo"},
    {"id": "tubo_76.1x3.6", "W_cm3": 14.2, "peso_kg_m": 6.44,  "cat": "tubo"},
    {"id": "barra_maciza_50", "W_cm3": 12.3, "peso_kg_m": 15.41, "cat": "maciza"},
    {"id": "ipe_80", "W_cm3": 20.0, "peso_kg_m": 6.0,  "cat": "doble_t"},
    {"id": "ipe_100", "W_cm3": 34.2, "peso_kg_m": 8.1,  "cat": "doble_t"},
]

MATERIALES = {
    "acero": {"resistencia_MPa": 235.0, "densidad_kg_m3": 7850.0, "costo_usd_kg": 1.5},
    "hormigon": {"resistencia_MPa": 25.0, "densidad_kg_m3": 2400.0, "costo_m3": 100.0},
}


def calculate_pullup_bar(inputs):
    return calc_pullup_bar(inputs)


def report_pullup_bar(hcma):
    fW = hcma.current("seccion_requerida_cm3")
    fL = hcma.current("in_luz_m")
    if fW is None or fL is None:
        print("⚠️ canonical data is missing for the report.")
        return
    W_req = fW["value"]
    L = fL["value"]
    derived_from = {"seccion_requerida_cm3": fW["version"], "in_luz_m": fL["version"]}
    print("=" * 60)
    print(f"📊 Section comparison (W_req = {W_req} cm³, L = {L} m):")
    print(f"   {'Option':<24}{'W_el cm³':>9}{'Passes':>8}{'Weight kg':>9}")
    opciones = []
    for s in SECTIONS:
        cumple = s["W_cm3"] >= W_req
        peso = round(s["peso_kg_m"] * L, 1)
        opciones.append({"id": s["id"], "W_cm3": s["W_cm3"], "cumple": cumple, "peso_kg": peso})
        print(f"   {s['id']:<24}{s['W_cm3']:>9}{'yes' if cumple else 'no':>8}{peso:>9}")
    vol_ha = 0.2 * 0.3 * L
    masa_ha = round(vol_ha * MATERIALES["hormigon"]["densidad_kg_m3"] + 8, 0)
    hcma.write("opciones_acero", opciones, source="calculadora", verified=True, derived_from=derived_from)
    hcma.write("peso_viga_t_hormigon_kg", masa_ha, unit="kg", source="calculadora",
               verified=True, derived_from=derived_from)
    print(f"   {'concrete T-beam 200x300':<24}{'—':>9}{'yes':>8}{masa_ha:>9.0f}  (not suitable for gripping)")
    print("\n⚠️  This calculation covers bending, shear and section. Anchorage and fasteners are NOT "
          "checked here and often fail in a pull-up bar. Review them separately.\n")


DOMAIN_BARRA = {
    "nombre": "pull-up bar",
    "legacy_names": ["barra de dominadas"],
    "inputs": [
        {"name": "masa_kg", "question": "person mass (kg)", "unit": "kg"},
        {"name": "luz_m", "question": "beam span (m)", "unit": "m"},
        {"name": "factor_dinamico", "question": "dynamic load factor", "unit": "1", "tipo": "num"},
        {"name": "fy_mpa", "question": "steel yield strength (MPa)", "unit": "MPa"},
        {"name": "grado_acero", "question": "steel grade", "unit": "1", "tipo": "str"},
        {"name": "tipo_apoyo", "question": "support type", "unit": "1", "tipo": "str"},
    ],
    "demo_inputs": {
        "masa_kg": 180.0, "luz_m": 2.0, "factor_dinamico": 2.0, "fy_mpa": 235.0,
        "grado_acero": "S235JR", "tipo_apoyo": "simples",
    },
    "demo_lookup": {"precio_acero_usd_kg": 1.5, "proveedor": "Acindar (demo)"},
    "formulas": {"barra_dominadas": {"fn": calc_pullup_bar,
                                     "inputs": ["masa_kg", "luz_m", "factor_dinamico", "fy_mpa"]}},
    "calcular": calculate_pullup_bar,
    "calc_inputs": ["masa_kg", "luz_m", "factor_dinamico", "fy_mpa"],
    "ranges": {
        "carga_diseno_kN": (0.5, 10.0),
        "momento_maximo_kNm": (0.1, 10.0),
        "cortante_kN": (0.05, 20.0),
        "seccion_requerida_cm3": (1.0, 100.0),
    },
    "dimensiones": {
        "carga_diseno_kN": "kN",
        "momento_maximo_kNm": "kN*m",
        "cortante_kN": "kN",
        "seccion_requerida_cm3": "cm**3",
    },
    "allowlist": {"momento_maximo_kNm": {"N*m", "kN*m", "N*mm", "kN*cm"},
                  "seccion_requerida_cm3": {"cm**3", "mm**3", "m**3"}},
    "clave": "momento_maximo_kNm",
    "correccion": {"input": "in_factor_dinamico", "valor": 3.0},
    "ejemplos": (
        'Example: "calculate the bending moment of a simply supported beam" → '
        '{"status":"needs_compute","calc_request":{"formula_id":"barra_dominadas",'
        '"inputs":[{"name":"masa_kg","value":180,"unit":"kg"},'
        '{"name":"luz_m","value":2,"unit":"m"}]}}'
    ),
    "report": report_pullup_bar,
    "materiales_prompt": ("Given the bill of materials (steel beam for a pull-up bar), "
                          "determine what to buy, where to buy it from an Argentine supplier, "
                          "and the price."),
    "tests": [
        ({"masa_kg": 180, "luz_m": 2, "factor_dinamico": 2.0, "fy_mpa": 235},
         {"momento_maximo_kNm": 1.765, "seccion_requerida_cm3": 11.38}),
        ({"masa_kg": 180, "luz_m": 2, "factor_dinamico": 3.0, "fy_mpa": 235},
         {"momento_maximo_kNm": 2.648, "seccion_requerida_cm3": 17.07}),
        ({"masa_kg": 250, "luz_m": 3, "factor_dinamico": 2.0, "fy_mpa": 235},
         {"momento_maximo_kNm": 3.677, "seccion_requerida_cm3": 23.71}),
    ],
}


# ── Domain 2: electric motor ──────────────────────────────────────────────
def calc_motor_power(inputs):
    par_nm = float(inputs["par_nm"])
    rpm = float(inputs["rpm"])
    omega = 2.0 * math.pi * rpm / 60.0
    P_w = par_nm * omega
    return [
        {"name": "potencia_W", "value": round(P_w, 1), "unit": "W"},
        {"name": "potencia_kW", "value": round(P_w / 1000.0, 3), "unit": "kW"},
    ]


def calc_motor_current(inputs):
    P_w = float(inputs["potencia_W"])
    eta = float(inputs.get("eficiencia", 0.9))
    V = float(inputs["tension_V"])
    I = P_w / (eta * V)
    return [{"name": "corriente_A", "value": round(I, 2), "unit": "A"}]


def calculate_motor(inputs):
    qs = calc_motor_power({"par_nm": inputs["par_nm"], "rpm": inputs["rpm"]})
    P_w = next(q["value"] for q in qs if q["name"] == "potencia_W")
    qs += calc_motor_current({"potencia_W": P_w,
                                "tension_V": inputs["tension_V"],
                                "eficiencia": inputs["eficiencia"]})
    return qs


MOTOR_ESTANDAR = [0.75, 1.1, 1.5, 2.2, 3.0, 4.0, 5.5, 7.5]


def report_motor(hcma):
    fP = hcma.current("potencia_kW")
    fI = hcma.current("corriente_A")
    if fP is None or fI is None:
        print("⚠️ canonical data is missing for the motor report.")
        return
    P_kW = fP["value"]
    I = fI["value"]
    sug = next((m for m in MOTOR_ESTANDAR if m >= P_kW * 1.15), MOTOR_ESTANDAR[-1])
    print("=" * 60)
    print(f"📊 Electric motor: P = {P_kW} kW, I = {I} A")
    print(f"   Suggested commercial size (approximately 15% service margin): {sug} kW")
    print("\n⚠️  This sizes power and current from torque and speed. It does not cover thermal behavior, "
          "insulation, ventilation, starting torque or winding selection. Review them separately.\n")


DOMAIN_MOTOR = {
    "nombre": "electric motor (basic sizing)",
    "legacy_names": ["motor eléctrico (dimensionado básico)"],
    "inputs": [
        {"name": "par_nm", "question": "required torque (N·m)", "unit": "N·m"},
        {"name": "rpm", "question": "rated speed (rpm)", "unit": "rpm"},
        {"name": "tension_V", "question": "supply voltage (V)", "unit": "V"},
        {"name": "eficiencia", "question": "efficiency (0..1)", "unit": "1", "tipo": "num"},
    ],
    "demo_inputs": {"par_nm": 10.0, "rpm": 1500.0, "tension_V": 220.0, "eficiencia": 0.9},
    "demo_lookup": {"precio_cobre_usd_kg": 9.0, "proveedor": "casa eléctrica (demo)"},
    "formulas": {
        "potencia_motor": {"fn": calc_motor_power, "inputs": ["par_nm", "rpm"]},
        "corriente_motor": {"fn": calc_motor_current,
                            "inputs": ["potencia_W", "tension_V", "eficiencia"]},
    },
    "calcular": calculate_motor,
    "calc_inputs": ["par_nm", "rpm", "tension_V", "eficiencia"],
    "ranges": {
        "potencia_W": (1.0, 100000.0),
        "potencia_kW": (0.001, 100.0),
        "corriente_A": (0.1, 1000.0),
    },
    "dimensiones": {
        "potencia_W": "W",
        "potencia_kW": "kW",
        "corriente_A": "A",
    },
    "allowlist": {},
    "clave": "potencia_kW",
    "correccion": {"input": "in_rpm", "valor": 1750.0},
    "ejemplos": (
        'Example: "power from torque and speed" → '
        '{"status":"needs_compute","calc_request":{"formula_id":"potencia_motor",'
        '"inputs":[{"name":"par_nm","value":10,"unit":"N·m"},{"name":"rpm","value":1500,"unit":"rpm"}]}}\n'
        'Example: "motor current" → '
        '{"status":"needs_compute","calc_request":{"formula_id":"corriente_motor",'
        '"inputs":[{"name":"potencia_W","value":1570.8,"unit":"W"},'
        '{"name":"tension_V","value":220,"unit":"V"}]}}'
    ),
    "report": report_motor,
    "procurement": False,
    "tests": [
        ({"par_nm": 10, "rpm": 1500, "tension_V": 220, "eficiencia": 0.9},
         {"potencia_kW": 1.571, "corriente_A": 7.93}),
        ({"par_nm": 20, "rpm": 1750, "tension_V": 380, "eficiencia": 0.9},
         {"potencia_kW": 3.665, "corriente_A": 10.72}),
    ],
}


# ── Domain 3: motor winding (copper wire and bushing) ─────────────────────
RHO_CU = 0.0171   # Ω·mm²/m (cobre, ~20 °C)
DENS_CU = 0.00896  # kg por (mm² × m)
AWG = [
    (10, 5.26), (11, 4.17), (12, 3.31), (13, 2.62), (14, 2.08),
    (15, 1.65), (16, 1.31), (17, 1.04), (18, 0.823), (19, 0.653),
    (20, 0.518), (21, 0.410), (22, 0.326), (23, 0.258), (24, 0.205),
]
PV_LIMIT_BUSHING = 1.8  # MPa·m/s (bronce autolubricado, límite conservador)


def calc_seccion_cable(inputs):
    I = float(inputs["corriente_A"])
    J = float(inputs["densidad_corriente_A_mm2"])
    A = I / J
    d = math.sqrt(4.0 * A / math.pi)
    return [
        {"name": "seccion_cable_mm2", "value": round(A, 3), "unit": "mm2"},
        {"name": "diametro_cable_mm", "value": round(d, 3), "unit": "mm"},
    ]


def calc_resistencia_bobina(inputs):
    L = float(inputs["largo_alambre_m"])
    A = float(inputs["seccion_cable_mm2"])
    R = RHO_CU * L / A
    return [{"name": "resistencia_ohm", "value": round(R, 3), "unit": "ohm"}]


def calc_peso_cobre(inputs):
    A = float(inputs["seccion_cable_mm2"])
    L = float(inputs["largo_alambre_m"])
    m = A * L * DENS_CU
    return [{"name": "peso_cobre_kg", "value": round(m, 3), "unit": "kg"}]


def calc_buje_pv(inputs):
    d_mm = float(inputs["diametro_eje_mm"])
    n = float(inputs["velocidad_rpm"])
    W = float(inputs["carga_radial_N"])
    Lb = float(inputs["longitud_buje_mm"])
    P = W / (d_mm * Lb)                     # N/mm² = MPa
    V = math.pi * (d_mm / 1000.0) * n / 60.0  # m/s
    return [
        {"name": "presion_buje_MPa", "value": round(P, 3), "unit": "MPa"},
        {"name": "velocidad_superficial_m_s", "value": round(V, 3), "unit": "m/s"},
        {"name": "pv_MPa_m_s", "value": round(P * V, 3), "unit": "MPa·m/s"},
    ]


def calculate_bobinado(inputs):
    qs = calc_seccion_cable({"corriente_A": inputs["corriente_A"],
                             "densidad_corriente_A_mm2": inputs["densidad_corriente_A_mm2"]})
    A = next(q["value"] for q in qs if q["name"] == "seccion_cable_mm2")
    qs += calc_resistencia_bobina({"largo_alambre_m": inputs["largo_alambre_m"],
                                   "seccion_cable_mm2": A})
    qs += calc_peso_cobre({"seccion_cable_mm2": A, "largo_alambre_m": inputs["largo_alambre_m"]})
    qs += calc_buje_pv({
        "diametro_eje_mm": inputs["diametro_eje_mm"],
        "velocidad_rpm": inputs["velocidad_rpm"],
        "carga_radial_N": inputs["carga_radial_N"],
        "longitud_buje_mm": inputs["longitud_buje_mm"],
    })
    return qs


def report_bobinado(hcma):
    cur = {k: hcma.current(k) for k in ("seccion_cable_mm2", "diametro_cable_mm",
                                        "resistencia_ohm", "peso_cobre_kg", "pv_MPa_m_s")}
    if any(v is None for v in cur.values()):
        print("⚠️ canonical data is missing for the winding report.")
        return
    A = cur["seccion_cable_mm2"]["value"]
    d = cur["diametro_cable_mm"]["value"]
    R = cur["resistencia_ohm"]["value"]
    m = cur["peso_cobre_kg"]["value"]
    PV = cur["pv_MPa_m_s"]["value"]
    awg = None
    for a, area in AWG:
        if area >= A:
            awg = a
    outside_table = awg is None and A > AWG[0][1]
    print("=" * 60)
    print("📊 Motor winding:")
    if outside_table:
        print(f"   Wire cross-section: {A} mm² exceeds the AWG table (maximum AWG {AWG[0][0]} = "
              f"{AWG[0][1]} mm²) → use stranded wire / parallel conductors. Diameter ≈ {d} mm")
    else:
        if awg is None:
            awg = AWG[0][0]
        print(f"   Wire cross-section: {A} mm² (≈ AWG {awg}), diameter ≈ {d} mm")
    print(f"   Coil resistance: {R} Ω")
    print(f"   Copper weight: {m} kg")
    print(f"   Bushing: PV = {PV} MPa·m/s (self-lubricating bronze limit ≈ {PV_LIMIT_BUSHING})")
    if PV > PV_LIMIT_BUSHING:
        print("   ⚠️  PV exceeds the limit: increase bushing diameter/length or reduce load/speed.")
    print("\n⚠️  Does not cover insulation, slot fill factor, iron losses or thermal behavior. "
          "Review separately.\n")


DOMAIN_BOBINA = {
    "nombre": "motor winding (copper wire and bushing)",
    "legacy_names": ["bobinado de motor (alambre de cobre + buje)"],
    "inputs": [
        {"name": "corriente_A", "question": "phase current (A)", "unit": "A"},
        {"name": "densidad_corriente_A_mm2", "question": "current density (A/mm², typically 3–6)", "unit": "A/mm2"},
        {"name": "largo_alambre_m", "question": "total wire length (m)", "unit": "m"},
        {"name": "diametro_eje_mm", "question": "shaft diameter (mm)", "unit": "mm"},
        {"name": "velocidad_rpm", "question": "speed (rpm)", "unit": "rpm"},
        {"name": "carga_radial_N", "question": "radial load on the bushing (N)", "unit": "N"},
        {"name": "longitud_buje_mm", "question": "bushing length (mm)", "unit": "mm"},
    ],
    "demo_inputs": {
        "corriente_A": 7.93, "densidad_corriente_A_mm2": 4.0, "largo_alambre_m": 50.0,
        "diametro_eje_mm": 20.0, "velocidad_rpm": 1500.0,
        "carga_radial_N": 500.0, "longitud_buje_mm": 25.0,
    },
    "demo_lookup": {"precio_cobre_usd_kg": 9.0, "proveedor": "casa eléctrica (demo)"},
    "formulas": {
        "seccion_cable": {"fn": calc_seccion_cable,
                          "inputs": ["corriente_A", "densidad_corriente_A_mm2"]},
        "resistencia_bobina": {"fn": calc_resistencia_bobina,
                               "inputs": ["largo_alambre_m", "seccion_cable_mm2"]},
        "peso_cobre": {"fn": calc_peso_cobre,
                       "inputs": ["seccion_cable_mm2", "largo_alambre_m"]},
        "buje_pv": {"fn": calc_buje_pv,
                    "inputs": ["diametro_eje_mm", "velocidad_rpm",
                               "carga_radial_N", "longitud_buje_mm"]},
    },
    "calcular": calculate_bobinado,
    "calc_inputs": ["corriente_A", "densidad_corriente_A_mm2", "largo_alambre_m",
                    "diametro_eje_mm", "velocidad_rpm", "carga_radial_N", "longitud_buje_mm"],
    "ranges": {
        "seccion_cable_mm2": (0.05, 50.0),
        "diametro_cable_mm": (0.1, 10.0),
        "resistencia_ohm": (0.01, 100.0),
        "peso_cobre_kg": (0.001, 100.0),
        "presion_buje_MPa": (0.01, 50.0),
        "velocidad_superficial_m_s": (0.01, 50.0),
        "pv_MPa_m_s": (0.01, 50.0),
    },
    "dimensiones": {
        "seccion_cable_mm2": "mm**2",
        "diametro_cable_mm": "mm",
        "resistencia_ohm": "ohm",
        "peso_cobre_kg": "kg",
        "presion_buje_MPa": "MPa",
        "velocidad_superficial_m_s": "m/s",
        "pv_MPa_m_s": "MPa*m/s",
    },
    "allowlist": {"seccion_cable_mm2": {"mm**2", "cm**2", "m**2"}},
    "clave": "seccion_cable_mm2",
    "correccion": {"input": "in_densidad_corriente_A_mm2", "valor": 5.0},
    "ejemplos": (
        'Example: "wire cross-section from current and current density" → '
        '{"status":"needs_compute","calc_request":{"formula_id":"seccion_cable",'
        '"inputs":[{"name":"corriente_A","value":7.93,"unit":"A"},'
        '{"name":"densidad_corriente_A_mm2","value":4,"unit":"A/mm2"}]}}\n'
        'Example: "check the bushing" → '
        '{"status":"needs_compute","calc_request":{"formula_id":"buje_pv","inputs":[...]}}'
    ),
    "report": report_bobinado,
    "procurement": False,
    "tests": [
        ({"corriente_A": 7.93, "densidad_corriente_A_mm2": 4.0, "largo_alambre_m": 50.0,
          "diametro_eje_mm": 20.0, "velocidad_rpm": 1500.0,
          "carga_radial_N": 500.0, "longitud_buje_mm": 25.0},
         {"seccion_cable_mm2": 1.982, "resistencia_ohm": 0.431, "peso_cobre_kg": 0.888,
          "pv_MPa_m_s": 1.571}),
        ({"corriente_A": 15.0, "densidad_corriente_A_mm2": 5.0, "largo_alambre_m": 30.0,
          "diametro_eje_mm": 25.0, "velocidad_rpm": 3000.0,
          "carga_radial_N": 800.0, "longitud_buje_mm": 30.0},
         {"seccion_cable_mm2": 3.0, "resistencia_ohm": 0.171, "peso_cobre_kg": 0.806,
          "pv_MPa_m_s": 4.189}),
    ],
}


