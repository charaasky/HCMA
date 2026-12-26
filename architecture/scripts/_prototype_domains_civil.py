# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Prototype v3 declarative civil/electrical domains (room masonry, electrical network, DOMAINS)."""
import math

from _prototype_domains_mech import DOMAIN_BARRA, DOMAIN_BOBINA, DOMAIN_MOTOR
from _prototype_retrieval import generic_report

# ── Domain 4: room (rectangular floor plan and masonry quantities) ────────
# Preliminary design constants (15 cm common brick masonry, Argentina).
# These are quantity estimates, not structural calculations.
LADRILLOS_M2 = 60.0          # unid/m² de muro (ladrillo común 15 cm, con mezcla)
CEMENTO_M2_BOLSAS = 0.35     # bolsas de 50 kg por m² de muro (mortero 1:3, aprox.)
ARENA_M2_M3 = 0.02           # m³ de arena por m² de muro
ENCADENADO_REFUERZOS = 4     # barras longitudinales por encadenado (2 inferiores + 2 superiores)
HIERRO_PESOS = {8: 0.395, 10: 0.617, 12: 0.888}  # kg/m (Ø8/Ø10/Ø12, IRAM-IAS U 500-528)
# Tie-beam reinforcement diameter by seismic zone (INPRES-CIRSOC 103).
# Ask the user for `zona_sismica`; do not assume it.
ZONA_SISMICA_DIAMETRO = {"baja": 8, "media": 8, "moderada": 8, "alta": 10}
DIAMETRO_FALLBACK = 10  # solo si la zona declarada no se reconoce (lado conservador)


def calc_room(inputs):
    a = float(inputs["ancho_m"])
    l = float(inputs["largo_m"])
    h = float(inputs["alto_m"])
    e_cm = float(inputs["espesor_muro_cm"])
    ap = float(inputs["ancho_puerta_m"])
    hp = float(inputs["alto_puerta_m"])
    zona = str(inputs.get("zona_sismica", "")).strip().lower()
    zona = {"low": "baja", "medium": "media", "moderate": "moderada", "high": "alta"}.get(zona, zona)
    diametro = ZONA_SISMICA_DIAMETRO.get(zona, DIAMETRO_FALLBACK)
    surface = a * l
    perimetro = 2.0 * (a + l)
    area_puerta = ap * hp
    area_muros = perimetro * h - area_puerta
    volumen = area_muros * (e_cm / 100.0)
    ladrillos = float(math.ceil(area_muros * LADRILLOS_M2))
    cemento = round(area_muros * CEMENTO_M2_BOLSAS, 2)
    arena = round(area_muros * ARENA_M2_M3, 3)
    ml_enc = 2.0 * perimetro
    hierro = round(ml_enc * ENCADENADO_REFUERZOS * HIERRO_PESOS[diametro], 1)
    revoque = 2.0 * area_muros
    return [
        {"name": "superficie_m2", "value": round(surface, 2), "unit": "m2"},
        {"name": "perimetro_m", "value": round(perimetro, 2), "unit": "m"},
        {"name": "area_puerta_m2", "value": round(area_puerta, 2), "unit": "m2"},
        {"name": "area_muros_m2", "value": round(area_muros, 2), "unit": "m2"},
        {"name": "volumen_muros_m3", "value": round(volumen, 3), "unit": "m3"},
        {"name": "cantidad_ladrillos", "value": ladrillos, "unit": "unidad"},
        {"name": "cemento_muro_bolsas", "value": cemento, "unit": "bolsa"},
        {"name": "arena_muro_m3", "value": arena, "unit": "m3"},
        {"name": "ml_encadenado_m", "value": round(ml_enc, 2), "unit": "m"},
        {"name": "diametro_hierro_mm", "value": float(diametro), "unit": "mm"},
        {"name": "hierro_encadenado_kg", "value": hierro, "unit": "kg"},
        {"name": "revoque_m2", "value": round(revoque, 2), "unit": "m2"},
        {"name": "contrapiso_m2", "value": round(surface, 2), "unit": "m2"},
        {"name": "piso_m2", "value": round(surface, 2), "unit": "m2"},
    ]


# Reference prices vary with market, date and location. The report writes them as
# unverified in HCMA: they are not canonical and need supplier validation.
PRECIOS_HABITACION = [
    ("ladrillo_comun", "unidad", 0.12, "corralón de materiales (demo)"),
    ("cemento_50kg", "bolsa", 10.0, "corralón de materiales (demo)"),
    ("arena", "m3", 25.0, "corralón de materiales (demo)"),
    ("hierro", "kg", 1.5, "acero (demo)"),
    ("puerta_madera_0.8x2.0", "unidad", 120.0, "maderera (demo)"),
    ("ceramica_piso", "m2", 12.0, "corralón (demo)"),
    ("revoque_materiales", "m2", 4.0, "corralón (demo)"),
]


def room_schema(inputs, Q):
    a, l, h = inputs["ancho_m"], inputs["largo_m"], inputs["alto_m"]
    return (
        f"Floor plan {a:.2f} m x {l:.2f} m, clear height {h:.2f} m\n"
        f"      +{'-' * 24}+\n"
        "      |                        |\n"
        f"      |   area {Q['superficie_m2']:.2f} m2   |\n"
        "      |                        |\n"
        f"      +--[door {Q['area_puerta_m2']:.2f} m2]--+"
    )


def room_materials(inputs, Q):
    return [
        ("ladrillo_comun", Q["cantidad_ladrillos"], "unidad"),
        ("cemento_50kg", Q["cemento_muro_bolsas"], "bolsa"),
        ("arena", Q["arena_muro_m3"], "m3"),
        ("hierro", Q["hierro_encadenado_kg"], "kg"),
        ("puerta_madera_0.8x2.0", 1.0, "unidad"),
        ("ceramica_piso", Q["piso_m2"], "m2"),
        ("revoque_materiales", Q["revoque_m2"], "m2"),
    ]


def room_notes(inputs, Q):
    z = inputs["zona_sismica"]
    d = int(Q["diametro_hierro_mm"])
    return [f"Declared seismic zone: {z} -> tie-beam reinforcement: Ø{d}"]


DOMAIN_HABITACION = {
    "nombre": "room (floor plan, masonry and budget)",
    "legacy_names": ["habitación (planta + mampostería + presupuesto)"],
    "inputs": [
        {"name": "ancho_m", "question": "interior room width (m)", "unit": "m"},
        {"name": "largo_m", "question": "interior room length (m)", "unit": "m"},
        {"name": "alto_m", "question": "clear height (m)", "unit": "m"},
        {"name": "espesor_muro_cm", "question": "wall thickness (cm)", "unit": "cm"},
        {"name": "ancho_puerta_m", "question": "door width (m)", "unit": "m"},
        {"name": "alto_puerta_m", "question": "door height (m)", "unit": "m"},
        {"name": "zona_sismica", "question": "seismic zone (low/moderate/high)", "unit": "1", "tipo": "str"},
        {"name": "tipo_muro", "question": "wall type", "unit": "1", "tipo": "str"},
        {"name": "tipo_techo", "question": "roof type", "unit": "1", "tipo": "str"},
        {"name": "tipo_piso", "question": "floor type", "unit": "1", "tipo": "str"},
    ],
    "demo_inputs": {
        "ancho_m": 4.0, "largo_m": 4.0, "alto_m": 2.6, "espesor_muro_cm": 15.0,
        "ancho_puerta_m": 0.80, "alto_puerta_m": 2.0, "zona_sismica": "baja",
        "tipo_muro": "ladrillo_comun", "tipo_techo": "losa", "tipo_piso": "ceramica",
    },
    "demo_lookup": {"precio_ladrillo_usd": 0.12, "proveedor": "corralón (demo)"},
    "formulas": {"habitacion": {"fn": calc_room,
                                 "inputs": ["ancho_m", "largo_m", "alto_m", "espesor_muro_cm",
                                            "ancho_puerta_m", "alto_puerta_m", "zona_sismica"]}},
    "calcular": calc_room,
    "calc_inputs": ["ancho_m", "largo_m", "alto_m", "espesor_muro_cm",
                    "ancho_puerta_m", "alto_puerta_m", "zona_sismica"],
    # Documentación AUDITABLE de lo que se presupone como constante (no se pregunta).
    # Regla (INVARIANTES_DOMINIO.md): solo van acá valores UNIVERSALES (independientes
    # del caso); todo lo que dependa del caso (zona, dimensiones, ubicación, precios)
    # DEBE ser `input`. Cada entrada lleva `fuente` y `porque_no_input`.
    "constantes": [
        {"name": "LADRILLOS_M2", "valor": 60.0, "unit": "unidad/m2",
         "fuente": "cómputo estándar muro ladrillo común 15 cm (Argentina)",
         "porque_no_input": "ratio universal del tipo de muro, no del caso"},
        {"name": "CEMENTO_M2_BOLSAS", "valor": 0.35, "unit": "bolsa/m2",
         "fuente": "dosificación mortero 1:3 (aprox.)",
         "porque_no_input": "ratio universal del tipo de muro, no del caso"},
        {"name": "ARENA_M2_M3", "valor": 0.02, "unit": "m3/m2",
         "fuente": "dosificación mortero 1:3 (aprox.)",
         "porque_no_input": "ratio universal del tipo de muro, no del caso"},
        {"name": "ENCADENADO_REFUERZOS", "valor": 4, "unit": "barras",
         "fuente": "práctica estándar encadenado H°A° (2 inf. + 2 sup.)",
         "porque_no_input": "configuración estándar del encadenado"},
        {"name": "HIERRO_PESOS", "valor": {8: 0.395, 10: 0.617, 12: 0.888}, "unit": "kg/m",
         "fuente": "IRAM-IAS U 500-528 (peso nominal de barras)",
         "porque_no_input": "tabla normativa universal (no depende del caso)"},
        {"name": "ZONA_SISMICA_DIAMETRO", "valor": {"baja": 8, "media": 8, "moderada": 8, "alta": 10},
         "unit": "zona->Ømm",
         "fuente": "INPRES-CIRSOC 103 (armadura mínima de encadenado según zona sísmica)",
         "porque_no_input": "tabla normativa universal; lo que se pregunta es la zona (input)"},
    ],
    "ranges": {
        "superficie_m2": (1.0, 1000.0),
        "perimetro_m": (1.0, 200.0),
        "area_puerta_m2": (0.5, 20.0),
        "area_muros_m2": (1.0, 1000.0),
        "volumen_muros_m3": (0.1, 500.0),
        "cantidad_ladrillos": (1.0, 200000.0),
        "cemento_muro_bolsas": (0.0, 10000.0),
        "arena_muro_m3": (0.0, 500.0),
        "ml_encadenado_m": (1.0, 1000.0),
        "diametro_hierro_mm": (6.0, 25.0),
        "hierro_encadenado_kg": (1.0, 100000.0),
        "revoque_m2": (1.0, 2000.0),
        "contrapiso_m2": (1.0, 1000.0),
        "piso_m2": (1.0, 1000.0),
    },
    "dimensiones": {
        "superficie_m2": "m2",
        "perimetro_m": "m",
        "area_puerta_m2": "m2",
        "area_muros_m2": "m2",
        "volumen_muros_m3": "m3",
        "cantidad_ladrillos": "unidad",
        "cemento_muro_bolsas": "bolsa",
        "arena_muro_m3": "m3",
        "ml_encadenado_m": "m",
        "diametro_hierro_mm": "mm",
        "hierro_encadenado_kg": "kg",
        "revoque_m2": "m2",
        "contrapiso_m2": "m2",
        "piso_m2": "m2",
    },
    "allowlist": {},
    "clave": "area_muros_m2",
    "correccion": {"input": "in_alto_m", "valor": 3.0},
    "ejemplos": (
        'Example: "calculate materials for a 4x4 m room with a standard door" → '
        '{"status":"needs_compute","calc_request":{"formula_id":"habitacion",'
        '"inputs":[{"name":"ancho_m","value":4,"unit":"m"},'
        '{"name":"largo_m","value":4,"unit":"m"},'
        '{"name":"alto_m","value":2.6,"unit":"m"},'
        '{"name":"espesor_muro_cm","value":15,"unit":"cm"},'
        '{"name":"ancho_puerta_m","value":0.8,"unit":"m"},'
        '{"name":"alto_puerta_m","value":2.0,"unit":"m"},'
        '{"name":"zona_sismica","value":"baja","unit":"1"}]}}'
    ),
    "entregable": {
        "titulo": "4x4 room — floor plan, masonry quantities and budget",
        "etiquetas": {
            "superficie_m2": "floor area",
            "area_muros_m2": "walls (excluding opening)",
            "volumen_muros_m3": "wall volume",
            "cantidad_ladrillos": "bricks",
            "cemento_muro_bolsas": "cement (50 kg)",
            "arena_muro_m3": "sand",
            "ml_encadenado_m": "tie beam (linear m)",
            "diametro_hierro_mm": "reinforcement diameter",
            "hierro_encadenado_kg": "tie-beam reinforcement",
            "revoque_m2": "plaster (both sides)",
            "contrapiso_m2": "subfloor",
            "piso_m2": "floor",
        },
        "esquema": room_schema,
        "materiales": room_materials,
        "precios": PRECIOS_HABITACION,
        "exclusiones": [
            "Preliminary quantities (masonry, floor and door), not construction-ready plans without professional review.",
            "Excludes structural slab or roof (reinforcement, thickness and shoring), foundations, electrical and plumbing systems, windows, labor and taxes.",
            "Excludes Ø6 tie-beam stirrups.",
            "Reference prices are time-sensitive; validate with the supplier.",
        ],
        "notas": room_notes,
    },
    "requerimientos": [
        {"id": "RE-01", "texto": "Room dimensions declared and floor area calculated",
         "satisface_con": [
            {"tipo": "input", "name": "ancho_m"},
            {"tipo": "input", "name": "largo_m"},
            {"tipo": "input", "name": "alto_m"},
            {"tipo": "salida", "name": "superficie_m2"},
            {"tipo": "salida", "name": "perimetro_m"},
        ]},
        {"id": "RE-02", "texto": "Masonry quantities (walls, bricks and mortar)",
         "satisface_con": [
            {"tipo": "salida", "name": "area_muros_m2"},
            {"tipo": "salida", "name": "volumen_muros_m3"},
            {"tipo": "salida", "name": "cantidad_ladrillos"},
            {"tipo": "material", "item": "ladrillo_comun"},
            {"tipo": "material", "item": "cemento_50kg"},
        ]},
        {"id": "RE-03", "texto": "Tie beam based on the declared seismic zone (not assumed)",
         "satisface_con": [
            {"tipo": "input", "name": "zona_sismica"},
            {"tipo": "salida", "name": "diametro_hierro_mm"},
            {"tipo": "salida", "name": "hierro_encadenado_kg"},
            {"tipo": "material", "item": "hierro"},
        ]},
        {"id": "RE-04", "texto": "Floor plan included",
         "satisface_con": [
            {"tipo": "esquema", "regex": "Floor plan"},
        ]},
        {"id": "RE-05", "texto": "Bill of materials and budget present",
         "satisface_con": [
            {"tipo": "seccion", "name": "materiales"},
            {"tipo": "seccion", "name": "presupuesto"},
        ]},
    ],
    "procurement": False,
    "tests": [
        ({"ancho_m": 4, "largo_m": 4, "alto_m": 2.6, "espesor_muro_cm": 15,
          "ancho_puerta_m": 0.8, "alto_puerta_m": 2.0, "zona_sismica": "baja"},
         {"superficie_m2": 16.0, "area_muros_m2": 40.0, "volumen_muros_m3": 6.0,
          "cantidad_ladrillos": 2400.0, "diametro_hierro_mm": 8.0, "hierro_encadenado_kg": 50.6}),
        ({"ancho_m": 3, "largo_m": 5, "alto_m": 2.4, "espesor_muro_cm": 20,
          "ancho_puerta_m": 0.9, "alto_puerta_m": 2.1, "zona_sismica": "alta"},
         {"superficie_m2": 15.0, "area_muros_m2": 36.51, "cantidad_ladrillos": 2191.0,
          "diametro_hierro_mm": 10.0, "hierro_encadenado_kg": 79.0}),
    ],
}


# ── Domain 5: electrical installation (motor, lighting, outlet, grounding) ──
# Universal tables and constants (AEA 90364, Argentina), independent of the case.
CABLE_CAPACITY_A = {1.5: 15.0, 2.5: 21.0, 4.0: 28.0, 6.0: 36.0, 10.0: 50.0}  # A, Cu PVC, 2 cargados en caño
SECCIONES_CABLE = [1.5, 2.5, 4.0, 6.0, 10.0]
TERMICAS_A = [6, 10, 16, 20, 25, 32, 40, 50]
RHO_CU_OHM_MM2_M = 0.022     # Ω·mm²/m (cobre ~70 °C, para caída de tensión)
CAIDA_ADMISIBLE_PCT = 3.0    # % caída admisible en circuito terminal
SECCION_MIN_ILUMINACION = 1.5
SECCION_MIN_TOMA = 2.5
SECCION_MIN_MOTOR = 2.5
DIFERENCIAL_MA = 30
JABALINA_MM2 = 16.0          # conductor tablero→jabalina (mínimo AEA 90364)


def _section_by_capability(I):
    for s in SECCIONES_CABLE:
        if CABLE_CAPACITY_A[s] >= I:
            return s
    return SECCIONES_CABLE[-1]


def _section_by_failure(I, L, cosphi, V, fase):
    dv = CAIDA_ADMISIBLE_PCT / 100.0 * V
    k = 2.0 if fase in ("monofasica", "monofásica", "single-phase", "single phase", "single_phase") else math.sqrt(3.0)
    s = k * RHO_CU_OHM_MM2_M * L * I * cosphi / dv
    for sec in SECCIONES_CABLE:
        if sec >= s:
            return sec
    return SECCIONES_CABLE[-1]


def _termica_minima(corriente, margen=1.0):
    for t in TERMICAS_A:
        if t >= corriente * margen:
            return float(t)
    return float(TERMICAS_A[-1])


# Mounting heights (AEA 90364 / standard practice): universal constants.
PANEL_HEIGHT_M = 1.5
KEY_HEIGHT_M = 1.2
OUTLET_HEIGHT_M = 0.3
MOTOR_HEIGHT_M = 0.5


def _manh(p0, p1):
    return abs(p1[0] - p0[0]) + abs(p1[1] - p0[1])


def derive_lengths(inputs):
    """Derive cable lengths from the physical layout rather than a generic input. Assume the door on the south wall, switch and panel beside it, lamp at ceiling center, outlet centered on the north wall, and motor by the panel. The ceiling route is ascent plus Manhattan distance plus descent."""
    L, A, H = float(inputs["largo_m"]), float(inputs["ancho_m"]), float(inputs["alto_m"])
    tablero = (1.0, 0.0)      # pared Sur, junto a la puerta
    tecla = (2.2, 0.0)        # pared Sur, junto a la puerta
    lampara = (L / 2.0, A / 2.0)
    toma = (L / 2.0, A)       # pared Norte (opuesta a la puerta)
    motor = (1.0, 0.0)        # junto al tablero

    def tramo(p0, h0, p1, h1):
        return (H - h0) + _manh(p0, p1) + (H - h1)

    return {
        "longitud_circ_iluminacion_m": round(tramo(tablero, PANEL_HEIGHT_M, tecla, KEY_HEIGHT_M)
                                              + tramo(tecla, KEY_HEIGHT_M, lampara, H), 2),
        "longitud_circ_toma_m": round(tramo(tablero, PANEL_HEIGHT_M, toma, OUTLET_HEIGHT_M), 2),
        "longitud_circ_motor_m": round(tramo(tablero, PANEL_HEIGHT_M, motor, MOTOR_HEIGHT_M), 2),
    }


def calculate_electrical_network(inputs):
    V = float(inputs["tension_V"])
    fase = str(inputs.get("fase", "monofasica")).lower()
    cosphi = float(inputs["cos_phi"])
    eta = float(inputs["eficiencia_motor"])
    P_motor = float(inputs["potencia_motor_W"])
    P_luz = float(inputs["potencia_lampara_W"])
    P_toma = float(inputs["potencia_toma_W"])
    longs = derive_lengths(inputs)
    L_ilum = longs["longitud_circ_iluminacion_m"]
    L_toma = longs["longitud_circ_toma_m"]
    L_motor = longs["longitud_circ_motor_m"]

    if fase in ("trifasica", "trifásica", "three-phase", "three phase", "three_phase"):
        I_motor = P_motor / (math.sqrt(3.0) * V * cosphi * eta)
    else:
        I_motor = P_motor / (V * cosphi * eta)
    I_luz = P_luz / V
    I_toma = P_toma / V

    s_ilum = max(SECCION_MIN_ILUMINACION, _section_by_capability(I_luz),
                 _section_by_failure(I_luz, L_ilum, 1.0, V, fase))
    s_toma = max(SECCION_MIN_TOMA, _section_by_capability(I_toma),
                 _section_by_failure(I_toma, L_toma, 1.0, V, fase))
    s_motor = max(SECCION_MIN_MOTOR, _section_by_capability(I_motor),
                  _section_by_failure(I_motor, L_motor, cosphi, V, fase))

    k = 2.0 if fase in ("monofasica", "monofásica", "single-phase", "single phase", "single_phase") else math.sqrt(3.0)
    dv_motor = k * RHO_CU_OHM_MM2_M * L_motor * I_motor * cosphi / s_motor

    t_ilum = 10.0   # protege el conductor de 1.5 mm² (estándar)
    t_toma = 16.0   # protege el conductor de 2.5 mm² (estándar)
    t_motor = _termica_minima(I_motor, 1.25)  # margen por arranque, curva C

    s_pe = max(2.5, s_motor)          # PE acompaña al circuito más exigente (mín. 2.5 mm²)
    d_canio = 20.0 if max(s_ilum, s_toma, s_motor) <= 2.5 else 25.0

    return [
        {"name": "corriente_motor_A", "value": round(I_motor, 2), "unit": "A"},
        {"name": "corriente_lampara_A", "value": round(I_luz, 2), "unit": "A"},
        {"name": "corriente_toma_A", "value": round(I_toma, 2), "unit": "A"},
        {"name": "seccion_iluminacion_mm2", "value": s_ilum, "unit": "mm2"},
        {"name": "seccion_toma_mm2", "value": s_toma, "unit": "mm2"},
        {"name": "seccion_motor_mm2", "value": s_motor, "unit": "mm2"},
        {"name": "termica_iluminacion_A", "value": t_ilum, "unit": "A"},
        {"name": "termica_toma_A", "value": t_toma, "unit": "A"},
        {"name": "termica_motor_A", "value": t_motor, "unit": "A"},
        {"name": "caida_tension_motor_V", "value": round(dv_motor, 2), "unit": "V"},
        {"name": "seccion_pe_mm2", "value": s_pe, "unit": "mm2"},
        {"name": "seccion_jabalina_mm2", "value": JABALINA_MM2, "unit": "mm2"},
        {"name": "diametro_canio_mm", "value": d_canio, "unit": "mm"},
        {"name": "longitud_circ_iluminacion_m", "value": L_ilum, "unit": "m"},
        {"name": "longitud_circ_toma_m", "value": L_toma, "unit": "m"},
        {"name": "longitud_circ_motor_m", "value": L_motor, "unit": "m"},
    ]


# ARS reference prices from web search (time-sensitive, not demo values). Sources:
# obramaestra.com / propdata.com.ar (2026). Entries marked "estimado" are estimates;
# all remain unverified in HCMA.
ELECTRICAL_NETWORK_PRICES = [
    ("cable_1.5_mm2", "m", 1200.0, "obramaestra.com (2026, ARS, estimado)"),
    ("cable_2.5_mm2", "m", 1800.0, "obramaestra.com (2026, ARS)"),
    ("cable_pe_2.5_mm2", "m", 1800.0, "obramaestra.com (2026, ARS)"),
    ("cable_16_mm2", "m", 8500.0, "obramaestra.com (2026, ARS, estimado)"),
    ("termica_10A", "unidad", 7000.0, "propdata.com.ar (2026, ARS, estimado)"),
    ("termica_16A", "unidad", 7500.0, "propdata.com.ar (2026, ARS)"),
    ("termica_16A_curvaC", "unidad", 9000.0, "propdata.com.ar (2026, ARS, estimado)"),
    ("diferencial_30mA", "unidad", 18000.0, "propdata.com.ar (2026, ARS)"),
    ("canio_corrugado_20mm_tramo3m", "tramo", 8500.0, "propdata.com.ar (2026, ARS)"),
    ("caja_paso", "unidad", 2500.0, "propdata.com.ar (2026, ARS, estimado)"),
    ("tecla_punto", "unidad", 3500.0, "propdata.com.ar (2026, ARS, estimado)"),
    ("tomacorriente_10A", "unidad", 1730.0, "propdata.com.ar (2026, ARS)"),
    ("portalamparas", "unidad", 2500.0, "propdata.com.ar (2026, ARS, estimado)"),
    ("jabalina_bornes", "unidad", 12000.0, "propdata.com.ar (2026, ARS, estimado)"),
    ("lampara_led_100w", "unidad", 8000.0, "propdata.com.ar (2026, ARS, estimado)"),
]


def electrical_network_quantities(L_ilum, L_toma, L_motor):
    """Estimate material quantities from circuit lengths derived from the layout: phase and neutral per circuit, protective earth alongside, three meters from panel to earth rod, and conduit in three-meter sections."""
    return {
        "cable_1.5_mm2": round(2.0 * L_ilum, 1),                        # fase + neutro (iluminación)
        "cable_2.5_mm2": round(2.0 * L_toma + 2.0 * L_motor, 1),        # fase+neutro (toma y motor)
        "cable_pe_2.5_mm2": round(L_ilum + L_toma + L_motor, 1),        # PE acompaña a los circuitos
        "cable_16_mm2": 3.0,                                             # tablero → jabalina
        "termica_10A": 1.0,
        "termica_16A": 1.0,
        "termica_16A_curvaC": 1.0,
        "diferencial_30mA": 1.0,
        "canio_corrugado_20mm_tramo3m": round((L_ilum + L_toma + L_motor) / 3.0, 0),
        "caja_paso": 4.0,
        "tecla_punto": 1.0,
        "tomacorriente_10A": 1.0,
        "portalamparas": 1.0,
        "jabalina_bornes": 1.0,
        "lampara_led_100w": 1.0,
    }


def electrical_network_schema(inputs, Q):
    L, A = inputs["largo_m"], inputs["ancho_m"]
    planta = (
        "   FLOOR PLAN (physical layout):\n"
        f"   +{'-' * 28}+\n"
        "   |          [O] outlet      |   <- wall opposite the door\n"
        "   |                          |\n"
        f"   |          (L) lamp        |   {A:.1f} m\n"
        "   |          center          |\n"
        "   |                          |\n"
        "   | [panel][T switch] [=]    |   <- door wall\n"
        f"   +{'-' * 28}+\n"
        f"            {L:.1f} m\n"
        "   T = switch by the door · O = outlet · L = lamp · = = door"
    )
    unifilar = (
        "   SINGLE-LINE DIAGRAM:\n"
        "   PANEL\n"
        f"    +-- RCD {DIFERENCIAL_MA} mA (class AC)\n"
        f"   |   +-- TM {Q['termica_iluminacion_A']:.0f} A -- lighting (LED + switch) --- {Q['seccion_iluminacion_mm2']} mm2\n"
        f"   |   +-- TM {Q['termica_toma_A']:.0f} A -- outlet ----------------------------- {Q['seccion_toma_mm2']} mm2\n"
        f"   |   +-- TM {Q['termica_motor_A']:.0f} A C -- motor --------------------------- {Q['seccion_motor_mm2']} mm2\n"
        f"   +-- PE {Q['seccion_pe_mm2']} mm2 (green-yellow) -- all circuits\n"
        f"        +-- Ground rod ({Q['seccion_jabalina_mm2']:.0f} mm2, R <= 40 ohm)"
    )
    return planta + "\n\n" + unifilar


def electrical_network_materials(inputs, Q):
    cant = electrical_network_quantities(Q["longitud_circ_iluminacion_m"],
                                    Q["longitud_circ_toma_m"],
                                    Q["longitud_circ_motor_m"])
    units = {p[0]: p[1] for p in ELECTRICAL_NETWORK_PRICES}
    return [(item, cant[item], units[item]) for item in cant]


def electrical_network_notes(inputs, Q):
    pct = Q["caida_tension_motor_V"] / inputs["tension_V"] * 100.0
    kind = str(inputs["tipo_instalacion"]).lower()
    cano = ("corrugated PVC conduit (concealed)" if kind in ("embutida", "embutido", "embutidas", "concealed")
            else "rigid PVC conduit (surface-mounted)")
    return [
        f"Voltage drop (motor): {Q['caida_tension_motor_V']} V ({pct:.2f} %) <= {CAIDA_ADMISIBLE_PCT} %",
        f"Conduit {kind}: {cano}, Ø{Q['diametro_canio_mm']:.0f} mm",
    ]


DOMAIN_NETWORK = {
    "nombre": "electrical installation (motor, lighting, outlet and grounding)",
    "legacy_names": ["instalación eléctrica (motor + iluminación + toma + p.a.t.)"],
    "inputs": [
        {"name": "potencia_motor_W", "question": "motor power (W)", "unit": "W"},
        {"name": "tension_V", "question": "rated voltage (V)", "unit": "V"},
        {"name": "fase", "question": "supply (single-phase/three-phase)", "unit": "1", "tipo": "str"},
        {"name": "cos_phi", "question": "motor power factor (0..1)", "unit": "1", "tipo": "num"},
        {"name": "eficiencia_motor", "question": "motor efficiency (0..1)", "unit": "1", "tipo": "num"},
        {"name": "potencia_lampara_W", "question": "LED lamp power (W)", "unit": "W"},
        {"name": "potencia_toma_W", "question": "expected outlet power (W)", "unit": "W"},
        {"name": "largo_m", "question": "room length (m)", "unit": "m"},
        {"name": "ancho_m", "question": "room width (m)", "unit": "m"},
        {"name": "alto_m", "question": "ceiling height (m)", "unit": "m"},
        {"name": "tipo_instalacion", "question": "concealed or surface-mounted installation", "unit": "1", "tipo": "str"},
    ],
    "demo_inputs": {
        "potencia_motor_W": 1500.0, "tension_V": 220.0, "fase": "monofasica",
        "cos_phi": 0.8, "eficiencia_motor": 0.9,
        "potencia_lampara_W": 100.0, "potencia_toma_W": 2200.0,
        "largo_m": 4.0, "ancho_m": 4.0, "alto_m": 2.6,
        "tipo_instalacion": "embutida",
    },
    "demo_lookup": {},
    "formulas": {"red_electrica": {"fn": calculate_electrical_network,
                                    "inputs": ["potencia_motor_W", "tension_V", "fase",
                                               "cos_phi", "eficiencia_motor",
                                               "potencia_lampara_W", "potencia_toma_W",
                                               "largo_m", "ancho_m", "alto_m"]}},
    "calcular": calculate_electrical_network,
    "calc_inputs": ["potencia_motor_W", "tension_V", "fase", "cos_phi", "eficiencia_motor",
                    "potencia_lampara_W", "potencia_toma_W", "largo_m", "ancho_m", "alto_m"],
    "constantes": [
        {"name": "CAPACIDAD_CABLE_A", "valor": {1.5: 15.0, 2.5: 21.0, 4.0: 28.0, 6.0: 36.0, 10.0: 50.0},
         "unit": "A", "fuente": "AEA 90364 (capacidad de corriente, Cu PVC, 2 cargados en caño)",
         "porque_no_input": "tabla normativa universal"},
        {"name": "RHO_CU_OHM_MM2_M", "valor": 0.022, "unit": "ohm*mm2/m",
         "fuente": "resistividad del cobre a ~70 °C (para caída de tensión)",
         "porque_no_input": "constante física del material"},
        {"name": "CAIDA_ADMISIBLE_PCT", "valor": 3.0, "unit": "%",
         "fuente": "AEA 90364 (caída admisible en circuito terminal)",
         "porque_no_input": "límite normativo universal"},
        {"name": "SECCION_MIN_*", "valor": "ilum 1.5 / toma 2.5 / motor 2.5", "unit": "mm2",
         "fuente": "AEA 90364 (secciones mínimas por tipo de circuito)",
         "porque_no_input": "mínimos normativos universales"},
        {"name": "DIFERENCIAL_MA", "valor": 30, "unit": "mA",
         "fuente": "AEA 90364 (protección diferencial para personas)",
         "porque_no_input": "valor normativo universal"},
        {"name": "JABALINA_MM2", "valor": 16.0, "unit": "mm2",
         "fuente": "AEA 90364 (conductor tablero→jabalina, mínimo)",
         "porque_no_input": "mínimo normativo universal"},
    ],
    "ranges": {
        "corriente_motor_A": (0.1, 100.0),
        "corriente_lampara_A": (0.01, 50.0),
        "corriente_toma_A": (0.1, 100.0),
        "seccion_iluminacion_mm2": (1.0, 16.0),
        "seccion_toma_mm2": (1.0, 16.0),
        "seccion_motor_mm2": (1.0, 16.0),
        "termica_iluminacion_A": (6.0, 63.0),
        "termica_toma_A": (6.0, 63.0),
        "termica_motor_A": (6.0, 63.0),
        "caida_tension_motor_V": (0.0, 50.0),
        "seccion_pe_mm2": (1.5, 25.0),
        "seccion_jabalina_mm2": (6.0, 50.0),
        "diametro_canio_mm": (16.0, 40.0),
        "longitud_circ_iluminacion_m": (0.5, 100.0),
        "longitud_circ_toma_m": (0.5, 100.0),
        "longitud_circ_motor_m": (0.5, 100.0),
    },
    "dimensiones": {
        "corriente_motor_A": "A",
        "corriente_lampara_A": "A",
        "corriente_toma_A": "A",
        "seccion_iluminacion_mm2": "mm2",
        "seccion_toma_mm2": "mm2",
        "seccion_motor_mm2": "mm2",
        "termica_iluminacion_A": "A",
        "termica_toma_A": "A",
        "termica_motor_A": "A",
        "caida_tension_motor_V": "V",
        "seccion_pe_mm2": "mm2",
        "seccion_jabalina_mm2": "mm2",
        "diametro_canio_mm": "mm",
        "longitud_circ_iluminacion_m": "m",
        "longitud_circ_toma_m": "m",
        "longitud_circ_motor_m": "m",
    },
    "allowlist": {},
    "clave": "corriente_motor_A",
    "correccion": {"input": "in_potencia_motor_W", "valor": 2200.0},
    "ejemplos": (
        'Example: "calculate the electrical installation for a single-phase motor and a lamp" → '
        '{"status":"needs_compute","calc_request":{"formula_id":"red_electrica",'
        '"inputs":[{"name":"potencia_motor_W","value":1500,"unit":"W"},'
        '{"name":"tension_V","value":220,"unit":"V"},'
        '{"name":"fase","value":"monofasica","unit":"1"},'
        '{"name":"cos_phi","value":0.8,"unit":"1"},'
        '{"name":"eficiencia_motor","value":0.9,"unit":"1"},'
        '{"name":"potencia_lampara_W","value":100,"unit":"W"},'
        '{"name":"potencia_toma_W","value":2200,"unit":"W"},'
        '{"name":"largo_m","value":4,"unit":"m"},'
        '{"name":"ancho_m","value":4,"unit":"m"},'
        '{"name":"alto_m","value":2.6,"unit":"m"}]}}'
    ),
    "entregable": {
        "titulo": "Electrical installation — motor, lighting, outlet and grounding",
        "moneda": "ARS",
        "etiquetas": {
            "corriente_motor_A": "motor current",
            "corriente_lampara_A": "lamp current",
            "corriente_toma_A": "outlet current",
            "seccion_iluminacion_mm2": "lighting conductor section",
            "seccion_toma_mm2": "outlet conductor section",
            "seccion_motor_mm2": "motor conductor section",
            "termica_iluminacion_A": "lighting breaker",
            "termica_toma_A": "outlet breaker",
            "termica_motor_A": "motor breaker (C curve)",
            "caida_tension_motor_V": "motor voltage drop",
            "seccion_pe_mm2": "protective earth conductor",
            "seccion_jabalina_mm2": "panel-to-earth-rod conductor",
            "diametro_canio_mm": "conduit diameter",
        },
        "esquema": electrical_network_schema,
        "materiales": electrical_network_materials,
        "precios": ELECTRICAL_NETWORK_PRICES,
        "exclusiones": [
            "Preliminary sizing under AEA 90364; it does not replace short-circuit and selectivity checks or certification by a licensed electrician.",
            "The motor requires its own start/stop and thermal overload relay in addition to the circuit breaker.",
            "The BOM assumes 1.5/2.5 mm² conductors (motor <= 2.5); expand the price catalog if calculations require a larger section.",
            "Reference prices are time-sensitive; validate with the supplier.",
        ],
        "notas": electrical_network_notes,
    },
    "requerimientos": [
        {"id": "RE-01", "texto": "Supply the motor through its own sized circuit",
         "satisface_con": [
            {"tipo": "salida", "name": "corriente_motor_A"},
            {"tipo": "salida", "name": "seccion_motor_mm2"},
            {"tipo": "salida", "name": "termica_motor_A"},
            {"tipo": "salida", "name": "caida_tension_motor_V"},
            {"tipo": "material", "item": "cable_2.5_mm2"},
            {"tipo": "esquema", "regex": "motor"},
        ]},
        {"id": "RE-02", "texto": "Supply the LED lamp from the lighting circuit",
         "satisface_con": [
            {"tipo": "salida", "name": "corriente_lampara_A"},
            {"tipo": "salida", "name": "seccion_iluminacion_mm2"},
            {"tipo": "material", "item": "lampara_led_100w"},
            {"tipo": "esquema", "regex": "lamp"},
        ]},
        {"id": "RE-03", "texto": "One outlet on the outlet circuit",
         "satisface_con": [
            {"tipo": "salida", "name": "corriente_toma_A"},
            {"tipo": "salida", "name": "seccion_toma_mm2"},
            {"tipo": "material", "item": "tomacorriente_10A"},
        ]},
        {"id": "RE-04", "texto": "Lamp on/off switch",
         "satisface_con": [
            {"tipo": "material", "item": "tecla_punto"},
            {"tipo": "esquema", "regex": "switch"},
        ]},
        {"id": "RE-05", "texto": "Grounding included (protective earth and earth rod)",
         "satisface_con": [
            {"tipo": "salida", "name": "seccion_pe_mm2"},
            {"tipo": "salida", "name": "seccion_jabalina_mm2"},
            {"tipo": "material", "item": "cable_pe_2.5_mm2"},
            {"tipo": "material", "item": "cable_16_mm2"},
            {"tipo": "material", "item": "jabalina_bornes"},
        ]},
        {"id": "RE-06", "texto": "Protection: circuit breakers and 30 mA residual-current device",
         "satisface_con": [
            {"tipo": "salida", "name": "termica_iluminacion_A"},
            {"tipo": "salida", "name": "termica_toma_A"},
            {"tipo": "salida", "name": "termica_motor_A"},
            {"tipo": "material", "item": "termica_10A"},
            {"tipo": "material", "item": "termica_16A"},
            {"tipo": "material", "item": "termica_16A_curvaC"},
            {"tipo": "material", "item": "diferencial_30mA"},
        ]},
        {"id": "RE-07", "texto": "Conduit suitable for the installation type",
         "satisface_con": [
            {"tipo": "input", "name": "tipo_instalacion"},
            {"tipo": "salida", "name": "diametro_canio_mm"},
            {"tipo": "material", "item": "canio_corrugado_20mm_tramo3m"},
        ]},
        {"id": "RE-08", "texto": "Floor plan (layout) and single-line diagram",
         "satisface_con": [
            {"tipo": "esquema", "regex": "FLOOR PLAN"},
            {"tipo": "esquema", "regex": "SINGLE-LINE DIAGRAM"},
        ]},
        {"id": "RE-09", "texto": "Complete bill of materials",
         "satisface_con": [
            {"tipo": "seccion", "name": "materiales"},
        ]},
        {"id": "RE-10", "texto": "Budget with researched prices (not demo) in the stated currency",
         "satisface_con": [
            {"tipo": "precio"},
            {"tipo": "seccion", "name": "presupuesto"},
        ]},
        {"id": "RE-11", "texto": "Physical layout: switch by the door, outlet on the opposite wall, lamp in the center; lengths derived",
         "satisface_con": [
            {"tipo": "esquema", "regex": "switch by the door"},
            {"tipo": "esquema", "regex": "wall opposite the door"},
            {"tipo": "derivacion", "salida": "longitud_circ_motor_m", "no_input": True},
            {"tipo": "salida", "name": "longitud_circ_iluminacion_m"},
            {"tipo": "salida", "name": "longitud_circ_toma_m"},
            {"tipo": "salida", "name": "longitud_circ_motor_m"},
        ]},
    ],
    "procurement": False,
    "tests": [
        ({"potencia_motor_W": 1500, "tension_V": 220, "fase": "monofasica",
          "cos_phi": 0.8, "eficiencia_motor": 0.9,
          "potencia_lampara_W": 100, "potencia_toma_W": 2200,
          "largo_m": 4, "ancho_m": 4, "alto_m": 2.6},
         {"corriente_motor_A": 9.47, "seccion_motor_mm2": 2.5, "termica_motor_A": 16.0,
          "diametro_canio_mm": 20.0, "seccion_pe_mm2": 2.5}),
        ({"potencia_motor_W": 3000, "tension_V": 380, "fase": "trifasica",
          "cos_phi": 0.85, "eficiencia_motor": 0.9,
          "potencia_lampara_W": 100, "potencia_toma_W": 2200,
          "largo_m": 5, "ancho_m": 3, "alto_m": 2.4},
         {"corriente_motor_A": 5.96, "seccion_motor_mm2": 2.5, "termica_motor_A": 10.0}),
    ],
}


DOMAINS = {
    "barra_dominadas": DOMAIN_BARRA,
    "motor_electrico": DOMAIN_MOTOR,
    "motor_bobinado": DOMAIN_BOBINA,
    "habitacion": DOMAIN_HABITACION,
    "red_electrica": DOMAIN_NETWORK,
}

# Domains without their own `report` use the generic deliverable-contract report.
for _did, _dom in DOMAINS.items():
    if "report" not in _dom:
        _dom["report"] = generic_report(_did, _dom)

