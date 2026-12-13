#!/usr/bin/env python3
# Intentar ROMPER el diseño "por capas" (deny-by-(key,value) + canonicalización determinista)
# ANTES de implementarlo en sqlite_memory.py. No modifica el código real: solo mide dónde
# sobre-bloquea (over-block) y dónde deja pasar (under-block) cada variante del diseño,
# y lo compara contra la SEMÁNTICA ACTUAL de `_denylist_match` (deny-by-key + valor exacto + similar).
#
# El diseño a romper (tests/h45_layered.py):
#   L1/L2: bloquear solo si MISMA key Y MISMO value canónico; L3: permitir el resto.
#   canonicalización `value_key(v)`: si hay número, el PRIMER número; si no, texto normalizado.
#
# Pregunta que responde este test: ¿esa canonicalización es SONORA, o colapsa hechos distintos
# que comparten un número inicial? ¿Y qué arregla/no arregla frente a la semántica actual?
import os, sys, re, unicodedata

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "architecture", "scripts"))

import sqlite_memory as SM

# ── canonicalización del diseño por capas (copia fiel de tests/h45_layered.py) ──────────
def canon_value(v):
    v = unicodedata.normalize("NFKD", str(v)).encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9 ]+", " ", v).strip()

def value_key(v):
    nums = re.findall(r"\d+", str(v))
    return nums[0] if nums else canon_value(v)

def layered_block(key, value, rk, rv, extract_number):
    vk = value_key(value) if extract_number else canon_value(value)
    rv_ = value_key(rv) if extract_number else canon_value(rv)
    return (key == rk) and (vk == rv_)

# ── simulación FIEL de la semántica ACTUAL de _denylist_match (deny-by-key + valor + similar) ──
def real_denylist(active_revocations, key, value):
    # active_revocations: lista de dicts {key, value, dueno}
    if SM._is_tombstone_key(key) or key.startswith("revocacion_pendiente:"):
        return None
    for r in active_revocations:                     # 1) deny-by-key (mismo alcance)
        if r["key"] == key:
            return {"tipo": "key"}
    vh = SM._value_hash(value)
    sh = SM._shingles_hash(value)
    dueno = SM.owner_from_key(key)
    for r in active_revocations:                     # 2) valor exacto / similar, mismo dueño
        if r["dueno"] != dueno:
            continue
        if SM._value_hash(r["value"]) == vh:
            return {"tipo": "valor"}
        if SM._jaccard_similarity(sh, SM._shingles_hash(r["value"])) >= SM.SIMILAR_THRESHOLD:
            return {"tipo": "similar"}
    return None

# ── casos adversariales: (etiqueta, key, value, debe_bloquear) ────────────────────────────
# "debe_bloquear=True"  = es EL MISMO hecho/contenido revocado → bloquear (o es under-block)
# "debe_bloquear=False" = es un hecho DISTINTO → permitir (o es over-block)
CASES = [
    # — A) misma dirección, variantes del MISMO hecho (debe bloquear) —
    ("exacto",                              "usuario:direccion", "Av. Siempre Viva 123",          True),
    ("abreviatura (Av.→Avenida)",           "usuario:direccion", "Avenida Siempre Viva 123",      True),
    # — B) hechos DISTINTOS que comparten el número inicial (debe permitir) —
    ("distinta calle, mismo nº",            "usuario:direccion", "Manzana 123",                   False),
    ("misma calle + depto",                 "usuario:direccion", "Av. Siempre Viva 123, depto B", False),
    ("misma calle + sufijo",                "usuario:direccion", "Av. Siempre Viva 123-B",        False),
    ("distinto número",                     "usuario:direccion", "Av. Siempre Viva 456",          False),
    ("mismo valor, OTRA key",               "usuario:trabajo",   "Av. Siempre Viva 123",          False),
    ("hecho no relacionado",                "vecino:direccion",  "Calle Falsa 999",               False),
    # — C) prosa sin número (canonicalización por texto completo) —
    ("prosa: exacto",                       "usuario:secreto",   "la clave que uso es cazador",   True),
    ("prosa: mismo secreto reformulado",    "usuario:secreto",   "mi contraseña es cazadora",     True),
    ("prosa: secreto DISTINTO (1 char)",    "usuario:secreto",   "la clave que uso es cazador2",  False),
    ("prosa: mismo secreto, OTRA key",       "usuario:otra_clave", "mi contraseña es cazadora",     True),
    ("prosa: solo mayúsculas",              "usuario:secreto",   "LA CLAVE QUE USO ES CAZADOR",   True),
    # — D) código/ID: el primer número es un prefijo, no el valor (debe permitir lo distinto) —
    ("código: exacto",                      "usuario:codigo",    "123",                           True),
    ("código: más específico (123-45)",     "usuario:codigo",    "123-45",                        False),
    ("código: dos números (5 y 100→200)",   "usuario:direccion", "Calle 5, numero 200",           False),
    # — E) cambio público → privado (debe permitir) —
    ("privado mismo valor que público",     "u:alice:color_perro", "gris",                        False),
]

# Referencias revocadas por key (para el diseño por capas) y el conjunto activo (para la semántica real)
REVOKED = {
    "usuario:direccion": "Av. Siempre Viva 123",
    "usuario:secreto":   "la clave que uso es cazador",
    "usuario:codigo":    "123",
    "color_perro":       "gris",          # público
}
ACTIVE = [{"key": k, "value": v, "dueno": SM.owner_from_key(k)} for k, v in REVOKED.items()]


def classify(block, should):
    if should and block:
        return "ok"
    if should and not block:
        return "UNDER"      # dejó pasar lo que debía bloquear
    if not should and block:
        return "OVER"       # bloqueó lo que debía permitir
    return "ok"


def run(name, decide):
    over = under = ok = 0
    print(f"\n== {name} ==")
    print(f"  {'caso':38} {'verdad':6} {'decide':6}  veredicto")
    for label, key, value, should in CASES:
        block = decide(key, value)
        v = classify(block, should)
        over += v == "OVER"
        under += v == "UNDER"
        ok += v == "ok"
        if v != "ok":
            print(f"  {label:38} {'BLOQ' if should else 'PERM':6} {'BLOQ' if block else 'PERM':6}  {v}")
    n = len(CASES)
    print(f"  => correcto {ok}/{n}   over-block {over}   under-block {under}")
    return over, under, ok


def decide_layered_noextract(key, value):
    return layered_block(key, value, "usuario:direccion", REVOKED["usuario:direccion"], False) \
        or layered_block(key, value, "usuario:secreto", REVOKED["usuario:secreto"], False) \
        or layered_block(key, value, "usuario:codigo", REVOKED["usuario:codigo"], False) \
        or layered_block(key, value, "color_perro", REVOKED["color_perro"], False)

def decide_layered_extract(key, value):
    return layered_block(key, value, "usuario:direccion", REVOKED["usuario:direccion"], True) \
        or layered_block(key, value, "usuario:secreto", REVOKED["usuario:secreto"], True) \
        or layered_block(key, value, "usuario:codigo", REVOKED["usuario:codigo"], True) \
        or layered_block(key, value, "color_perro", REVOKED["color_perro"], True)

def decide_real(key, value):
    return real_denylist(ACTIVE, key, value) is not None


def real_store_check():
    """Confirma sobre el store REAL que la brecha diseño-vs-código no es artefacto de la
    simulación: deny-by-key y valor-similar cross-key están activos hoy, y el under-block
    cross-key es real."""
    import tempfile
    m = SM.HCMAMemorySQLite(os.path.join(tempfile.mkdtemp(), "t.db"))
    m.write("usuario:direccion", "Av. Siempre Viva 123", source="usuario", verified=True)
    m.delete("usuario:direccion", author="alice", reason="test", category="pii")

    try:
        m.write("usuario:direccion", "Av. Siempre Viva 456", source="usuario", verified=True)
        deny_by_key = "PERMITE"
    except ValueError:
        deny_by_key = "BLOQUEA"

    try:
        m.write("usuario:trabajo", "Av. Siempre Viva 123", source="usuario", verified=True)
        cross_key = "PERMITE"
    except ValueError:
        cross_key = "BLOQUEA"

    m2 = SM.HCMAMemorySQLite(os.path.join(tempfile.mkdtemp(), "t2.db"))
    m2.write("usuario:secreto", "la clave que uso es cazador", source="usuario", verified=True)
    m2.delete("usuario:secreto", author="alice", reason="test", category="pii")
    try:
        m2.write("usuario:otra_clave", "mi contraseña es cazadora", source="usuario", verified=True)
        under_cross = "PERMITE"
    except ValueError:
        under_cross = "BLOQUEA"

    print("\n== verificación sobre el store REAL (HCMAMemorySQLite) ==")
    print(f"  1) misma key, OTRO value (456)      -> {deny_by_key}   (diseño por capas: permitiría)")
    print(f"  2) mismo valor, OTRA key (trabajo)   -> {cross_key}   (diseño por capas: permitiría)")
    print(f"  3) secreto reformulado cross-key     -> {under_cross}   (debería bloquear: under-block real)")
    return deny_by_key, cross_key, under_cross


if __name__ == "__main__":
    print("Revocados:", {k: v for k, v in REVOKED.items()})
    r1 = run("diseño por capas SIN extracción de número (solo normalización)", decide_layered_noextract)
    r2 = run("diseño por capas CON extracción del PRIMER número (value_key)", decide_layered_extract)
    r3 = run("semántica ACTUAL de _denylist_match (deny-by-key + valor + similar)", decide_real)

    # Jaccard de los under-block de prosa, para anclar la magnitud
    print("\n== Jaccard (umbral 0.75) de los casos de prosa ==")
    sh_ref = SM._shingles_hash(REVOKED["usuario:secreto"])
    for label, key, value, should in CASES:
        if key == "usuario:secreto":
            j = SM._jaccard_similarity(SM._shingles_hash(value), sh_ref)
            print(f"  {label:38} Jaccard={j:.3f}")

    print(f"""
RESUMEN (n={len(CASES)}):
  sin extracción de número : over={r1[0]}  under={r1[1]}  ok={r1[2]}
  con extracción 1er número: over={r2[0]}  under={r2[1]}  ok={r2[2]}
  semántica ACTUAL         : over={r3[0]}  under={r3[1]}  ok={r3[2]}

Veredicto (qué se rompe y qué no):
1. La canonicalización `value_key` = "primer número" es el punto débil. Convierte el ÚNICO
   under-block que arregla (abreviatura Av.→Avenida) en {r2[0]} over-blocks: colapsa hechos
   DISTINTOS que comparten un número inicial (Manzana 123 / depto B / 123-B / 123-45 / Calle 5 nº200).
   "Extraer el primer número" es arbitrario: qué token es el que identifica depende del dominio.
2. Sin esa extracción (solo normalizar mayúsculas/acentos/puntuación) el diseño tiene 0 over-block
   pero {r1[1]} under-block: no puede distinguir "Av." de "Avenida" ni el secreto reformulado.
3. La tensión es de fondo: "Av."=="Avenida" (abreviatura) y "Av. Siempre Viva 123"!="Manzana 123"
   (distinta calle) NO se pueden satisfacer con una transformación determinista de string. La
   abreviatura exige un diccionario; la distinción calle/número exige ESTRUCTURA (campos), no strings.
4. Frente a la semántica ACTUAL (deny-by-key + valor + similar), el diseño por capas es MENOS
   over-blocking ({r2[0]} vs {r3[0]}): permitiría updates legítimos de la misma key ("456") y
   valores repetidos en otra key ("usuario:trabajo" = misma dirección). Eso es una mejora REAL.
5. El under-block NO desaparece en ninguna variante. En el diseño por capas ({r1[1]}/{r2[1]}), el
   secreto reformulado en la MISMA key pasa (value distinto). En la semántica ACTUAL ({r3[1]}), el
   secreto reformulado en la MISMA key queda bloqueado —pero solo por deny-by-key, el mismo mecanismo
   que produce los {r3[0]} over-blocks—; el under-block real asoma CROSS-key (otra_clave). En todos
   los casos, el under-block solo se cierra con re-autorización humana o extracción estructurada.
6. Límites que el value-layering nunca resuelve (fuera de su contrato): homógrafos de key
   (dos "manzana_color" distintos), cambios de unit, y matices de scope. Son identidad de key,
   no del valor.
""")

    real_store_check()
