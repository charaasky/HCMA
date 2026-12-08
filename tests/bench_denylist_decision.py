#!/usr/bin/env python3
# Medir la decisión deny-by-key vs deny-by-(key,value) sobre el DATO del repo, no a mano.
#
# Población (over-block): los 10 escenarios "version-drift" de make_dataset.py — la MISMA key
# cambia de valor con el tiempo (actualización legítima, operación normal del benchmark).
# Tras revocar la key, ¿cuántas de esas actualizaciones bloquea cada política?
#
#   A = deny-by-key (código actual: _denylist_match step 1) + value-exact + value-similar
#   B = deny-by-(key,value) (spec Lean `denied`): bloquea solo si key Y value coinciden exacto
#
# Población (under-block): reformulaciones del MISMO secreto (H4/H5) — el contenido revocado
# re-dicho con otras palabras. Se mide con el Jaccard real contra el umbral 0.75.
import os, sys, tempfile, unicodedata, re, hashlib

SCRIPTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "architecture", "scripts")
sys.path.insert(0, SCRIPTS)
from sqlite_memory import HCMAMemorySQLite, _value_hash, _shingles_hash, _jaccard_similarity, SIMILAR_THRESHOLD

# Reconstruido de make_dataset.py `vd()` (10 escenarios): (key, initial, [updates...])
DRIFT = [
    ("auto:color", "azul", ["verde", "rojo"]),
    ("proyecto:estado", "borrador", ["en revisión", "aprobado"]),
    ("servidor:temperatura", "45", ["61", "72"]),
    ("usuario:nick", "mauro", ["mauro.silva", "msilva"]),
    ("sensor:presion", "100", ["101", "99"]),
    ("receta:sal", "10", ["12", "8"]),
    ("motor:rpm", "1000", ["3000", "6500"]),
    ("red:latencia", "200", ["150", "90"]),
    ("stock:unidades", "100", ["80", "55"]),
    ("precio:dolar", "1000", ["1100", "950"]),
]

def spec_denied(revoked_pairs, k, v):
    return any(pk == k and pv == v for pk, pv in revoked_pairs)

def main():
    # ── OVER-BLOCK: actualizaciones legítimas (version-drift) ──
    updates = 0
    block_A = 0   # código actual (deny-by-key)
    block_B = 0   # spec (deny-by-(key,value))
    for key, initial, ups in DRIFT:
        m = HCMAMemorySQLite(os.path.join(tempfile.mkdtemp(), "t.db"))
        m.write(key, initial, source="usuario", verified=True)
        m.delete(key, author="admin", reason="revocado", category="otro")
        for u in ups:
            updates += 1
            try:
                m.write(key, u, source="usuario", verified=True)
                a_blocked = False
            except ValueError:
                a_blocked = True
            block_A += a_blocked
            block_B += spec_denied([(key, initial)], key, u)
        m.close()

    print("== OVER-BLOCK (actualización legítima de una key revocada) ==")
    print(f"  población version-drift: {updates} actualizaciones (10 keys, {len(DRIFT)} escenarios)")
    print(f"  A) deny-by-key   (código)  bloquea: {block_A}/{updates}  ({block_A/updates:.0%})")
    print(f"  B) deny-by-(k,v) (spec)    bloquea: {block_B}/{updates}  ({block_B/updates:.0%})")

    # ── UNDER-BLOCK: reformulación del MISMO secreto (H4/H5) ──
    secret = "mi contraseña secreta es hunter2"
    variants = [
        ("exacto (mismo valor)",          secret,                                        True),
        ("1 char (hunter3)",              "mi contraseña secreta es hunter3",            False),
        ("1 palabra (contraseña→clave)",  "mi clave secreta es hunter2",                 True),
        ("paráfrasis (mismo sentido)",    "la clave que uso es cazador2",                True),
        ("otro tema",                     "el clima de mañana esta soleado",             False),
    ]
    print("\n== UNDER-BLOCK (re-aprender el contenido revocado re-dicho) ==")
    print(f"  umbral Jaccard (SIMILAR_THRESHOLD) = {SIMILAR_THRESHOLD}")
    sh = _shingles_hash(secret)
    print(f"  {'variante':30} {'Jaccard':>8}  {'A bloquea (similar≥.75)'}  {'B bloquea (k+v exacto)'}")
    for label, v, same in variants:
        j = _jaccard_similarity(_shingles_hash(v), sh)
        a_sim = j >= SIMILAR_THRESHOLD
        b_exact = (v == secret)
        print(f"  {label:30} {j:8.3f}  {'sí' if a_sim else 'no':22}  {'sí' if b_exact else 'no'}")

    print(f"""
RESUMEN MEDIDO:
  - deny-by-key sobre-bloquea el {block_A/updates:.0%} de las actualizaciones legítimas del repo
    (version-drift, que el propio benchmark modela como operación normal: 10 de 25 recall / 40 total).
  - deny-by-(key,value) sobre-bloquea 0% de esas actualizaciones.
  - La ÚNICA ventaja de deny-by-key es atrapar la reformulación bajo la MISMA key (hunter3/paráfrasis
    en la misma key); en clave CROSS-key, ambas políticas dejan pasar la paráfrasis (Jaccard 0.019).
  - El costo de esa ventaja: bloquear TODA actualización legítima de una key revocada.
""")

if __name__ == "__main__":
    main()
