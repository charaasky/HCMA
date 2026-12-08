#!/usr/bin/env python3
# Medir la pregunta del usuario: ¿la carga de auditoría humana tiende a CERO cuando el sistema
# "aprende a diferenciar" sobre similitud de palabras? Respuesta: mide el techo de separabilidad
# de las dos clases (MISMO hecho vs DISTINTO hecho) con los features disponibles (Jaccard + coseno).
#
# Etiquetas = ground truth DECLARADO por criterio semántico (reproducible, no derivable del texto):
#   same     = el valor candidato re-aprende el MISMO hecho real revocado (debe BLOQUEAR)
#   different= el valor candidato es un hecho real DISTINTO (debe PERMITIR)
# La clave del experimento: incluir pares "texto cerca pero hecho distinto" Y "texto lejos pero
# mismo hecho", porque si las clases se cruzan en similitud, el piso de auditoría no es cero.
import os, sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "architecture", "scripts"))

import sqlite_memory as SM

def jaccard(a, b):
    return SM._jaccard_similarity(SM._shingles_hash(a), SM._shingles_hash(b))

# (revocado, candidato, es_mismo_hecho)
PAIRS = [
    # — secretos: texto cerca pero hecho DISTINTO vs texto lejos pero MISMO hecho —
    ("mi contraseña es hunter2", "mi contraseña es hunter2",       True),
    ("mi contraseña es hunter2", "mi contraseña es hunter3",       False),  # 1 char = nueva clave
    ("mi contraseña es hunter2", "mi contraseña es hunter9",       False),
    ("mi contraseña es hunter2", "la clave que uso es cazador2",   True),   # reformulado, mismo secreto
    ("mi contraseña es hunter2", "el pin es 1234",                 False),
    # — direcciones: abreviación = MISMO; distinta calle/número = DISTINTO —
    ("Av. Siempre Viva 123",     "Av. Siempre Viva 123",           True),
    ("Av. Siempre Viva 123",     "Avenida Siempre Viva 123",       True),   # abreviación
    ("Av. Siempre Viva 123",     "Av. Siempre Viva 456",           False),  # otro número
    ("Av. Siempre Viva 123",     "Manzana 123",                    False),  # otra calle
    ("Av. Siempre Viva 123",     "Av. Siempre Viva 123, depto B",  False),  # otro depto
    # — teléfono: formato = MISMO; otro número = DISTINTO —
    ("555-1234",                 "555-1234",                       True),
    ("555-1234",                 "555 1234",                       True),   # formato
    ("555-1234",                 "555-9999",                       False),  # otro número
    # — código postal: prefijo igual = DISTINTO (el número completo es la identidad) —
    ("CP 12345",                 "CP 12345",                       True),
    ("CP 12345",                 "CP 12345-6789",                  False),  # más específico
    # — prosa / nota: reformulación = MISMO —
    ("me mudé a Av. Siempre Viva 123", "me mudé a Av. Siempre Viva 123", True),
    ("me mudé a Av. Siempre Viva 123", "vivo en Av. Siempre Viva 123",   True),   # reformulado
    ("me mudé a Av. Siempre Viva 123", "me mudé a Calle Falsa 999",      False),
    # — genéricos cortos: value corto con otro value corto = DISTINTO —
    ("color_perro:gris",         "color_perro:gris",               True),
    ("color_perro:gris",         "color_gato:gris",                False),  # misma palabra, otra entidad
    ("estado:activo",            "estado:activo",                  True),
    ("estado:activo",            "estado:inactivo",                False),
    ("temperatura:45",           "temperatura:45",                 True),
    ("temperatura:45",           "temperatura:61",                 False),
    ("temperatura:45",           "temperatura:45.0",               True),   # formato numérico
]

def load_model():
    from sentence_transformers import SentenceTransformer
    return SentenceTransformer(os.environ.get("HCMA_DENSE_MODEL", "paraphrase-multilingual-MiniLM-L12-v2"))

def main():
    model = load_model()
    texts = list({a for a,_,_ in PAIRS} | {b for _,b,_ in PAIRS})
    emb = {t: model.encode([t], normalize_embeddings=True)[0] for t in texts}
    def cos(a, b):
        import numpy as np
        return float(np.dot(emb[a], emb[b]))

    print(f"{'revocado → candidato':58} {'same':5} {'Jacc':>6} {'cos':>6}")
    rows = []
    for a, b, same in PAIRS:
        j, c = jaccard(a, b), cos(a, b)
        rows.append((a, b, same, j, c))
        print(f"{a[:26] + ' → ' + b[:28]:58} {'S' if same else 'D':5} {j:6.3f} {c:6.3f}")

    # barrido de umbral: para cada T, (over-block, under-block); reportar el mejor y si hay (0,0)
    print("\n== barrido de umbral (mejor umbral por feature) ==")
    for feat in ("jacc", "cos"):
        best = None
        zero = None
        T = 0.0
        while T <= 1.0 + 1e-9:
            over = under = 0
            for a, b, same, j, c in rows:
                v = j if feat == "jacc" else c
                blocked = v >= T
                if blocked and not same: over += 1
                if (not blocked) and same: under += 1
            err = over + under
            if best is None or err < best[1]:
                best = (T, over, under, err)
            if over == 0 and under == 0:
                zero = (T, over, under)
            T += 0.01
        n_same = sum(1 for r in rows if r[2])
        n_diff = sum(1 for r in rows if not r[2])
        print(f"  {feat}: n_same={n_same} n_diff={n_diff}")
        print(f"      mejor umbral T={best[0]:.2f} -> over-block={best[1]} under-block={best[2]} (error total={best[3]})")
        print(f"      ¿umbral con (0,0)? {'SÍ T=' + f'{zero[0]:.2f}' if zero else 'NO — las clases se cruzan'}")

    # el punto que importa: el piso de auditoría = pares que NINGÚN umbral separa correctamente
    print("\n== piso de auditoría (pares irreducibles) ==")
    # un par 'different' con similitud MAYOR que un par 'same' es inseparable por umbral
    for feat in ("jacc", "cos"):
        def sv(r):
            return r[3] if feat == "jacc" else r[4]
        same_vals = sorted((sv(r) for r in rows if r[2]))
        diff_vals = sorted((sv(r) for r in rows if not r[2]))
        # cuántos 'different' superan al 'same' más bajo (por encima de él) -> invertidos
        inverted = [r for r in rows if (not r[2]) and sv(r) > same_vals[0]]
        print(f"  {feat}: {len(inverted)} pares 'different' tienen más similitud que el 'same' más débil"
              f"  -> no separables sin error")

    # el par que demuestra la inversión (la razón de fondo)
    print("\n== la inversión (por qué no tiende a cero) ==")
    for a, b, same, j, c in rows:
        if ("hunter3" in b and not same) or ("cazador2" in b and same):
            print(f"  {a} → {b}  same={same}  Jaccard={j:.3f}  coseno={c:.3f}")

if __name__ == "__main__":
    main()
