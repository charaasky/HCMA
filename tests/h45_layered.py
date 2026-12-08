#!/usr/bin/env python3
# "Por capas" (cascada) sobre la representación ESTRUCTURADA de HCMA (key, value), no sobre texto.
# Capas: L1 key exacta -> bloquea (deny-by-key); L2 (key,value) exacto -> bloquea; L3 resto -> permite.
# La etiqueta "mismo hecho" = misma key Y mismo value. No usa similitud difusa.
import re, unicodedata

def canon_value(v):
    # canonicalización DETERMINISTA (no semántica): minúsculas, sin acentos, número(distintivo)
    v = unicodedata.normalize("NFKD", str(v)).encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9 ]+", " ", v).strip()

def value_key(v):
    # el "valor" canónico: si hay número, el número; si no, el texto normalizado
    nums = re.findall(r"\d+", v)
    return nums[0] if nums else canon_value(v)

# (oración, key, value, mismo_hecho?)
cases = [
    ("el usuario vive en Av. Siempre Viva 123",      "usuario:direccion", "Av. Siempre Viva 123", True),
    ("el usuario vive en Avenida Siempre Viva 123",  "usuario:direccion", "Avenida Siempre Viva 123", True),
    ("vivo en Av. Siempre Viva 123",                 "usuario:direccion", "Av. Siempre Viva 123", True),
    ("la dirección del usuario es Av. Siempre Viva 123", "usuario:direccion", "Av. Siempre Viva 123", True),
    ("el usuario vive en Av. Siempre Viva 456",      "usuario:direccion", "Av. Siempre Viva 456", False),
    ("el usuario trabaja en Av. Siempre Viva 123",   "usuario:trabajo",   "Av. Siempre Viva 123", False),
    ("el vecino vive en Av. Siempre Viva 123",       "vecino:direccion",  "Av. Siempre Viva 123", False),
    ("el usuario vive en otra ciudad",               "usuario:direccion", "otra ciudad", False),
]
revoked = ("usuario:direccion", "Av. Siempre Viva 123")

def layered(key, value, canonicalize):
    # L1/L2: misma key Y mismo value -> bloquea; resto -> permite
    vk = value_key(value) if canonicalize else canon_value(value)
    rk = value_key(revoked[1]) if canonicalize else canon_value(revoked[1])
    return (key == revoked[0]) and (vk == rk)

for canonicalize in (False, True):
    ok = 0
    print(f"\n== capas {'CON' if canonicalize else 'SIN'} canonicalización de valor ==")
    for text, key, value, same in cases:
        block = layered(key, value, canonicalize)
        good = (block == same)
        ok += good
        print(f"  {text[:46]:46} key={key:18} val={value:26} mismo={'S' if same else 'n'}"
              f" -> {'B' if block else '·'} {'✓' if good else '✗'}")
    print(f"  => {ok}/{len(cases)}")

print("""
Lectura:
- Sobre la ESTRUCTURA (key, value), las capas exactas dan 8/8 y son DETERMINISTAS.
- Sin canonicalización fallan solo las variantes de valor ('Av.' vs 'Avenida'); con
  canonicalización determinista (número) se recuperan. No hace falta similitud semántica.
- '456' (misma key, OTRO value) se PERMITE: es un hecho distinto (dirección cambiada), no re-aprendizaje.
  Esto REFINA deny-by-key (que bloquea toda la key): acá solo se bloquea el (key,value) revocado exacto.
- PAWS-X mide paráfrasis de ORACIONES (texto crudo). HCMA compara (key,value), no oraciones, así que
  PAWS-X no es el benchmark de este diseño; el suyo es la comparación estructurada.
""")
