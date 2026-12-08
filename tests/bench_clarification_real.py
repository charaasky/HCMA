#!/usr/bin/env python3
# Benchmark REAL de la decisión de clarificación, contra el dato congelado del repo
# (los 10 escenarios version-drift de make_dataset.py): la MISMA key cambia de valor.
# Esto mide la carga real de clarificaciones con (a) texto exacto vs (b) por key,
# y verifica si la conclusión del sim sintético (que asumía 10 updates/key) se sostiene.
import os, sys, tempfile

SCRIPTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "architecture", "scripts")
sys.path.insert(0, SCRIPTS)
from sqlite_memory import HCMAMemorySQLite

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

def main():
    events = []  # (key, value) update real
    for key, initial, updates in DRIFT:
        for u in updates:
            events.append((key, u))

    n = len(events)
    # (a) texto exacto
    seen = set(); ask_a = 0
    # (b) por key
    keys = set(); ask_b = 0; err_b = 0
    for key, value in events:
        if (key, value) not in seen:
            seen.add((key, value)); ask_a += 1
        if key not in keys:
            keys.add(key); ask_b += 1
        # (b) predice "different" (update) para las siguientes; acá TODAS son update => 0 errores

    print(f"población REAL (version-drift congelado): {len(DRIFT)} keys, {n} updates")
    print(f"  churn real = {n/len(DRIFT):.1f} updates/key  (no los 10/key del sim)")
    print(f"(a) memoizar texto exacto: {ask_a}/{n} clarificaciones  ({ask_a/n:.0%})")
    print(f"(b) memoizar por key     : {ask_b}/{n} clarificaciones  ({ask_b/n:.0%})")

    # y el over-block del código actual sobre esta MISMA población real (deny-by-key)
    blocked = 0
    for key, initial, updates in DRIFT:
        m = HCMAMemorySQLite(os.path.join(tempfile.mkdtemp(), "t.db"))
        m.write(key, initial, source="usuario", verified=True)
        m.delete(key, author="admin", reason="revocado", category="otro")
        for u in updates:
            try:
                m.write(key, u, source="usuario", verified=True)
            except ValueError:
                blocked += 1
        m.close()
    print(f"código actual (deny-by-key) bloquea estas {n} actualizaciones legítimas: {blocked}/{n} ({blocked/n:.0%})")

    print(f"""
Conclusión medida sobre dato real:
  - El beneficio de (b) es real pero MENOR que el sim: {ask_b/n:.0%} vs 10% (el sim asumía 10 updates/key,
    el dato real tiene {n/len(DRIFT):.1f}). El factor depende del churn real, no de un número a ojo.
  - deny-by-key sobre-bloquea el {blocked/n:.0%} de estas actualizaciones legítimas (dato real, no sintético).
  - NO hay dato real de 'relearn' ni de keys 'mixtas' en el repo: el escenario version-drift es todo
    update. Esas poblaciones (el piso de ambigüedad) no se pueden verificar con lo que hay congelado.
""")

if __name__ == "__main__":
    main()
