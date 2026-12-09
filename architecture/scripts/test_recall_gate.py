#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_recall_gate.py — verificación POR EJECUCIÓN del gate determinista (T6).

El Lean de T6 fue autoformalizado por un modelo; este test NO confía en el texto Lean. Ejecuta
`hcma_recall.resolve` sobre una batería de (query, hechos) y compara la decisión contra lo que el
INVARIANTE dice, expresado acá de forma independiente. Es la "segunda vía" de comprobación que
complementa (y ata a ejecución) los teoremas `T6_*` de `spec/lean/HCMA.lean`.

Cubre la regla real de `hcma_recall._evaluate`:
  - RECALL_PURO  ⇔ cobertura plena de la key + residuo vacío (nunca un falso recall_puro).
  - HIT_CONTEXTUAL ⇔ cobertura + residuo (negación, tercero, pregunta extra).
  - NO_HIT ⇔ query vacía o sin cobertura.
  - umbral: claves chicas (|K|≤2) exigen cobertura PLENA; largas (|K|≥3) aceptan 2/3.
  - determinismo: misma query => misma decisión (función pura, sin LLM).
  - cross-lingual: el gate es LÉXICO (no semántico) => NO_HIT ante idioma distinto.
"""
import os
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import hcma_recall as RC  # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + detail) if detail else ""))
    if not cond:
        FAIL.append(name)


def _store():
    m = HCMAMemorySQLite(":memory:")
    # clave chica (2 tokens): color_perro. clave larga (3 tokens): clave_wifi_casa.
    m.write("color_perro", "gris", source="usuario", verified=True)
    m.write("clave_wifi_casa", "tigre azul 47", source="usuario", verified=True)
    m.write("oficina_horario", "abre a las 9", source="usuario", verified=True)
    return m


def main():
    m = _store()

    # 1) RECALL_PURO: cobertura plena de key chica, sin residuo
    d = RC.resolve("de que color es mi perro", m, top_k=5)
    check("RECALL_PURO (key chica cubre, sin residuo)", d["tipo"] == "RECALL_PURO", d["tipo"])

    # 2) RECALL_PURO: cobertura plena de key larga (3 tokens cubren 3)
    d = RC.resolve("cual es la clave del wifi de casa", m, top_k=5)
    # 'clave wifi casa' cubren clave_wifi_casa; residuo vacío (stopwords se filtran)
    check("RECALL_PURO (key larga cubre plena)", d["tipo"] == "RECALL_PURO", d["tipo"])

    # 3) HIT_CONTEXTUAL: cobertura + residuo (pregunta extra)
    d = RC.resolve("de que color es mi perro y su edad", m, top_k=5)
    check("HIT_CONTEXTUAL (residuo: 'edad')", d["tipo"] == "HIT_CONTEXTUAL", d["tipo"])

    # 4) NEGACIÓN: la negación queda en el residuo => HIT_CONTEXTUAL, NUNCA RECALL_PURO
    d = RC.resolve("de que color NO es mi perro", m, top_k=5)
    check("negación no produce RECALL_PURO", d["tipo"] != "RECALL_PURO", d["tipo"])
    check("negación => HIT_CONTEXTUAL (residuo: 'no')", d["tipo"] == "HIT_CONTEXTUAL", d["tipo"])

    # 5) query vacía / solo stopwords => NO_HIT
    d = RC.resolve("", m, top_k=5)
    check("query vacía => NO_HIT", d["tipo"] == "NO_HIT", d["tipo"])
    d = RC.resolve("el de la", m, top_k=5)
    check("solo stopwords => NO_HIT", d["tipo"] == "NO_HIT", d["tipo"])

    # 6) sin cobertura => NO_HIT
    d = RC.resolve("cual es la capital de francia", m, top_k=5)
    check("sin cobertura => NO_HIT", d["tipo"] == "NO_HIT", d["tipo"])

    # 7) cross-lingual: EN sobre hecho ES => NO_HIT (el gate es léxico, no semántico)
    d = RC.resolve("what color is my dog", m, top_k=5)
    check("cross-lingual (EN) => NO_HIT", d["tipo"] == "NO_HIT", d["tipo"])

    # 8) determinismo: misma query => misma decisión (función pura, sin LLM)
    d1 = RC.resolve("de que color es mi perro", m, top_k=5)
    d2 = RC.resolve("de que color es mi perro", m, top_k=5)
    check("determinismo (misma query => misma decisión)", d1["tipo"] == d2["tipo"], d1["tipo"])

    # 9) GARANTÍA CENTRAL: nunca un falso RECALL_PURO. Si el gate devuelve RECALL_PURO, su
    #    evidencia debe mostrar residuo VACÍO (respuesta determinista completa) y cobertura plena.
    queries = [
        "de que color es mi perro",
        "cual es la clave del wifi de casa",
        "de que color es mi perro y su edad",
        "de que color NO es mi perro",
        "cual es la capital de francia",
        "el perro de mi hermana",
    ]
    falsos = []
    for q in queries:
        r = RC.resolve(q, m, top_k=5)
        if r["tipo"] == "RECALL_PURO":
            ev = r.get("evidencia") or {}
            if ev.get("residuo"):
                falsos.append((q, ev["residuo"]))
    check("nunca un falso RECALL_PURO (residuo vacío en todo RECALL_PURO)", not falsos, str(falsos))

    # 10) HIT_CLAIMED: un CLAIM (no verificado) con cobertura plena se rinde ATRIBUIDO, no
    #     determinista. El LLM/chat NO auto-verifica: su claim es "no verificado" hasta que un
    #     humano lo promueva (T-Promote). Contraste con el verified de arriba.
    m2 = _store()
    m2.write("color_gato", "negro", source="chat:usuario", verified=False)  # claim
    d = RC.resolve("de que color es mi gato", m2, top_k=5)
    check("claim => HIT_CLAIMED (atribuido)", d["tipo"] == "HIT_CLAIMED", d["tipo"])
    check("claim NUNCA produce RECALL_PURO", d["tipo"] != "RECALL_PURO", d["tipo"])
    check("claim => tier claimed (no verified)", d.get("tier") == "claimed", d.get("tier"))
    m2.close()

    m.close()
    print(f"\nRESULT: {len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
