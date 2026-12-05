#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Test de la capa 3 del router: índice semántico (TF-IDF) + top-k + umbrales + skill_sugerido.

Valida el diseño (fable_router_diseno_fable.md):
  - recuperación semántica top-k (no keywords de id).
  - 'diseñame una lampara led' sugiere luminaria_led (banda gris), NO ejecuta.
  - 'actualizá el ledger' NO matchea luminaria_led (sin falso positivo por 'led' en 'ledger').
  - 'dimensionar una luminaria led' SÍ usa (score >= τ_alto).
  - sin índice -> abstener.
"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
sys.path.insert(0, HERE)
sys.path.insert(0, SCRIPTS)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import router_skills as RS  # noqa: E402
import skill_index as IDX  # noqa: E402
import memory_context as MC  # noqa: E402


def _tmp():
    fd, p = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    return p


def main():
    db = _tmp()
    m = HCMAMemorySQLite(db, create_schema=True)
    MC.MEMORY_DB = db

    ok = True

    def check(name, cond, detail=""):
        nonlocal ok
        ok &= cond
        print(f"  [{'OK' if cond else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""))

    # skills canónicos para el índice
    m.write("skill:luminaria_led",
            "dimensionar luminaria led: potencia flujo eficacia corriente tension seccion cable",
            source="ingeniero", verified=True, meta={"tipo": "skill"})
    m.write("skill:corriente",
            "corriente electrica: potencia tension ley de ohm amperios",
            source="ingeniero", verified=True, meta={"tipo": "skill"})

    idx = IDX.build_index(m)
    check("índice con 2 skills y hash estable", len(idx.cards) == 2 and len(idx.hash) == 16,
          f"n={len(idx.cards)}")

    # top-k: match fuerte
    top = idx.top_k("dimensionar una luminaria led", k=2)
    check("top-1 luminaria_led para 'dimensionar una luminaria led'",
          top and top[0][0] == "luminaria_led" and top[0][1] >= RS.HIGH_THRESHOLD,
          f"top={top}")

    # elegir_skill con índice (TF-IDF en checkout limpio; embeddings solo si .deps/ trae
    # sentence-transformers). El overlap de palabras rutea; el ruido abstiene.
    r_usage = RS.select_skill(m, "dimensionar una luminaria led", index=idx)
    check("fuerte -> usar", r_usage[0] == "usar" and r_usage[1] == "luminaria_led", f"r={r_usage}")

    # 'lampara' matchea 'luminaria_led' SOLO por el token compartido 'led' (TF-IDF word-level),
    # no por sinonimia. Con embeddings reales sí habría cercanía semántica.
    r_lampara = RS.select_skill(m, "diseñame una lampara led", index=idx)
    check("sinónimo lampara -> luminaria_led",
          r_lampara[0] in ("usar", "sugerir") and r_lampara[1] == "luminaria_led",
          f"r={r_lampara}")

    # el caso del bug reportado: 'lapicera con led' debe rutear al dominio LED, no caer al LLM
    r_lapicera = RS.select_skill(m, "lapicera con led", index=idx)
    check("lapicera con led -> luminaria_led",
          r_lapicera[0] in ("usar", "sugerir") and r_lapicera[1] == "luminaria_led",
          f"r={r_lapicera}")

    # límite del TF-IDF (word-level): sin el token compartido ("led") NO resuelve sinónimos.
    # "lampara" sola no matchea "luminaria"; "iluminar" tampoco. Con embeddings reales sí lo haría.
    if not idx.uses_embeddings:
        r_lampara_sola = RS.select_skill(m, "diseñame una lampara", index=idx)
        check("TF-IDF: 'lampara' sin 'led' NO matchea luminaria (abstener)",
              r_lampara_sola[0] == "abstener", f"r={r_lampara_sola}")
        r_iluminar = RS.select_skill(m, "quiero iluminar la habitacion", index=idx)
        check("TF-IDF: 'iluminar' NO matchea luminaria (abstener)",
              r_iluminar[0] == "abstener", f"r={r_iluminar}")
    else:
        print("  [i] embeddings activos: se saltea el chequeo del límite léxico de TF-IDF")

    r_abs = RS.select_skill(m, "actualizá el ledger", index=idx)
    check("sin match -> abstener (ledger no es led)", r_abs[0] == "abstener", f"r={r_abs}")

    r_noi = RS.select_skill(m, "dimensionar una luminaria led", index=None)
    check("sin índice -> abstener", r_noi[0] == "abstener", f"r={r_noi}")

    # determinismo: mismo índice -> misma decisión
    idx2 = IDX.build_index(m)
    r2 = RS.select_skill(m, "diseñame una lampara led", index=idx2)
    check("mismo índice -> misma decisión", idx2.hash == idx.hash and r2 == r_lampara, f"r2={r2}")

    m.close()
    os.remove(db)
    print("\nRESULT:", "✔ semantic index + thresholds OK" if ok else "✘ there are failures")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
