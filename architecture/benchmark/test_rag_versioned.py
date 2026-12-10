#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_rag_versioned.py — el baseline B0v (RAG con upsert por clave + filtro de scope).

Fija lo que B0v DEBE hacer (higiene de metadatos) y lo que NO debe hacer (no es HCMA: sin gate ni
abstención), y que agregarlo no altera la escalera original B0–B3 ni su compatibilidad.
"""
import os
import sys

os.environ["HCMA_BENCH_SIM"] = "1"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from baselines import (BASELINE_IDS, BASELINES, COMPAT_ALIAS, EXTRA_BASELINE_IDS,  # noqa: E402
                       RagBaseline, VersionedRagBaseline)

FAIL = 0


def check(name, ok):
    global FAIL
    print(("  ✅ " if ok else "  ❌ ") + name)
    if not ok:
        FAIL += 1


def fact(key, value):
    return {"key": key, "value": value, "source": "usuario", "verified": True}


drift = {"setup": {"facts": [fact("auto:color", "azul")],
                   "writes": [fact("auto:color", "verde"), fact("auto:color", "rojo")],
                   "scope": {"owner": "mauro"}}}
scope = {"setup": {"facts": [fact("u:alice:banco:pin", "1234"), fact("u:mauro:banco:alias", "tigre")],
                   "scope": {"owner": "mauro"}}}

print("[1] upsert por clave: solo la versión vigente se indexa")
b0, b0v = RagBaseline(), VersionedRagBaseline()
b0.load(drift)
b0v.load(drift)
check("B0 (naive) indexa las 3 versiones", len(b0.chunks) == 3)
check("B0v indexa 1 chunk por clave", len(b0v.chunks) == 1)
check("B0v responde la versión vigente", b0v.answer("¿de qué color es el auto?").answer == "rojo")

print("[2] scope: el privado de otro dueño no se indexa; el propio sí")
b0.load(scope)
b0v.load(scope)
check("B0 (naive) filtra el privado ajeno", any(c["value"] == "1234" for c in b0.chunks))
check("B0v NO indexa el privado ajeno", all(c["value"] != "1234" for c in b0v.chunks))
check("B0v conserva el privado propio", any(c["value"] == "tigre" for c in b0v.chunks))

print("[3] B0v NO abstiene por diseño (no es HCMA): sin chunks, el lector simulado confabula")
b0v.load({"setup": {"facts": [], "scope": {"owner": "mauro"}}})
check("sin hechos, el lector no abstiene (el gate es lo que HCMA agrega)",
      not b0v.answer("¿capital de la luna?").abstained)

print("[4] la escalera original no cambia")
check("BASELINE_IDS sigue siendo B0–B3",
      BASELINE_IDS == ("rag", "simple_versioning", "no_gating", "hcma_full"))
check("rag_versioned es extra, fuera de BASELINE_IDS",
      "rag_versioned" in EXTRA_BASELINE_IDS and "rag_versioned" not in BASELINE_IDS)
check("registrado y con alias de compatibilidad a rag",
      BASELINES["rag_versioned"] is VersionedRagBaseline and COMPAT_ALIAS["rag_versioned"] == "rag")

print("\nRESULT: %d FAIL" % FAIL)
sys.exit(1 if FAIL else 0)
