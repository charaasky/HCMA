#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_gateway_memory_503.py — fail-closed del gateway ante un store de memoria no disponible.

Auditoría (punto 4): `chat_completions` ANTES etiquetaba la respuesta con `hcma_decision=DEGRADED`
y dejaba que el LLM respondiera igual SIN memoria (fail-visible, no fail-closed). Ahora
`memory_context.resolve()` devuelve `STORE_UNAVAILABLE` ante un fallo de apertura/lectura y el
gateway REFUSA con `GatewayError(503)` (no llama al LLM): un store roto nunca se responde "de
memoria" ni "sin memoria".

Exit 0 = OK, 1 = FAIL.
"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
sys.path.insert(0, HERE)
sys.path.insert(0, SCRIPTS)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import memory_context as MC  # noqa: E402
import llm_gateway as LG  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _tmp():
    fd, p = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    return p


def _body(q):
    return {"model": "test-model", "messages": [{"role": "user", "content": q}], "hcma_memory": True}


def main():
    # Aislar la red/config del proveedor: la decisión 503 ocurre ANTES de cualquier llamada al LLM.
    LG._conn = lambda: ("https://openrouter.ai/api/v1", "test-key", "openrouter")

    # 1) store sano: NO dispara 503; responde por recall (sin llamar al LLM).
    db_ok = _tmp()
    m = HCMAMemorySQLite(db_ok, create_schema=True)
    m.write("color_perro", "gris", source="usuario", verified=True)
    m.close()
    MC.MEMORY_DB = db_ok
    try:
        r = LG.chat_completions(_body("de qué color es mi perro"))
        check("store sano => responde por recall (no 503)",
              r.get("procedencia") == "recall_puro", r.get("procedencia"))
    finally:
        os.remove(db_ok)

    # 2) store corrupto (falla la búsqueda): fail-closed => GatewayError 503, sin llamar al LLM.
    db_bad = _tmp()
    mb = HCMAMemorySQLite(db_bad, create_schema=True)
    mb.write("color_perro", "gris", source="usuario", verified=True)
    mb.close()
    with open(db_bad, "wb") as f:
        f.write(b"esto no es una base sqlite" * 64)
    MC.MEMORY_DB = db_bad
    try:
        try:
            LG.chat_completions(_body("de qué color es mi perro"))
            check("store corrupto => GatewayError 503", False, "no levantó")
        except LG.GatewayError as e:
            check("store corrupto => GatewayError 503", e.status == 503, f"status={e.status} msg={e.message}")
    finally:
        os.remove(db_bad)

    # 3) fallo de APERTURA (ruta directory): resolve() => STORE_UNAVAILABLE (no NO_HIT).
    d = tempfile.mkdtemp(prefix="gw_bad_")
    MC.MEMORY_DB = d
    try:
        dec = MC.resolve("de qué color es mi perro", top_k=5)
        check("fallo de apertura => resolve() STORE_UNAVAILABLE (no NO_HIT)",
              dec["tipo"] == "STORE_UNAVAILABLE", dec["tipo"])
    finally:
        os.rmdir(d)

    print("\nRESULT:", "OK" if not FAIL else f"{len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
