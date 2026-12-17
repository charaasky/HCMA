#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_ipc_frame_schema.py — contrato del esquema de frames IPC de egreso (docs/ipc_frame_schema.md).

Verifica que:
  1. El INTENT canónico (firmado) mantiene sus keys legacy en español congeladas en schema:1
     (renombrarlas rompería canon_intent() y todas las firmas/autorizaciones).
  2. El ENVELOPE de respuesta de hcma-proxy usa keys canónicas en inglés (detail/blocked/
     snapshot.redirect_not_followed), no las legacy (detalle/bloqueado/redirect_no_seguido).
Exit 0 = OK, 1 = FAIL.
"""
import os
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import canonical_intent as IC
import hcma_proxy as PX

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def test_intent_fields_frozen_v1():
    # schema:1 congela los nombres legacy en español del intent (no se renombran en #184).
    check("HTTP_FIELDS congelados (tipo/metodo/puerto/query)",
          IC.HTTP_FIELDS == {"schema", "tipo", "metodo", "scheme", "host", "puerto", "path", "query"},
          sorted(IC.HTTP_FIELDS))
    check("MCP_FIELDS congelados (tipo)",
          IC.MCP_FIELDS == {"schema", "tipo", "server_id", "tool", "hash_schema", "args"},
          sorted(IC.MCP_FIELDS))


def test_envelope_response_english_keys():
    snap = PX._snapshot(
        {"schema": 1, "tipo": "http", "metodo": "GET", "scheme": "https",
         "host": "x.com", "puerto": 443, "path": "/", "query": []},
        {}, b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhola")
    check("respuesta ok usa 'detail' (no 'detalle')",
          "detail" in snap and "detalle" not in snap)
    check("snapshot usa 'redirect_not_followed' (no 'redirect_no_seguido')",
          "redirect_not_followed" in snap["snapshot"] and "redirect_no_seguido" not in snap["snapshot"])
    r = PX.egresar_intent({"schema": 1, "tipo": "http", "metodo": "GET", "scheme": "https",
                            "host": "x.com", "puerto": 443, "path": "/", "resumen": "x"})
    check("respuesta error usa 'blocked'/'detail' (no 'bloqueado'/'detalle')",
          r.get("blocked") is True and "detail" in r and "bloqueado" not in r and "detalle" not in r)


if __name__ == "__main__":
    test_intent_fields_frozen_v1()
    test_envelope_response_english_keys()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
