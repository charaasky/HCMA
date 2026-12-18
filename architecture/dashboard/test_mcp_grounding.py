#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_mcp_grounding.py — regresión del grounding MCP (M4).

Verifica que la señal `body["mcp"]` en `chat_completions`:
  1. inyecta el bloque de evidencia externa (NO memoria) antes del LLM,
  2. marca `procedencia = "llm_grounded_mcp"` y expone `hcma_mcp` (resumen, sin valores),
  3. EXCLUYE la respuesta de la cache advisory (no lookup ni cache_candidate).

Y que `memory_context.mcp_block` renderiza los registros proyectados como evidencia NO verificada.
Exit 0 = OK, 1 = FAIL.
"""
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
sys.path.insert(0, HERE)
sys.path.insert(0, SCRIPTS)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import monitor_facade as MF  # noqa: E402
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


# ── unit: mcp_block ──────────────────────────────────────────────────────────
def test_mcp_block():
    ev = [{"server_id": "proveedor-docs", "tool": "search_docs",
           "records": [{"nombre": "Manual", "precio": 12.5, "activo": True}]}]
    blk = MC.mcp_block(ev)
    check("mcp_block: header servidor/herramienta",
          "proveedor-docs" in blk and "search_docs" in blk, blk)
    check("mcp_block: registros proyectados", "Manual" in blk and "12.5" in blk, blk)
    check("mcp_block: declara evidencia NO verificada", "NO verificada" in blk, blk)
    check("mcp_block: vacío => ''", MC.mcp_block([]) == "" and MC.mcp_block(None) == "")
    # defensivo: items no-dict se saltean sin romper
    check("mcp_block: tolera items no-dict",
          MC.mcp_block(["basura", {"server_id": "s", "tool": "t", "records": [{"a": 1}]}]) != "")


# ── integración: grounding en chat_completions ───────────────────────────────
def test_grounding_in_chat():
    db = _tmp()
    m = HCMAMemorySQLite(db, create_schema=True)
    facade = MF.MonitorFacade(m)
    MC.MEMORY_DB = db
    LG._conn = lambda: ("https://openrouter.ai/api/v1", "test-key", "openrouter")
    LG._forward_anthropic = lambda *a, **k: {"content": [{"type": "text", "text": "RESPUESTA_LLM"}], "usage": {}}
    LG._forward_google = lambda *a, **k: {"candidates": [{"content": {"parts": [{"text": "RESPUESTA_LLM"}]}}], "usageMetadata": {}}
    LG._write_monitor = facade.request
    # El router de skills se abstiene (no hay skill canónica); no interfiere.
    MC.resolve_skill = lambda q: ("abstener", "sin skill coincidente", [])

    sent_bodies = []
    def _spy_openai(base, key, body):
        sent_bodies.append(body)
        return {"choices": [{"message": {"role": "assistant", "content": "RESPUESTA_LLM"}}], "usage": {}}
    LG._forward_openai = _spy_openai

    ev = [{"server_id": "proveedor-docs", "tool": "search_docs",
           "records": [{"nombre": "Manual", "precio": 12.5, "activo": True}]}]

    # 1) CON mcp: grounded, no cacheable
    r = LG.chat_completions({"model": "test-model",
                             "messages": [{"role": "user", "content": "haceme un hola mundo en C"}],
                             "hcma_memory": True, "mcp": ev})
    check("grounded: procedencia = llm_grounded_mcp", r.get("procedencia") == "llm_grounded_mcp",
          r.get("procedencia"))
    check("grounded: hcma_mcp resume (server/tool + n_records, sin valores)",
          r.get("hcma_mcp") == [{"server_id": "proveedor-docs", "tool": "search_docs", "n_records": 1}],
          r.get("hcma_mcp"))
    check("grounded: NO genera cache_candidate", "cache_candidate" not in r)
    sysmsg = (sent_bodies[-1].get("messages") or [{}])[0].get("content") or ""
    check("grounded: bloque MCP inyectado antes del LLM",
          "proveedor-docs" in sysmsg and "search_docs" in sysmsg and "Manual" in sysmsg, sysmsg[:200])

    # 2) SIN mcp (control): advisory normal, cacheable
    sent_bodies.clear()
    r2 = LG.chat_completions({"model": "test-model",
                              "messages": [{"role": "user", "content": "haceme un hola mundo en C"}],
                              "hcma_memory": True})
    check("control: procedencia = llm_unverified", r2.get("procedencia") == "llm_unverified",
          r2.get("procedencia"))
    check("control: sin hcma_mcp", "hcma_mcp" not in r2)

    m.close()
    os.remove(db)


# ── superficie del gateway: mcp no es inyectable por clientes no gobernados ────────────
def test_gateway_surface():
    import hcma_respcache as RC
    # no_user_gateway descarta mcp: el endpoint /v1 (gateway key, sin sesión) no puede inyectar
    # evidencia externa ni falsificar procedencia=llm_grounded_mcp.
    clean = LG.no_user_gateway({"usuario": "mauro",
                                "mcp": [{"server_id": "s", "tool": "t", "records": []}]})
    check("no_user_gateway: fuerza usuario='' y descarta mcp",
          clean.get("usuario") == "" and "mcp" not in clean, clean)
    # eligible() rechaza turns con mcp (defensa en profundidad; un caller no debe cachear grounding).
    body = {"messages": [{"role": "user", "content": "hola"}],
            "mcp": [{"server_id": "s", "tool": "t", "records": []}]}
    resp = {"choices": [{"message": {"role": "assistant", "content": "respuesta"},
                         "finish_reason": "stop"}]}
    ok, reason = RC.eligible(body, resp, "hola")
    check("eligible: rechaza body con mcp", ok is False and "grounding" in reason, (ok, reason))


if __name__ == "__main__":
    test_mcp_block()
    test_grounding_in_chat()
    test_gateway_surface()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
