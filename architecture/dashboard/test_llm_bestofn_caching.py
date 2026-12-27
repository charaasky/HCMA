#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_llm_bestofn_caching.py — Tramo 2: prefijo estable (KV-cache) + Best-of-N sobre verificadores.

Cubre:
  1) prefijo byte-estable (STABLE_HEAD + sort_facts + _assemble_system)
  2) captura de métricas de prompt-cache (_cache_info / hcma_prompt_cache)
  3) response_format estructurado (json_schema vs json_object)
  4) bucle Best-of-N (early-exit, reintento por fallo de contenido, aborto por gobernanza, tope N, timeout)
  5) E2E real del carril calculator (bwrap) vía best_of_n_calculation

Exit 0 = OK, 1 = FAIL.
"""
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
for p in (HERE, SCRIPTS):
    if p not in sys.path:
        sys.path.insert(0, p)

import llm_gateway as LG  # noqa: E402
import _gateway_verifiers as GV  # noqa: E402
import _gateway_transport as GT  # noqa: E402
import memory_context as MC  # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


# ── 1) prefijo estable + orden determinista de hechos ─────────────────────────────
def test_stable_prefix():
    head = MC.stable_head()
    check("stable_head es constante (string no vacío)", isinstance(head, str) and len(head) > 100)
    check("stable_head byte-estable (llamada repetida == misma cadena)", MC.stable_head() == head)
    check("MEMORY_SEPARATOR fijo", MC.MEMORY_SEPARATOR == "--- CONTEXT ---")

    facts = [
        {"key": "zeta", "value": "1", "fuente": "usuario", "version": 3},
        {"key": "alpha", "value": "2", "fuente": "usuario", "version": 1},
        {"key": "beta", "value": "3", "fuente": "usuario", "version": 2},
    ]
    s = MC.sort_facts(facts)
    check("sort_facts ordena por key",
          [f["key"] for f in s] == ["alpha", "beta", "zeta"], s)

    blk = MC.context_block(facts)
    check("context_block ordena hechos (alpha antes que zeta)",
          blk.index("alpha") < blk.index("zeta"), blk)

    body = {"messages": [{"role": "user", "content": "hola"}]}
    mem = MC.context_block(facts)
    vol = ["VOLATIL"]
    a1 = LG._assemble_system(body, mem, vol)
    a2 = LG._assemble_system(body, mem, vol)
    sys1 = a1["messages"][0]["content"]
    sys2 = a2["messages"][0]["content"]
    check("_assemble_system: system[0] único y role=system",
          len(a1["messages"]) == 2 and a1["messages"][0]["role"] == "system")
    check("_assemble_system byte-estable (misma entrada == misma salida)", sys1 == sys2)
    check("head primero → separador → memoria → volátil",
          sys1.startswith(MC.stable_head())
          and MC.MEMORY_SEPARATOR in sys1
          and sys1.index("alpha") < sys1.index("VOLATIL"))

    # sin bloques -> passthrough (prompt del cliente intacto, p.ej. extract_facts)
    body_sys = {"messages": [{"role": "system", "content": "PROMPT_CLIENTE"},
                             {"role": "user", "content": "x"}]}
    passthrough = LG._assemble_system(body_sys, None, [])
    check("sin bloques -> body sin cambios (prompt del cliente intacto)",
          passthrough["messages"][0]["content"] == "PROMPT_CLIENTE")

    with_client = LG._assemble_system(body_sys, mem, [])
    c = with_client["messages"][0]["content"]
    check("cliente system al final (después de memoria)",
          c.index("PROMPT_CLIENTE") > c.index("alpha"), c[:120])


# ── 2) captura de métricas de prompt-cache ────────────────────────────────────────
def test_prompt_cache_capture():
    r = GT._from_openai({"choices": [{"message": {"content": "ok"}}],
                         "usage": {"prompt_tokens": 10, "completion_tokens": 2,
                                   "prompt_tokens_details": {"cached_tokens": 7}}}, "m")
    check("openai cached_tokens -> hcma_prompt_cache",
          r.get("hcma_prompt_cache", {}).get("cached_tokens") == 7, r)

    r2 = GT._from_openai({"choices": [{"message": {"content": "ok"}}],
                          "timings": {"cache_n": 5, "prompt_n": 12}}, "m")
    check("llama-server cache_n -> hcma_prompt_cache",
          r2.get("hcma_prompt_cache", {}).get("cache_n") == 5, r2)

    r3 = GT._from_openai({"choices": [{"message": {"content": "ok"}}], "usage": {}}, "m")
    check("sin métricas de cache -> sin hcma_prompt_cache", "hcma_prompt_cache" not in r3)

    ra = GT._from_anthropic({"content": [{"type": "text", "text": "ok"}],
                             "usage": {"input_tokens": 8, "output_tokens": 1,
                                       "cache_read_input_tokens": 3}}, "m")
    check("anthropic cache_read -> hcma_prompt_cache",
          ra.get("hcma_prompt_cache", {}).get("cache_read_input_tokens") == 3, ra)


def test_cache_prompt_forward():
    orig = GT._post
    captured = {}

    def fake_post(url, headers, body):
        captured["body"] = body
        return {"choices": [], "usage": {}}

    GT._post = fake_post
    try:
        GT._forward_openai("http://127.0.0.1:8080/v1", "k", {"model": "local", "messages": []})
        check("llama-server local -> cache_prompt: true",
              captured["body"].get("cache_prompt") is True, captured["body"])
        captured.clear()
        GT._forward_openai("https://openrouter.ai/api/v1", "k", {"model": "m", "messages": []})
        check("openrouter -> sin cache_prompt", "cache_prompt" not in captured["body"], captured["body"])
    finally:
        GT._post = orig


# ── 3) response_format estructurado ─────────────────────────────────##############
def test_structured_json_format():
    os.environ.pop("HCMA_STRUCTURED_JSON", None)
    # default: json_object (backends OpenAI/OpenRouter exigen strict en json_schema)
    f = GV._structured_json_format("x", {"type": "object"})
    check("default -> json_object (fallback amplio)", f == {"type": "json_object"}, f)
    # llama-server (prefer_schema=True) -> json_schema (llguidance)
    f2 = GV._structured_json_format("x", {"type": "object"}, prefer_schema=True)
    check("prefer_schema (llama-server) -> json_schema",
          f2.get("type") == "json_schema" and f2["json_schema"]["name"] == "x", f2)
    # env fuerza json_schema
    os.environ["HCMA_STRUCTURED_JSON"] = "json_schema"
    f3 = GV._structured_json_format("x", {"type": "object"})
    check("HCMA_STRUCTURED_JSON=json_schema -> json_schema", f3.get("type") == "json_schema", f3)
    # env fuerza json_object (incluso con prefer_schema)
    os.environ["HCMA_STRUCTURED_JSON"] = "json_object"
    f4 = GV._structured_json_format("x", {"type": "object"}, prefer_schema=True)
    check("HCMA_STRUCTURED_JSON=json_object -> json_object (pisa prefer_schema)",
          f4 == {"type": "json_object"}, f4)
    os.environ.pop("HCMA_STRUCTURED_JSON", None)


# ── 4) bucle Best-of-N (fake verifier) ────────────────────────────────────────────
def test_best_of_n_verify_fake():
    # early-exit al primer válido
    calls = []

    def v(ev):
        calls.append(ev)
        return {"ok": True, "proof_digest": "d"}

    r = GV.best_of_n_verify([1, 2, 3], v, n=3)
    check("early-exit: 1 intento y ok", r["ok"] is True and r["intentos"] == 1 and calls == [1], r)

    # reintento por fallo de contenido (no-gobernanza)
    seq = iter([{"ok": False, "why": "verifier_sandbox_error: CalcError"},
                {"ok": True, "proof_digest": "d"}])
    r2 = GV.best_of_n_verify([1, 2], lambda ev: next(seq), n=2)
    check("fallo de contenido -> reintenta y gana en el 2º",
          r2["ok"] is True and r2["intentos"] == 2, r2)

    # aborto por gobernanza (un candidato distinto nunca lo arregla)
    seen = []

    def gov(ev):
        seen.append(ev)
        return {"ok": False, "why": "verifier_not_active"}

    r3 = GV.best_of_n_verify([1, 2, 3], gov, n=3)
    check("aborta en gobernanza (sin reintento)",
          r3["ok"] is False and r3["abort"] is True and r3["intentos"] == 1 and seen == [1], r3)

    # tope duro N
    n_seen = []

    def always_fail(ev):
        n_seen.append(ev)
        return {"ok": False, "why": "verifier_sandbox_error"}

    r4 = GV.best_of_n_verify(list(range(10)), always_fail, n=3)
    check("tope N=3 (aunque haya 10 candidatos)",
          r4["ok"] is False and r4["intentos"] == 3 and n_seen == [0, 1, 2], r4)

    # timeout global
    def slow(ev):
        time.sleep(0.2)
        return {"ok": False, "why": "verifier_sandbox_error"}

    r5 = GV.best_of_n_verify([1, 2, 3], slow, n=3, timeout=0.1)
    check("timeout global", r5["ok"] is False and r5["why"] == "best_of_n_timeout", r5)

    # verify_fn que lanza excepción -> se trata como fallo de contenido (no aborta)
    r6 = GV.best_of_n_verify([1, 2], lambda ev: (_ for _ in ()).throw(RuntimeError()), n=2)
    check("verify_fn que lanza -> fallo de contenido (exhausted, no crash)",
          r6["ok"] is False and r6["why"] == "best_of_n_exhausted", r6)


# ── generación de candidatos (dedupe + descarte) ─────────────────────────────────
def test_generate_candidates_dedup():
    orig = GV._decompose_calculation
    seq = iter([
        {"es_calculo": True, "inputs": {"a": 1}, "formulas": [{"name": "x", "expr": "a"}]},
        {"es_calculo": True, "inputs": {"a": 1}, "formulas": [{"name": "x", "expr": "a"}]},  # dup
        {"es_calculo": False},
        {"es_calculo": True, "inputs": {"a": 2}, "formulas": [{"name": "y", "expr": "a"}]},
        None,
    ])
    GV._decompose_calculation = lambda q, m, temperature=0.0: next(seq)
    try:
        cands = GV._generate_candidates("q", "m", 5)
        check("dedupe + descarta es_calculo=False/None", len(cands) == 2, cands)
    finally:
        GV._decompose_calculation = orig


# ── 5) E2E real del carril calculator (bwrap) ─────────────────────────────────────
def test_best_of_n_e2e_calculator():
    fd, db = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    m = HCMAMemorySQLite(db)
    old_db = MC.MEMORY_DB
    old_env = os.environ.get("HCMA_BEST_OF_N")
    orig = GV._decompose_calculation
    try:
        m.register_verifier("verifier:calculator", "pin-1", "bwrap", [], author="g")
        MC.MEMORY_DB = db
        os.environ["HCMA_BEST_OF_N"] = "3"
        seq = iter([
            # 1) inválido (a+b sin inputs -> sandbox rechaza) → reintenta
            {"es_calculo": True, "inputs": {},
             "formulas": [{"name": "mala", "expr": "a + b", "unit": ""}]},
            # 2) válido (2+3=5) → early-exit
            {"es_calculo": True, "inputs": {"a": 2, "b": 3},
             "formulas": [{"name": "suma", "expr": "a+b", "unit": ""}]},
        ])
        GV._decompose_calculation = lambda q, m, temperature=0.0: next(seq)
        r = GV.best_of_n_calculation("cuanto es 2+3", "test-model", user="mauro", alcance="privado")
        check("E2E: gana el candidato válido", r.get("ok") is True, r)
        check("E2E: intentos = 2 (1 fallo + 1 ok)", r.get("intentos") == 2, r.get("intentos"))
        check("E2E: spec ganador = suma",
              (r.get("spec") or {}).get("formulas", [{}])[0].get("name") == "suma", r)
        check("E2E: fuente calculator", r.get("fuente") == "verifier:calculator", r)
    finally:
        GV._decompose_calculation = orig
        MC.MEMORY_DB = old_db
        if old_env is None:
            os.environ.pop("HCMA_BEST_OF_N", None)
        else:
            os.environ["HCMA_BEST_OF_N"] = old_env
        m.close()
        os.remove(db)


if __name__ == "__main__":
    test_stable_prefix()
    test_prompt_cache_capture()
    test_cache_prompt_forward()
    test_structured_json_format()
    test_best_of_n_verify_fake()
    test_generate_candidates_dedup()
    test_best_of_n_e2e_calculator()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
