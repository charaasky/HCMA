#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Test de política de creación de skill: HITL (dictamen Fable 5.2).

La creación de una skill es decisión HUMANA. Ante la abstención del router ("abstener"), el
chat NO auto-crea: responde con el contenido del LLM (advisory) y el frontend ofrece el botón
"crear skill". Solo con señal explícita (body.crear_skill) se crea UNA candidata
(autor=modelo, unverified, no ejecutable).

Se valida:
  1) Sin señal explícita: abstención -> NO se emite crear_skill, NO hay skill nueva,
     procedencia=llm_unverified y el contenido es la respuesta real del LLM (no secuestrada).
  2) Con señal explícita (crear_skill=True): se crea UNA candidata unverified
     (procedencia=skill_creada).
"""
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
sys.path.insert(0, HERE)
sys.path.insert(0, SCRIPTS)

from sqlite_memory import HCMAMemoriaSQLite  # noqa: E402
import monitor_facade as MF  # noqa: E402
import memory_context as MC  # noqa: E402
import llm_gateway as LG  # noqa: E402


def _tmp():
    fd, p = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    return p


def _mock_openai_text(text):
    return lambda *a, **k: {"choices": [{"message": {"role": "assistant", "content": text}}],
                            "usage": {}}


def main():
    db = _tmp()
    m = HCMAMemoriaSQLite(db, crear_esquema=True)
    fachada = MF.MonitorFachada(m)
    MC.MEMORY_DB = db
    LG._conn = lambda: ("https://openrouter.ai/api/v1", "test-key", "openrouter")
    LG._forward_anthropic = lambda *a, **k: {"content": [{"type": "text", "text": "RESPUESTA_LLM"}], "usage": {}}
    LG._forward_google = lambda *a, **k: {"candidates": [{"content": {"parts": [{"text": "RESPUESTA_LLM"}]}}], "usageMetadata": {}}

    # Determinista: el router se abstiene (no hay skill canónica para el pedido).
    MC.resolve_skill = lambda q: ("abstener", "sin skill coincidente", [])

    crear_ops = []
    def _spy_write(op):
        crear_ops.append(op)
        return fachada.pedir(op)
    LG._write_monitor = _spy_write

    llm_calls = {"n": 0}
    def _count_openai(*a, **k):
        llm_calls["n"] += 1
        return {"choices": [{"message": {"role": "assistant", "content": "RESPUESTA_LLM"}}],
                "usage": {}}
    LG._forward_openai = _count_openai

    ok = True

    def check(nombre, cond, detalle=""):
        nonlocal ok
        ok &= cond
        print(f"  [{'OK' if cond else 'FALLA'}] {nombre}" + (f"  ({detalle})" if detalle else ""))

    def n_skills():
        return m.conn.execute("SELECT COUNT(*) FROM facts WHERE key LIKE 'skill:%'").fetchone()[0]

    # 1) SIN señal explícita: abstención no crea skill y responde con el contenido real del LLM.
    r = LG.chat_completions({"model": "test-model",
                             "messages": [{"role": "user", "content": "haceme un hola mundo en C"}],
                             "hcma_memory": True})
    sk = r.get("hcma_skill") or {}
    content = ((r.get("choices") or [{}])[0].get("message") or {}).get("content")
    check("sin señal: no se emite crear_skill",
          not any(op.get("tipo") == "crear_skill" for op in crear_ops) and n_skills() == 0,
          f"ops={[o.get('tipo') for o in crear_ops]} skills={n_skills()}")
    check("sin señal: abstener + advisory",
          sk.get("decision") == "abstener" and r.get("procedencia") == "llm_unverified",
          f"skill={sk} proc={r.get('procedencia')}")
    check("sin señal: responde el contenido del LLM (no secuestrado)",
          content == "RESPUESTA_LLM", f"content={content!r}")
    check("sin señal: exactamente una llamada LLM", llm_calls["n"] == 1, f"calls={llm_calls['n']}")

    # 2) CON señal explícita: se crea UNA candidata.
    crear_ops.clear()
    r2 = LG.chat_completions({"model": "test-model",
                              "messages": [{"role": "user", "content": "haceme un hola mundo en C"}],
                              "hcma_memory": True, "crear_skill": True})
    n_create = sum(1 for op in crear_ops if op.get("tipo") == "crear_skill")
    fact = m.current_raw("skill:" + r2.get("hcma_skill", {}).get("skill_id", ""))
    check("con señal: una sola candidata",
          n_create == 1 and n_skills() == 1 and r2.get("procedencia") == "skill_creada",
          f"crear={n_create} skills={n_skills()} proc={r2.get('procedencia')}")
    check("con señal: candidata unverified (autor=modelo, no ejecutable)",
          fact is not None and fact["verified"] is False and fact["authority"] is False
          and fact["fuente"] == "modelo",
          f"fact={fact and {k: fact[k] for k in ('verified','authority','fuente')}}")

    m.close()
    os.remove(db)
    print("\nRESULTADO:", "✔ skill HITL OK" if ok else "✘ hay fallas")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
