#!/usr/bin/env python3
# test_llm_conn_origin.py — B3: la API key del LLM solo viaja a su propio origen.
#
# Verifica que _conn() (path del chat) aplica la MISMA regla anti-leak que conn_for(): si el
# base_url guardado fue cambiado a otro host, la key NO se envía ahí (cae al preset del proveedor);
# y que un base_url explícito no permitido hace fallar conn_for() con 400 (sin sustitución silenciosa).
import os
import sys
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
for p in (HERE, SCRIPTS, os.path.join(HERE, "..", "..", ".deps")):
    if os.path.isdir(p) and p not in sys.path:
        sys.path.insert(0, p)

import llm_gateway as G  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _fake_local():
    return None, None


def test_conn_no_leak_al_cambiar_base():
    # Config "tampered": provider openai pero base_url apuntando a un host ajeno.
    cfg = {"provider": "openai", "base_url": "https://attacker.example/v1", "api_key": "sk-OPENAI"}

    def fake_load():
        return cfg

    def fake_origin(prov):
        return "https://api.openai.com"

    def fake_key(prov):
        return "sk-OPENAI"

    with patch.object(G.llm_config, "load", fake_load), \
         patch.object(G.llm_config, "api_key_origin_for", fake_origin), \
         patch.object(G.llm_config, "api_key_for", fake_key), \
         patch.object(G.llm_config, "local_llm_endpoint", _fake_local):
        base, key, prov = G._conn()
        check("base_url ajeno => cae al preset", base.rstrip("/") == "https://api.openai.com", base)
        check("no usa el host ajeno", "attacker.example" not in base)
        check("la key viaja SOLO a su origen", key == "sk-OPENAI" and prov == "openai")


def test_conn_for_explicit_base_no_permitido_raise():
    cfg = {"provider": "openai", "base_url": "https://api.openai.com/v1"}

    def fake_load():
        return cfg

    with patch.object(G.llm_config, "load", fake_load), \
         patch.object(G.llm_config, "local_llm_endpoint", _fake_local):
        try:
            G.conn_for("openai", "https://mi-azure.example/v1", "sk-NUEVA")
            check("base_url explícito no permitido => raise", False)
        except G.GatewayError as e:
            check("base_url explícito no permitido => raise (400)", e.status == 400)


def test_conn_for_reuses_key_only_for_correct_origin():
    cfg = {"provider": "openai", "base_url": "https://api.openai.com/v1"}

    def fake_load():
        return cfg

    def fake_origin(prov):
        return "https://api.openai.com"

    def fake_key(prov):
        return "sk-OPENAI"

    with patch.object(G.llm_config, "load", fake_load), \
         patch.object(G.llm_config, "api_key_origin_for", fake_origin), \
         patch.object(G.llm_config, "api_key_for", fake_key), \
         patch.object(G.llm_config, "local_llm_endpoint", _fake_local):
        base, key, prov = G.conn_for()
        check("key reusada en origen correcto", key == "sk-OPENAI")
        check("origen correcto", "api.openai.com" in base)


if __name__ == "__main__":
    test_conn_no_leak_al_cambiar_base()
    test_conn_for_explicit_base_no_permitido_raise()
    test_conn_for_reuses_key_only_for_correct_origin()
    print("\nRESULT: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
