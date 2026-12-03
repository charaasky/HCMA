#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Test de la verificación híbrida (paper 1): el LLM propone, un script determinista valida.

Cubre:
  1) _verificador_conteo: content "2" vs cuenta correcta 3 -> fallo; "3" -> ok; sin número -> None.
  2) _verificar_respuesta: agrega 'fallo' si algún verificador falla.
  3) _llm_con_verificacion: reintenta hasta n_max; si el LLM corrige -> ok; si no -> agotado.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
sys.path.insert(0, HERE)
sys.path.insert(0, SCRIPTS)

import llm_gateway as LG  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    if cond:
        print(f"  ✅ {name}")
    else:
        print(f"  ❌ {name}  {detail}")
        FAIL.append(name)


def _mock(content):
    return {"choices": [{"message": {"role": "assistant", "content": content}}], "usage": {}}


# 1) verificador de conteo
check("verificador: '2' vs cuenta 3 -> fallo",
      LG._verificador_conteo("¿cuántas r hay en strawberry?", "la respuesta es 2") == "fallo")
check("verificador: '3' vs cuenta 3 -> ok",
      LG._verificador_conteo("¿cuántas r hay en strawberry?", "la respuesta es 3") == "ok")
check("verificador: sin número -> None",
      LG._verificador_conteo("¿cuántas r hay en strawberry?", "no sé") is None)
check("verificador: query no-conteo -> None",
      LG._verificador_conteo("¿qué es la entropía?", "la entropía es...") is None)

# 2) _verificar_respuesta
check("_verificar_respuesta: fallo domina", LG._verificar_respuesta("¿cuántas r hay en strawberry?", "son 2") == "fallo")
check("_verificar_respuesta: ok", LG._verificar_respuesta("¿cuántas r hay en strawberry?", "son 3") == "ok")
check("_verificar_respuesta: sin aplicable -> None", LG._verificar_respuesta("¿qué es la entropía?", "...") is None)

# 3) _llm_con_verificacion
base, key, provider, model = "https://x", "k", "openrouter", "m"
q = "¿cuántas r hay en strawberry?"

# 3a) LLM siempre equivocado -> agotado en n_max
LG._forward_llm = lambda *a, **k: _mock("son 2")
resp, verd, ints = LG._llm_con_verificacion(base, key, provider, {"messages": [{"role": "user", "content": q}]}, model, q, n_max=2)
check("llm siempre '2' -> agotado", verd == "fallo" and ints == 2, f"verd={verd} ints={ints}")

# 3b) LLM corrige en el 2º intento -> ok
seq = iter(["son 2", "son 3"])
LG._forward_llm = lambda *a, **k: _mock(next(seq))
resp, verd, ints = LG._llm_con_verificacion(base, key, provider, {"messages": [{"role": "user", "content": q}]}, model, q, n_max=2)
check("llm corrige -> ok (2 intentos)", verd == "ok" and ints == 2, f"verd={verd} ints={ints}")

# 3c) LLM correcto a la primera -> ok (1 intento)
LG._forward_llm = lambda *a, **k: _mock("son 3")
resp, verd, ints = LG._llm_con_verificacion(base, key, provider, {"messages": [{"role": "user", "content": q}]}, model, q, n_max=2)
check("llm correcto -> ok (1 intento)", verd == "ok" and ints == 1, f"verd={verd} ints={ints}")

# 3d) query sin verificador aplicable -> None (1 llamada)
LG._forward_llm = lambda *a, **k: _mock("respuesta genérica")
resp, verd, ints = LG._llm_con_verificacion(base, key, provider, {"messages": [{"role": "user", "content": "¿qué es la entropía?"}]}, model, "¿qué es la entropía?", n_max=2)
check("sin verificador -> None (1 llamada)", verd is None and ints == 1, f"verd={verd} ints={ints}")

print(f"\nRESULTADO: {len(FAIL)} FAIL")
sys.exit(1 if FAIL else 0)
