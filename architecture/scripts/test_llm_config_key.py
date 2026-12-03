#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_llm_config_key.py — hallazgo 15: la master key no se regenera en silencio.

Verifica que un archivo de master key con largo incorrecto (0 bytes por un crash entre truncado
y write, o truncado) FALLA con error explícito en vez de regenerar la clave (que perdería el
acceso a lo cifrado con InvalidTag), y que la creación es atómica y produce 32 bytes.
"""
import os
import sys
import tempfile

_TMP = tempfile.mkdtemp(prefix="hcma_llm_key_")
os.environ["HCMA_LLM_KEY"] = os.path.join(_TMP, "llm_config.key")

DASH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "dashboard")
if DASH not in sys.path:
    sys.path.insert(0, DASH)

import llm_config as LC  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def test_master_key():
    key_path = os.environ["HCMA_LLM_KEY"]

    # 1) archivo vacío (crash tras O_TRUNC de la implementación vieja) => error explícito, no regen
    with open(key_path, "wb") as f:
        f.write(b"")
    try:
        LC._master_key()
        check("archivo vacío => RuntimeError explícito", False)
    except RuntimeError as e:
        check("archivo vacío => RuntimeError explícito", "no se regenera" in str(e), str(e))

    # 2) archivo truncado (largo != 32) => error explícito
    with open(key_path, "wb") as f:
        f.write(b"corto")
    try:
        LC._master_key()
        check("archivo truncado => RuntimeError explícito", False)
    except RuntimeError:
        check("archivo truncado => RuntimeError explícito", True)

    # 3) sin archivo => crea atómicamente 32 bytes (0600)
    os.unlink(key_path)
    k = LC._master_key()
    check("crea master key de 32 bytes", len(k) == 32, str(len(k)))
    mode = os.stat(key_path).st_mode & 0o777
    check("master key queda 0600", mode == 0o600, oct(mode))
    # idempotente: misma key al releer
    k2 = LC._master_key()
    check("idempotente (misma key al releer)", k == k2)


if __name__ == "__main__":
    test_master_key()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
