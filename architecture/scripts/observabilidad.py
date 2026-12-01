#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Observabilidad mínima: ledger de errores/eventos en JSON-lines, por componente.

Un registro por línea: {ts, componente, nivel, error, contexto}. Apend-only y legible
por el dashboard vía /api/errores. No es un tracing completo: es el piso honesto para
dejar de estar ciego a los errores que hoy se tragan (except ... pass) o se pierden
en stderr sin estructura.

El ledger se configura por componente:
  - parámetro `ledger`, o
  - env `HCMA_ERROR_LEDGER`.
Sin ledger configurado, `registrar_error` es un no-op (honesto: no instrumentado).

Cada función NUNCA lanza (fail-open): observar no puede romper lo observado.
"""
import json
import os
import time


def _ledger_path(ledger=None):
    return ledger or os.environ.get("HCMA_ERROR_LEDGER", "")


def registrar_error(componente, error, contexto="", ledger=None, nivel="error"):
    """Append-only: una línea JSON al ledger. Fail-open: nunca lanza."""
    path = _ledger_path(ledger)
    if not path:
        return
    try:
        line = json.dumps({
            "ts": time.time(),
            "componente": componente,
            "nivel": nivel,
            "error": str(error),
            "contexto": str(contexto)[:2000],
        }, ensure_ascii=False)
        with open(path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


def read_errores(ledger=None, limit=100):
    """Últimas `limit` líneas del ledger, como lista de dicts (más recientes al final)."""
    path = _ledger_path(ledger)
    if not path or not os.path.exists(path):
        return []
    out = []
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except Exception:
                    continue
    except Exception:
        return []
    return out[-limit:]
