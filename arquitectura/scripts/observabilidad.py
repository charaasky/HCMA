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
import re
import time
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_RE_SECRETOS = [
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1***"),
    (re.compile(r"(?i)((?:api[_-]?key|key|token|password|passwd|secret|x-api-key)[\"']?\s*[=:]\s*[\"']?)[^\"'\s,;]{4,}"), r"\1***"),
    (re.compile(r"\b(sk|rk|pk|gsk|AIza)[-_A-Za-z0-9]{12,}"), "***"),
]

_SENSITIVE_QS_KEYS = {"key", "api_key", "token", "access_token", "password", "passwd", "secret"}


def _redact_url_query(texto):
    s = str(texto or "")
    try:
        p = urlsplit(s)
    except Exception:
        return s
    if not p.scheme or not p.netloc or not p.query:
        return s
    try:
        pairs = parse_qsl(p.query, keep_blank_values=True)
        q2 = []
        for k, v in pairs:
            if str(k).lower() in _SENSITIVE_QS_KEYS:
                q2.append((k, "***"))
            else:
                q2.append((k, v))
        return urlunsplit((p.scheme, p.netloc, p.path, urlencode(q2), p.fragment))
    except Exception:
        return s


def _redact_text(texto, maxlen=2000):
    t = _redact_url_query(str(texto or ""))
    for rx, rep in _RE_SECRETOS:
        t = rx.sub(rep, t)
    return t[:maxlen]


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
            "error": _redact_text(error, maxlen=2000),
            "contexto": _redact_text(contexto, maxlen=2000),
        }, ensure_ascii=False)
        with open(path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


def leer_errores(ledger=None, limit=100):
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
