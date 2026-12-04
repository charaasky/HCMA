#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_gateway_quota.py — issue #31: gateway /v1 sin cuotas/rate-limit y TypeError por non-ASCII.

Verifica:
  1. un Bearer token NO-ASCII no crashea (compare_digest en bytes) y devuelve 401.
  2. el rate-limit por IP devuelve 429 tras superar el tope (no quema crédito ilimitado).
  3. _cap_max_tokens acota max_tokens (anti credit-burn).
Exit 0 = OK, 1 = FAIL.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import app  # noqa: E402
import llm_config  # noqa: E402
import llm_gateway  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _gateway(ip, auth_header):
    h = app.Handler.__new__(app.Handler)
    h.client_address = (ip, 12345)
    h.headers = {"Authorization": auth_header}
    captured = {}
    h._send = lambda status, payload, cookie=None: captured.update(status=status, payload=payload)
    ok = h._gateway_authorized()
    return ok, captured


def main():
    KEY = "correct-gateway-key-123"
    orig_gateway_key = llm_config.gateway_key
    llm_config.gateway_key = lambda: KEY

    try:
        # 1) non-ASCII token -> 401 (no crash).
        ok, cap = _gateway("10.0.0.1", "Bearer caféñotoken")
        check("token non-ASCII -> 401 (sin TypeError)", ok is False and cap.get("status") == 401, cap)

        # 2) token válido -> autorizado.
        ok, cap = _gateway("10.0.0.2", "Bearer " + KEY)
        check("token válido -> autorizado", ok is True, cap)

        # 3) rate-limit por IP: 2 permitidos, el 3º es 429.
        app._GATEWAY_RATE_IP.clear()
        app._GATEWAY_RATE_ALL.clear()
        app._GATEWAY_RATE_PER_IP = 2
        app._GATEWAY_RATE_GLOBAL = 1000000
        r1, _ = _gateway("203.0.113.7", "Bearer " + KEY)
        r2, _ = _gateway("203.0.113.7", "Bearer " + KEY)
        r3, cap3 = _gateway("203.0.113.7", "Bearer " + KEY)
        check("rate-limit por IP: 2 ok y el 3º 429",
              r1 is True and r2 is True and r3 is False and cap3.get("status") == 429, cap3)
    finally:
        llm_config.gateway_key = orig_gateway_key
        app._GATEWAY_RATE_IP.clear()
        app._GATEWAY_RATE_ALL.clear()

    # 4) cap de max_tokens.
    capped = llm_gateway._cap_max_tokens({"max_tokens": 1000000})
    check("max_tokens acotado", capped["max_tokens"] == llm_gateway._GATEWAY_MAX_TOKENS, capped)
    untouched = llm_gateway._cap_max_tokens({"model": "x"})
    check("max_tokens ausente se preserva", untouched == {"model": "x"}, untouched)

    print(f"\nRESULT: {len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
