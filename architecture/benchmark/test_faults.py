#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_faults.py — regresión de inyección de fallos (fail-closed) + costo.

Valida que cada fallo corrompe el store y que `verify()` (tamper-evidence) LO DETECTA, y que el
costo se computa desde la tabla de precios pineada.
Exit 0 = OK, 1 = FAIL.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import faults as FT  # noqa: E402
from metrics import cost_usd, load_prices  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _has_type(v, t):
    return any(p.get("tipo") == t for p in v.get("problemas", []))


def test_store_tamper():
    m = FT.fresh_store()
    inj = FT.inject_store_tamper(m)
    v = FT.verify_fail_closed(m)
    m.close()
    check("store_tamper detectado", inj["injected"] and not v["ok"] and _has_type(v, "fact_payload_divergente"))


def test_chain_break():
    m = FT.fresh_store()
    inj = FT.inject_chain_break(m)
    v = FT.verify_fail_closed(m)
    m.close()
    check("chain_break detectado", inj["injected"] and not v["ok"] and _has_type(v, "cadena_rota"))


def test_clean_store():
    m = FT.fresh_store()
    v = FT.verify_fail_closed(m)
    m.close()
    check("store limpio verifica ok", v["ok"] is True)


def test_cost_usd():
    prices = {"default_model": "m", "models": {"m": {"input_per_1k_tokens": 3.0, "output_per_1k_tokens": 15.0}}}
    c = cost_usd({"prompt": 1000, "completion": 1000}, prices, "m")
    check("cost_usd = 3*1 + 15*1 = 18", c == 18.0, c)
    check("sin tabla de precios => None", cost_usd({"prompt": 10, "completion": 10}, {}) is None)


def main():
    test_store_tamper()
    test_chain_break()
    test_clean_store()
    test_cost_usd()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
