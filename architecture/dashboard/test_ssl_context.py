#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_ssl_context.py — el dashboard NO debe degradar a HTTP plano si falla el TLS (fail-closed).

Regresión: _ssl_context() devolvía None si fallaba la carga/generación del certificado, y el
server seguía en HTTP plano sin HCMA_DASH_NO_TLS=1. Ahora debe ABORTAR (RuntimeError).
Exit 0 = OK, 1 = FAIL.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import app  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def main():
    # opt-out explícito (dev/tests) sigue permitiendo HTTP plano
    os.environ["HCMA_DASH_NO_TLS"] = "1"
    check("HCMA_DASH_NO_TLS=1 => None (HTTP plano intencional)", app._ssl_context() is None)
    os.environ.pop("HCMA_DASH_NO_TLS", None)

    # quitar cert/key previos para forzar el camino de generación
    cert = os.path.join(app.HERE, "hcma-dashboard.crt")
    key = os.path.join(app.HERE, "hcma-dashboard.key")
    for p in (cert, key):
        if os.path.exists(p):
            os.remove(p)

    # forzar fallo de openssl: debe ABORTAR (RuntimeError), no devolver None
    real_run = app.subprocess.run
    app.subprocess.run = lambda *a, **k: (_ for _ in ()).throw(OSError("simulated openssl failure"))
    try:
        raised = False
        try:
            app._ssl_context()
        except RuntimeError:
            raised = True
        check("openssl falla => RuntimeError (fail-closed, NO HTTP plano)", raised)
    finally:
        app.subprocess.run = real_run

    print(f"\nRESULT: {len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
