#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_proxy_daemon_frame.py — regresión del bug epoca/epoch en hcma_proxy_daemon._atender_frame.

El daemon leía frame['epoca'] y llamaba egresar_intent(..., epoca=...) pero la firma es
epoch=. Eso reventaba con TypeError y mataba al daemon en el primer frame. Este test prueba que
el frame viaja con 'epoca' (igual que proxy_client) y el daemon lo mapea a 'epoch' sin romper.
Exit 0 = OK, 1 = FAIL.
"""
import os
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import hcma_proxy as PROXY
import hcma_proxy_daemon as DA

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


INTENT_HTTP = {
    "schema": 1, "tipo": "http", "metodo": "GET", "scheme": "https",
    "host": "example.com", "puerto": 443, "path": "/",
}


def test_handle_frame_maps_legacy_epoch_to_epoch():
    capturado = {}

    def fake_egresar(intent, nonce=None, epoch=None, action_hash=None):
        capturado["nonce"] = nonce
        capturado["epoch"] = epoch
        capturado["hash_accion"] = action_hash
        return {"ok": True, "snapshot": {}}

    original = PROXY.egresar_intent
    PROXY.egresar_intent = fake_egresar
    try:
        r = DA._atender_frame(None, {
            "intent": INTENT_HTTP,
            "nonce": "n1",
            "epoca": 7,
            "hash_accion": "h1",
        })
    finally:
        PROXY.egresar_intent = original

    check("no lanza TypeError y devuelve ok", r.get("ok") is True)
    check("nonce llega al egreso", capturado.get("nonce") == "n1")
    check("epoca del frame se mapea a epoch", capturado.get("epoch") == 7)
    check("hash_accion llega al egreso", capturado.get("hash_accion") == "h1")


def test_handle_frame_without_intent():
    r = DA._atender_frame(None, {"nonce": "n", "epoca": 1, "hash_accion": "h"})
    check("frame sin intent => bloqueado fail-closed", r.get("bloqueado") is True and r.get("ok") is False)


if __name__ == "__main__":
    test_handle_frame_maps_legacy_epoch_to_epoch()
    test_handle_frame_without_intent()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
