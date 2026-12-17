#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_proxy_daemon_frame.py — contrato del envelope IPC v1 de hcma-proxy (issue #184).

El daemon acepta el frame {v, intent, nonce, epoch, action_hash} (keys canónicas en inglés),
con fallback legacy a {epoca, hash_accion} (dual-accept), y falla cerrado si llegan ambos en el
mismo frame. Regresión del bug epoca/epoch (TypeError en el primer frame, ya corregido).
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


def _fake_egresar():
    capturado = {}

    def fake(intent, nonce=None, epoch=None, action_hash=None):
        capturado.update(nonce=nonce, epoch=epoch, action_hash=action_hash)
        return {"ok": True, "snapshot": {}}

    original = PROXY.egresar_intent
    PROXY.egresar_intent = fake
    return capturado, original


def test_canonical_english_keys():
    cap, orig = _fake_egresar()
    try:
        r = DA._atender_frame(None, {
            "v": 1, "intent": INTENT_HTTP, "nonce": "n1", "epoch": 7, "action_hash": "h1",
        })
    finally:
        PROXY.egresar_intent = orig
    check("frame canónico (epoch/action_hash) => ok", r.get("ok") is True)
    check("epoch llega al egreso", cap.get("epoch") == 7)
    check("action_hash llega al egreso", cap.get("action_hash") == "h1")


def test_legacy_spanish_fallback():
    cap, orig = _fake_egresar()
    try:
        r = DA._atender_frame(None, {
            "intent": INTENT_HTTP, "nonce": "n1", "epoca": 7, "hash_accion": "h1",
        })
    finally:
        PROXY.egresar_intent = orig
    check("fallback legacy (epoca/hash_accion) => ok (dual-accept)", r.get("ok") is True)
    check("epoca legacy se mapea a epoch", cap.get("epoch") == 7)
    check("hash_accion legacy se mapea a action_hash", cap.get("action_hash") == "h1")


def test_both_keys_fail_closed():
    r1 = DA._atender_frame(None, {"intent": INTENT_HTTP, "epoch": 7, "epoca": 8})
    check("epoch + epoca a la vez => blocked", r1.get("ok") is False and r1.get("blocked") is True)
    r2 = DA._atender_frame(None, {"intent": INTENT_HTTP, "action_hash": "a", "hash_accion": "b"})
    check("action_hash + hash_accion a la vez => blocked",
          r2.get("ok") is False and r2.get("blocked") is True)


def test_handle_frame_without_intent():
    r = DA._atender_frame(None, {"nonce": "n", "epoch": 1, "action_hash": "h"})
    check("frame sin intent => blocked fail-closed", r.get("blocked") is True and r.get("ok") is False)


if __name__ == "__main__":
    test_canonical_english_keys()
    test_legacy_spanish_fallback()
    test_both_keys_fail_closed()
    test_handle_frame_without_intent()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
