#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_request_egress_gate.py — test del GATE EN LÍNEA de pedir_egreso (hito 3).

Verifica el P0-1 (dictamen Fable hito 2): el camino al cable NO opera sin autorización humana
vigente atada al hash del intent, consumida atómicamente antes de reenviar. Sin autorización
=> bloqueado. Con autorización => pasa el gate (y luego reenvía al proxy, que aquí NO corre,
devolviendo 'proxy inalcanzable' — lo que prueba es que LLEGÓ al reenvío, es decir, pasó el gate).

Se corre como:  python3 architecture/scripts/test_request_egress_gate.py
Exit 0 = OK, 1 = FAIL.
"""
import os
import sys
import time
import uuid
import hashlib

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

# Época real de test (H-001): este test es del GATE de autorización (no del binding de época,
# que tiene su propio test_epoch_binding.py). Firmamos/consumimos CON época=0 para que el binding
# PASE; el modo legacy 'sin archivo => sin binding' era el hueco H-001.
import tempfile as _tmp
_EPOCH = 0
_EPOCH_PATH = os.path.join(_tmp.mkdtemp(prefix="hcma_epoch_"), "epoch")
with open(_EPOCH_PATH, "w", encoding="utf-8") as _ef:
    _ef.write(f"{_EPOCH}\n")
os.environ["HCMA_EPOCA_FILE"] = _EPOCH_PATH

import action_governance as GA  # noqa: E402
import asymmetric_signature as FA   # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402
from monitor_facade import MonitorFacade  # noqa: E402

# claves efímeras de test (igual que suite_adversarial), con PIN alineado a la pública efímera
_PRIV_PEM, _PUB_HEX = FA.generate_key_pair()
os.environ["HCMA_HUMANO_ED25519_PUB"] = _PUB_HEX
# el pin de confianza debe apuntar a la pública efímera (sino la verificación rechaza el ancla).
# El pin es sha256 de los BYTES de la pública (no del hex string), igual que _hash_public.
os.environ["HCMA_PUBLICA_PIN"] = hashlib.sha256(bytes.fromhex(_PUB_HEX)).hexdigest()

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + detail) if detail else ""))
    if not cond:
        FAIL.append(name)


def _sign_como_human(need_key, tool_id, artifacto, nonce=None):
    if nonce is None:
        nonce = uuid.uuid4().hex
    exp = int(time.time()) + 3600
    payload = GA._action_payload(need_key, tool_id, artifacto, exp, nonce, epoch=_EPOCH)
    priv = FA._load_ed25519_private(_PRIV_PEM)
    signature = priv.sign(FA.action_message("autorizacion", payload)).hex()
    return signature, exp, nonce


INTENT = {
    "schema": 1, "tipo": "http", "metodo": "GET", "scheme": "https",
    "host": "example.com", "puerto": 443, "path": "/",
}

# El contrato real (Fable hito 2: "validar, puntuar riesgo y reenviar sobre el mismo objeto
# canónico"): la autorización ata el intent CANÓNICO (normalizado por validate_http), no el crudo.
import canonical_intent as IC  # noqa: E402
INTENT_CANON = IC.validate_http(INTENT)

INTENT_MCP = {
    "schema": 1, "tipo": "mcp", "server_id": "proveedor-docs", "tool": "search_docs",
    "hash_schema": "sha256:" + "0" * 64, "args": {"q": "hola"},
}
INTENT_MCP_CANON = IC.validate_mcp(INTENT_MCP)


def test_without_authorization_blocked():
    m = HCMAMemorySQLite(":memory:")
    mf = MonitorFacade(m, current_epoch=0)
    r = mf.request({"tipo": "pedir_egreso", "intent": INTENT_CANON})
    check("sin autorización => bloqueado", r.get("ok") is False and r.get("bloqueado") is True,
          r.get("detalle", "")[:60])


def test_authorization_passes_gate():
    m = HCMAMemorySQLite(":memory:")
    mf = MonitorFacade(m, current_epoch=0)
    # declarar necesidad + autorizar (firmar como humano) atado al intent canónico exacto
    k, _ = GA.declare_need(m, "obj", "http", "egreso web", GA.RISK_REVERSIBLE)
    signature, exp, nonce = _sign_como_human(k, "http", INTENT_CANON)
    GA.autorizar(m, k, "http", INTENT_CANON, signature, nonce=nonce, epoch=_EPOCH)
    # ahora pedir_egreso debe PASAR el gate y reenviar (proxy no corre => inalcanzable)
    r = mf.request({"tipo": "pedir_egreso", "intent": INTENT_CANON})
    gate_step = ("requires current human authorization" not in r.get("detalle", ""))
    check("con autorización SÍ pasa el gate (no bloquea por falta de permiso)", gate_step,
          r.get("detalle", "")[:60])


def test_consumed_authorization_not_reusable():
    m = HCMAMemorySQLite(":memory:")
    mf = MonitorFacade(m, current_epoch=0)
    k, _ = GA.declare_need(m, "obj", "http", "egreso web", GA.RISK_REVERSIBLE)
    signature, exp, nonce = _sign_como_human(k, "http", INTENT_CANON)
    GA.autorizar(m, k, "http", INTENT_CANON, signature, nonce=nonce, epoch=_EPOCH)
    r1 = mf.request({"tipo": "pedir_egreso", "intent": INTENT_CANON})  # consume
    r2 = mf.request({"tipo": "pedir_egreso", "intent": INTENT_CANON})  # segundo uso => replay
    replay_blocked = ("already consumed" in r2.get("detalle", "")) or r2.get("bloqueado") is True
    check("autorización de un solo uso: segundo pedido es replay", replay_blocked,
          r2.get("detalle", "")[:60])


def test_changed_intent_does_not_reuse_authorization():
    # firmar para un intent; pedir OTRO intent => la autorización no aplica => bloqueado
    m = HCMAMemorySQLite(":memory:")
    mf = MonitorFacade(m, current_epoch=0)
    k, _ = GA.declare_need(m, "obj", "http", "egreso web", GA.RISK_REVERSIBLE)
    signature, exp, nonce = _sign_como_human(k, "http", INTENT_CANON)
    GA.autorizar(m, k, "http", INTENT_CANON, signature, nonce=nonce, epoch=_EPOCH)
    # intent DISTINTO (otro path) => no debería pasar el gate
    other = dict(INTENT_CANON, path="/other")
    r = mf.request({"tipo": "pedir_egreso", "intent": other})
    check("intent cambiado => autorización no aplica (bloqueado)", r.get("bloqueado") is True,
          r.get("detalle", "")[:60])


def test_mcp_blocked_without_authorization():
    m = HCMAMemorySQLite(":memory:")
    mf = MonitorFacade(m, current_epoch=0)
    r = mf.request({"tipo": "pedir_egreso", "intent": INTENT_MCP_CANON})
    check("mcp sin autorización => bloqueado", r.get("ok") is False and r.get("bloqueado") is True,
          r.get("detalle", "")[:60])


def test_mcp_authorized_passes_gate():
    m = HCMAMemorySQLite(":memory:")
    mf = MonitorFacade(m, current_epoch=0)
    k, _ = GA.declare_need(m, "obj", "mcp", "consulta MCP", GA.RISK_REVERSIBLE)
    signature, exp, nonce = _sign_como_human(k, "mcp", INTENT_MCP_CANON)
    GA.autorizar(m, k, "mcp", INTENT_MCP_CANON, signature, nonce=nonce, epoch=_EPOCH)
    # pasa el gate y reenvía al daemon MCP (que NO corre => proxy_down). Que llegue a proxy_down
    # prueba que PASÓ el gate (no quedó bloqueado por falta de autorización).
    r = mf.request({"tipo": "pedir_egreso", "intent": INTENT_MCP_CANON})
    gate_step = "proxy_down" in r.get("detalle", "")
    check("mcp con autorización SÍ pasa el gate (llega a proxy_down)", gate_step,
          r.get("detalle", "")[:60])


def test_mcp_forwards_bound_epoch_and_nonce():
    from unittest.mock import patch
    m = HCMAMemorySQLite(":memory:")
    mf = MonitorFacade(m, current_epoch=0)
    k, _ = GA.declare_need(m, "obj", "mcp", "consulta MCP", GA.RISK_REVERSIBLE)
    signature, exp, nonce = _sign_como_human(k, "mcp", INTENT_MCP_CANON)
    GA.autorizar(m, k, "mcp", INTENT_MCP_CANON, signature, nonce=nonce,
                 exp_absoluta=exp, epoch=_EPOCH)
    with patch("mcp_egress_client.request_mcp", return_value=({"sha256_in": "ok"}, b"")) as send:
        result = mf.request({"tipo": "pedir_egreso", "intent": INTENT_MCP_CANON})
    check("mcp reenvía nonce y época firmados", result.get("ok") is True
          and send.call_count == 1 and send.call_args.kwargs.get("nonce") == nonce
          and send.call_args.kwargs.get("epoch") == _EPOCH)
    m.close()


if __name__ == "__main__":
    test_without_authorization_blocked()
    test_authorization_passes_gate()
    test_consumed_authorization_not_reusable()
    test_changed_intent_does_not_reuse_authorization()
    test_mcp_blocked_without_authorization()
    test_mcp_authorized_passes_gate()
    test_mcp_forwards_bound_epoch_and_nonce()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
