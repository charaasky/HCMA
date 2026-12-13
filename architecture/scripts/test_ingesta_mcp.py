#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_ingesta_mcp.py — M2: op gobernanza `ingestar_mcp` (manifiesto firmado + presupuesto).

Verifica el invariante: la ingesta MCP exige UNA autorización humana vigente atada al manifiesto
completo (lista de recetas + tope), consumida atómicamente. Sin autorización/receta no pineada/
deriva/tope excedido => bloqueado. NO escribe al store (solo devuelve snapshots).
Exit 0 = OK, 1 = FAIL.
"""
import hashlib
import json
import os
import sys
import tempfile
import time
import uuid

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

# Época real de test (H-001): firmamos/consumimos CON época=0 para que el binding PASE; el modo
# legacy 'sin archivo => sin binding' era el hueco H-001.
_EPOCH = 0
_EPOCH_PATH = os.path.join(tempfile.mkdtemp(prefix="hcma_epoca_"), "epoch")
with open(_EPOCH_PATH, "w", encoding="utf-8") as _ef:
    _ef.write(f"{_EPOCH}\n")
os.environ["HCMA_EPOCA_FILE"] = _EPOCH_PATH

import action_governance as GA  # noqa: E402
import asymmetric_signature as FA  # noqa: E402
import mcp_catalog as MC  # noqa: E402
import mcp_egress_client as MEC  # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402
from monitor_facade import MonitorFacade  # noqa: E402

_PRIV_PEM, _PUB_HEX = FA.generate_key_pair()
os.environ["HCMA_HUMANO_ED25519_PUB"] = _PUB_HEX
os.environ["HCMA_PUBLICA_PIN"] = hashlib.sha256(bytes.fromhex(_PUB_HEX)).hexdigest()

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


INP = {"type": "object", "properties": {"q": {"type": "string"}}, "required": ["q"]}
OUT = {"type": "object", "properties": {"resultados": {"type": "array"}}}
ARGS = {"q": "hola"}
PROY = {"campo_lista": "structuredContent.resultados", "id_campo": "id", "campos": ["nombre"]}
RESULT = {"structuredContent": {"resultados": [{"id": "doc-1", "nombre": "Manual"}]}}


def _memory_with_recipe():
    m = HCMAMemorySQLite(os.path.join(tempfile.mkdtemp(), "hcma.db"))
    MC.descubrir_server(m, "proveedor-docs", session_id="op")
    MC.pinear_server(m, "proveedor-docs", "humano")
    MC.register_recipe(m, "proveedor-docs", "search_docs", INP, OUT, ARGS,
                        proyeccion=PROY, descripcion="busca docs", session_id="op")
    MC.pinear_receta(m, "proveedor-docs", "search_docs", INP, OUT, ARGS,
                     proyeccion=PROY, descripcion="busca docs", autor_humano="humano")
    return m


def _manifesto():
    m = _memory_with_recipe()
    snap = MC.snapshot_recetas(m)
    receta = snap["proveedor-docs"]["search_docs"]
    manif = {"recetas": [{"server_id": "proveedor-docs", "tool": "search_docs",
                          "hash_schema": receta["hash_schema"], "args": ARGS}],
             "tope": {"llamadas": 5, "max_bytes_total": 1 << 20}}
    return m, manif


def _sign_as_human(clave_necesidad, tool_id, artifacto, nonce=None):
    if nonce is None:
        nonce = uuid.uuid4().hex
    exp = int(time.time()) + 3600
    payload = GA._action_payload(clave_necesidad, tool_id, artifacto, exp, nonce, epoch=_EPOCH)
    priv = FA._load_ed25519_private(_PRIV_PEM)
    signature = priv.sign(FA.action_message("autorizacion", payload)).hex()
    return signature, exp, nonce


def _autorizar(m, manif):
    k, _ = GA.declare_need(m, "obj", "mcp_ingesta", "ingesta MCP", GA.RISK_REVERSIBLE)
    signature, exp, nonce = _sign_as_human(k, "mcp_ingesta", manif)
    GA.autorizar(m, k, "mcp_ingesta", manif, signature, nonce=nonce, epoch=_EPOCH)
    return k


def _mock_ingestion(resultados=None, n_bytes=10):
    capturado = {}

    def fake(recetas, sock_path=None, timeout=120.0, nonce=None, epoca=None, hash_accion=None):
        capturado.update(nonce=nonce, epoca=epoca, hash_accion=hash_accion)
        body = json.dumps([{"server_id": "proveedor-docs", "tool": "search_docs", "result": RESULT}]).encode()
        return ({"ok": True, "resultados": resultados or [
            {"server_id": "proveedor-docs", "tool": "search_docs", "hash_schema": recetas[0]["hash_schema"],
             "sha256_result": "ab" * 32, "n_bytes": n_bytes, "status": 200, "ok": True}]}, body)

    return fake, capturado


def test_blocked_without_authorization():
    m, manif = _manifesto()
    mf = MonitorFacade(m, current_epoch=0)
    r = mf.request({"tipo": "ingestar_mcp", "manifesto": manif})
    check("ingesta sin autorización => bloqueado", r.get("ok") is False and r.get("bloqueado") is True,
          r.get("detalle", "")[:60])


def test_authorized_passes_gate():
    m, manif = _manifesto()
    _autorizar(m, manif)
    fake, cap = _mock_ingestion()
    orig = MEC.ingest_mcp
    MEC.ingest_mcp = fake
    try:
        r = mf = MonitorFacade(m, current_epoch=0).request({"tipo": "ingestar_mcp", "manifesto": manif})
    finally:
        MEC.ingest_mcp = orig
    check("ingesta con autorización => ok + snapshots", r.get("ok") is True and len(r.get("resultados", [])) == 1,
          r.get("detalle", "")[:60])
    check("hash_accion del manifiesto llega al daemon", cap.get("hash_accion") is not None)
    # M3: el monitor PROYECTA y ESCRIBE el registro observado al store
    reg = m.current_raw("mcp:proveedor-docs:search_docs:doc-1")
    check("M3: registro observado escrito al store", reg is not None and reg["value"] == {"nombre": "Manual"},
          str(reg["value"] if reg else None))
    check("M3: registro con fuente mcp (0/0)", reg is not None and reg["fuente"] == "mcp:proveedor-docs:search_docs"
          and reg["verified"] is False)


def test_replay_blocked():
    m, manif = _manifesto()
    _autorizar(m, manif)
    fake, _ = _mock_ingestion()
    orig = MEC.ingest_mcp
    MEC.ingest_mcp = fake
    try:
        mf = MonitorFacade(m, current_epoch=0)
        r1 = mf.request({"tipo": "ingestar_mcp", "manifesto": manif})
        r2 = mf.request({"tipo": "ingestar_mcp", "manifesto": manif})
    finally:
        MEC.ingest_mcp = orig
    check("ingesta primer uso ok", r1.get("ok") is True)
    check("ingesta segundo uso => replay", "ya fue consumida" in r2.get("detalle", "") or r2.get("bloqueado") is True,
          r2.get("detalle", "")[:60])


def test_limit_and_invalid_recipe():
    m, manif = _manifesto()
    # excede tope.llamadas
    manifest_calls = dict(manif, tope={"llamadas": 1, "max_bytes_total": 1 << 20},
                          recetas=manif["recetas"] * 2)
    mf = MonitorFacade(m, current_epoch=0)
    r = mf.request({"tipo": "ingestar_mcp", "manifesto": manifest_calls})
    check("excede tope.llamadas => bloqueado", r.get("bloqueado") is True, r.get("detalle", "")[:50])
    # receta no pineada (tool distinta)
    manif_bad = dict(manif, recetas=[dict(manif["recetas"][0], tool="otra")])
    r = mf.request({"tipo": "ingestar_mcp", "manifesto": manif_bad})
    check("receta no pineada => bloqueado", r.get("bloqueado") is True, r.get("detalle", "")[:50])
    # receta derivada (hash distinto)
    manif_deriva = dict(manif, recetas=[dict(manif["recetas"][0], hash_schema="sha256:" + "f" * 64)])
    r = mf.request({"tipo": "ingestar_mcp", "manifesto": manif_deriva})
    check("receta derivada => bloqueado", r.get("bloqueado") is True, r.get("detalle", "")[:50])


if __name__ == "__main__":
    test_blocked_without_authorization()
    test_authorized_passes_gate()
    test_replay_blocked()
    test_limit_and_invalid_recipe()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
