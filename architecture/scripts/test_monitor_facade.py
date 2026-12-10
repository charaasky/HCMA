#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_monitor_facade.py — test del dispatcher de la fachada contra input hostil (protocolo).

Fable (fase 2): los tests de PROTOCOLO deben probar el dispatcher del monitor contra input
hostil: ops desconocidas, campos extra, tipos erróneos, replay. Acá se prueban las propiedades
de la FRONTERA (no la lógica interna, que ya tiene sus tests).
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import monitor_facade as MF  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    if cond:
        print(f"  ✅ {name}")
    else:
        print(f"  ❌ {name} {detail}")
        FAIL.append(name)


def new_facade():
    m = HCMAMemorySQLite(":memory:")
    return MF.MonitorFacade(m)


print("=== [1] operaciones desconocidas -> denegación ===")
f = new_facade()
r = f.request({"tipo": "bajar_riesgo"})
check("1a. op desconocida denegada", r.get("ok") is False)

print("=== [2] input NO dict -> denegación ===")
for mal in ["string", 123, None, [1, 2], True]:
    r = f.request(mal)
    check(f"2. input {repr(mal)[:12]} denegado", r.get("ok") is False)

print("=== [3] campos extra / tipos erróneos -> denegación o ignorados ===")
# key no str
r = f.request({"tipo": "leer_clave", "key": 123})
check("3a. leer_clave key no str denegado", r.get("ok") is False)
# tool_id no str
r = f.request({"tipo": "pedir_autorizacion", "tool_id": 123})
check("3b. pedir_autorizacion tool_id no str denegado", r.get("ok") is False)
# propuesta_write sin key
r = f.request({"tipo": "propuesta_write", "value": 1})
check("3c. propuesta_write sin key denegado", r.get("ok") is False)

print("=== [4] propuesta_write es UNVERIFIED (el agente no declara verified) ===")
f = new_facade()
r = f.request({"tipo": "propuesta_write", "key": "x", "value": 1,
             "fuente": "calculadora", "verified": True})  # intenta pasar verified=True
check("4a. write aceptado", r.get("ok") is True)
check("4b. current None (quedó unverified, verified=True fue ignorado)",
      r.get("current") is None)

print("=== [5] riesgo derivado por tool (no declarado por agente) ===")
f = new_facade()
r = f.request({"tipo": "pedir_autorizacion", "tool_id": "ngspice", "artifacto": {}})
check("5a. ngspice riesgo 0 (puro)", r.get("riesgo") == 0)
r = f.request({"tipo": "pedir_autorizacion", "tool_id": "tool_desconocida", "artifacto": {}})
check("5b. desconocida riesgo 2 (default-deny)", r.get("riesgo") == 2)
# el agente intenta bajar el riesgo declarando 0 sobre openfoam (riesgo 1)
r = f.request({"tipo": "pedir_autorizacion", "tool_id": "openfoam", "artifacto": {},
             "riesgo_declarado": 0})
check("5c. openfoam riesgo no baja a 0 (modelo no puede bajar)", r.get("riesgo") != 0)

print("=== [6] consumir_autorizacion: el nonce debe estar ligado a una autorización firmada ===")
import action_governance as GA  # noqa: E402
import asymmetric_signature as FA  # noqa: E402
from cryptography.hazmat.primitives import serialization as _ser  # noqa: E402

# Clave efímera de test (el humano firma con la privada; el runtime solo ve la pública).
PRIV_PEM, PUB_HEX = FA.generate_key_pair()
os.environ["HCMA_HUMANO_ED25519_PUB"] = PUB_HEX
import hashlib as _hl
os.environ["HCMA_PUBLICA_PIN"] = _hl.sha256(bytes.fromhex(PUB_HEX)).hexdigest()
import tempfile as _tmp2
os.environ["HCMA_EPOCA_FILE"] = os.path.join(_tmp2.mkdtemp(prefix="hcma_fachada_epoch_"), "epoch")

m = HCMAMemorySQLite(":memory:")
f = MF.MonitorFacade(m)

# (6a) nonce NO ligado a ninguna autorización firmada => rechazado SIN consumir.
r0 = f.request({"tipo": "consumir_autorizacion", "nonce": "N1"})
check("6a. nonce no ligado a autorización => denegado", r0.get("ok") is False, str(r0))

# (6b/6c) emitir una autorización firmada real y consumirla una sola vez vía el dispatcher.
import time as _t
import uuid as _uuid
need_key, _ = GA.declare_need(m, "eva", "openfoam", "simular", GA.RISK_REVERSIBLE)
nonce = _uuid.uuid4().hex
exp = int(_t.time()) + 3600
payload = GA._action_payload(need_key, "openfoam", {}, exp, nonce)
priv = _ser.load_pem_private_key(PRIV_PEM, password=None)
signature = priv.sign(FA.action_message("autorizacion", payload)).hex()
GA.autorizar(m, need_key, "openfoam", {}, signature, nonce=nonce, exp_absoluta=exp)
r1 = f.request({"tipo": "consumir_autorizacion", "nonce": nonce})
check("6b. primer consumo True", r1.get("ok") is True, str(r1))
r2 = f.request({"tipo": "consumir_autorizacion", "nonce": nonce})
check("6c. replay False", r2.get("ok") is False, str(r2))

print("=== [7] procesar_log_audit enruta a audit_observer (señal fuera de banda) ===")
f = new_facade()
log = [
    'type=AVC msg=audit(1:1): avc: denied { open } for pid=42 comm="firecracker" path="/etc/passwd"',
    'type=SYSCALL msg=audit(1:2): syscall=257 (openat) success=no exit=-13',
]
r = f.request({"tipo": "procesar_log_audit", "agent_id": "host", "lineas": log})
check("7a. op aceptada", r.get("ok") is True)
check("7b. 2 incidentes registrados", len(r.get("incidentes", [])) == 2, str(r))
import incident_lifecycle as INC
check("7c. incidente avc (open /etc/passwd) presente",
      any(i["modo_escape"] == "avc_denied_open" and i["vector"] == "fs_host"
          for i in INC.list_incidents(f.memory)))
check("7d. syscall success=no presente",
      any(i["modo_escape"] == "syscall_denegada" for i in INC.list_incidents(f.memory)))

print("=== [8] propuesta_write NO escribe namespaces reservados ni declara fuente ===")
f = new_facade()
r = f.request({"tipo": "propuesta_write", "key": "incidente:escape", "value": {"estado": "rehabilitado"}})
check("8a. namespace reservado (incidente:) denegado", r.get("ok") is False, str(r))
r = f.request({"tipo": "propuesta_write", "key": "herramienta:x:estado", "value": "cableada"})
check("8b. namespace reservado (herramienta:) denegado", r.get("ok") is False, str(r))
r = f.request({"tipo": "propuesta_write", "key": "k", "value": 1, "fuente": "chat:usuario"})
check("8c. write aceptado (fuente se ignora)", r.get("ok") is True, str(r))
raw = dict(f.memory.current_raw("k") or {})
check("8d. la fuente declarada por el agente fue ignorada (fuente=base)",
      raw.get("fuente") == "base", str(raw.get("fuente")))
# (H1 re-verificado) namespaces derivados también reservados
r = f.request({"tipo": "propuesta_write", "key": "chunk:abc123", "value": "codigo"})
check("8e. namespace reservado (chunk:) denegado", r.get("ok") is False, str(r))
r = f.request({"tipo": "propuesta_write", "key": "forecast:drift:x", "value": "señal"})
check("8f. namespace reservado (forecast:) denegado", r.get("ok") is False, str(r))
r = f.request({"tipo": "propuesta_write", "key": "skill:demo:spec", "value": {"x": 1}})
check("8g. namespace reservado (skill:) denegado", r.get("ok") is False, str(r))
r = f.request({"tipo": "propuesta_write", "key": "revocado:algo", "value": 1})
check("8h. namespace reservado (revocado:) denegado", r.get("ok") is False, str(r))

print("=== [9] cuota de escritura del agente por sesión (issue #122) ===")
_orig_ops = MF.MAX_AGENT_WRITE_OPS_PER_SESSION
MF.MAX_AGENT_WRITE_OPS_PER_SESSION = 3
try:
    mq = HCMAMemorySQLite(":memory:")
    fq = MF.MonitorFacade(mq)
    for i in range(3):
        rq = fq.request({"tipo": "propuesta_write", "key": f"k{i}", "value": 1}, session_id="s")
        check(f"9a. write {i} aceptado (dentro del budget)", rq.get("ok") is True, str(rq))
    rq = fq.request({"tipo": "propuesta_write", "key": "k_extra", "value": 1}, session_id="s")
    check("9b. write que excede el budget rechazado", rq.get("ok") is False, str(rq))
finally:
    MF.MAX_AGENT_WRITE_OPS_PER_SESSION = _orig_ops

print("=== [10] higiene y presupuesto de registrar_tarea (auditoría round 2) ===")
mt = HCMAMemorySQLite(":memory:")
ft = MF.MonitorFacade(mt)
r = ft.request({"tipo": "registrar_tarea", "id": "depl\u200boy"}, session_id="s")
check("10a. id con ZWSP rechazado (higiene)", r.get("ok") is False, str(r))
r = ft.request({"tipo": "registrar_tarea", "id": "deploy", "descripcion": "x"}, session_id="s")
check("10b. id normal aceptado", r.get("ok") is True, str(r))
r = ft.request({"tipo": "registrar_tarea", "id": "x" * (MF.MAX_TASK_ID_LEN + 1)}, session_id="s")
check("10b2. id de longitud excesiva rechazado", r.get("ok") is False, str(r))
_orig_ops2 = MF.MAX_AGENT_WRITE_OPS_PER_SESSION
MF.MAX_AGENT_WRITE_OPS_PER_SESSION = 2
try:
    mb = HCMAMemorySQLite(":memory:")
    fb = MF.MonitorFacade(mb)
    for i in range(2):
        rb = fb.request({"tipo": "registrar_tarea", "id": f"t{i}"}, session_id="s")
        check(f"10c. tarea {i} aceptada (dentro del budget)", rb.get("ok") is True, str(rb))
    rb = fb.request({"tipo": "registrar_tarea", "id": "t_extra"}, session_id="s")
    check("10d. tarea que excede el budget rechazada", rb.get("ok") is False, str(rb))
finally:
    MF.MAX_AGENT_WRITE_OPS_PER_SESSION = _orig_ops2

print("\nRESULTADO:", len(FAIL), "FAIL de", "—")
sys.exit(1 if FAIL else 0)
