#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_tool_vsock.py — contrato de mensajes de aislamiento de herramientas (tool_vsock.py).

Cubre el esquema `tool_task`/`tool_result`, la validación fail-closed y la máquina de estados
una-sola-respuesta por tarea. No arranca VMs: es la capa de contrato pura.
"""
import sys
import uuid

sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
import tool_vsock as TV  # noqa: E402

FAIL = []


def check(name, cond):
    print(f"  {'✔' if cond else '✘'} {name}")
    if not cond:
        FAIL.append(name)


def _ok_request():
    return {
        "tipo": "tool_task",
        "tarea_id": uuid.uuid4().hex,
        "herramienta": "lean",
        "imagen": "sha256:" + "ab" * 32,
        "timeout_ms": 60000,
        "entrada": {"archivo": "prueba.lean", "contenido": "theorem t : True := by trivial"},
    }


check("legacy limit aliases", TV.TAREA_ID_RE is TV.TASK_ID_RE
      and TV.MAX_ENTRADA_BYTES == TV.MAX_INPUT_BYTES
      and TV.MAX_RESULTADO_BYTES == TV.MAX_RESULT_BYTES)
check("legacy task ID validator alias", TV.validate_tarea_id is TV.validate_task_id)

# Both keyword spellings must keep the task state and serialized result identical.
legacy_ledger = TV.TaskLedger()
legacy_id = uuid.uuid4().hex
legacy_ledger.open_task(tarea_id=legacy_id, herramienta="lean")
legacy_result = legacy_ledger.close_task(tarea_id=legacy_id, tool_id="lean",
    resultado={"n_errores": 0, "exit_code": 0, "sorries": False, "salida": ""}, estado="ok")
check("legacy task keywords remain accepted", legacy_result["estado"] == "ok")
modern_ledger = TV.TaskLedger()
modern_id = uuid.uuid4().hex
modern_ledger.open_task(task_id=modern_id, tool="lean")
modern_result = modern_ledger.close_task(task_id=modern_id, tool_id="lean",
    result={"n_errores": 0, "exit_code": 0, "sorries": False, "salida": ""}, state="ok")
check("translated task keywords preserve result", modern_result == legacy_result)
try:
    modern_ledger.is_closed(tarea_id=modern_id, task_id=modern_id)
except TypeError:
    check("duplicate task keyword names rejected", True)
else:
    check("duplicate task keyword names rejected", False)

print("[1] validate_task_request")
r = TV.validate_task_request(_ok_request())
check("request válido normalizado", r["tipo"] == "tool_task")
for bad, name in [
    ({**_ok_request(), "tipo": "tool_result"}, "tipo incorrecto"),
    ({**_ok_request(), "tarea_id": "no-uuid"}, "tarea_id no hex"),
    ({**_ok_request(), "tarea_id": "A" * 33}, "tarea_id muy largo"),
    ({**_ok_request(), "herramienta": "herramienta_inexistente_zzz"}, "herramienta no registrada"),
    ({**_ok_request(), "imagen": "latest"}, "imagen 'latest'"),
    ({**_ok_request(), "imagen": "sha256:" + "zz" * 32}, "digest no hex"),
    ({**_ok_request(), "timeout_ms": "60"}, "timeout no entero"),
    ({**_ok_request(), "timeout_ms": 0}, "timeout fuera de rango"),
]:
    try:
        TV.validate_task_request(bad)
        check(f"rechaza {name}", False)
    except TV.ToolProtocolError:
        check(f"rechaza {name}", True)

print("[2] validate_task_result")
ok_res = {
    "tipo": "tool_result",
    "tarea_id": uuid.uuid4().hex,
    "estado": "ok",
    "resultado": {"n_errores": 0, "exit_code": 0, "sorries": False, "salida": ""},
    "artefacto_hash": "sha256:" + "cd" * 32,
    "log_resumen": "ok",
}
check("resultado válido normalizado", TV.validate_task_result(ok_res)["estado"] == "ok")
for bad, name in [
    ({**ok_res, "estado": "raro"}, "estado inválido"),
    ({**ok_res, "artefacto_hash": "md5:abc"}, "artefacto_hash no sha256"),
    ({**ok_res, "log_resumen": "x" * (TV.MAX_LOG_BYTES + 1)}, "log_resumen excede tope"),
]:
    try:
        TV.validate_task_result(bad)
        check(f"rechaza {name}", False)
    except TV.ToolProtocolError:
        check(f"rechaza {name}", True)

print("[3] per-tool result (lean: forma real del guest tool_guest.py)")
try:
    TV._validate_lean_result(
        {"n_errores": 0, "exit_code": 0, "sorries": False, "salida": ""})
    check("lean resultado del guest pasa", True)
except TV.ToolProtocolError:
    check("lean resultado del guest pasa", False)
try:
    TV._validate_lean_result(
        {"n_errores": 0, "exit_code": 0, "sorries": "si", "salida": ""})
    check("lean sorries no-bool rechazado", False)
except TV.ToolProtocolError:
    check("lean sorries no-bool rechazado", True)
try:
    TV._validate_lean_result(
        {"n_errores": "0", "exit_code": 0, "sorries": False, "salida": ""})
    check("lean n_errores no-entero rechazado", False)
except TV.ToolProtocolError:
    check("lean n_errores no-entero rechazado", True)
try:
    TV._validate_lean_result(
        {"n_errores": 0, "exit_code": 0, "sorries": False, "salida": "",
         "axiomas": [], "recheck_ok": True})
    check("lean forma formal (axiomas+recheck) pasa", True)
except TV.ToolProtocolError:
    check("lean forma formal (axiomas+recheck) pasa", False)
try:
    TV._validate_lean_result(
        {"n_errores": 0, "exit_code": 0, "sorries": False, "salida": "",
         "axiomas": "no-lista", "recheck_ok": True})
    check("lean axiomas no-lista rechazado", False)
except TV.ToolProtocolError:
    check("lean axiomas no-lista rechazado", True)
try:
    TV._validate_lean_result(
        {"n_errores": 0, "exit_code": 0, "sorries": False, "salida": "",
         "axiomas": None, "recheck_ok": "si"})
    check("lean recheck_ok no-bool rechazado", False)
except TV.ToolProtocolError:
    check("lean recheck_ok no-bool rechazado", True)

print("[4] TaskLedger (una-sola-respuesta)")
L = TV.TaskLedger()
tid = uuid.uuid4().hex
L.open_task(tid, "lean")
check("tarea abierta queda pendiente", tid in L.pending())
closure = L.close_task(tid, "lean", {"n_errores": 0, "exit_code": 0,
                                    "sorries": False, "salida": ""}, "ok")
check("cierre ok normalizado", closure["estado"] == "ok" and L.is_closed(tid))
try:
    L.close_task(tid, "lean", {"n_errores": 0, "exit_code": 0,
                               "sorries": False, "salida": ""}, "ok")
    check("segunda respuesta rechazada", False)
except TV.ToolProtocolError:
    check("segunda respuesta rechazada", True)
try:
    L.open_task(tid, "lean")
    check("tarea duplicada rechazada", False)
except TV.ToolProtocolError:
    check("tarea duplicada rechazada", True)
try:
    L.close_task(uuid.uuid4().hex, "lean", {"n_errores": 0, "exit_code": 0,
                                             "sorries": False, "salida": ""}, "ok")
    check("resultado huérfano rechazado", False)
except TV.ToolProtocolError:
    check("resultado huérfano rechazado", True)
# timeout/crash cierra sin mensaje del guest
tid2 = uuid.uuid4().hex
L.open_task(tid2, "kicad")
L.mark_timeout_or_crash(tid2, "timeout")
check("timeout cierra la tarea", L.is_closed(tid2))

print()
if FAIL:
    print(f"RESULT: {len(FAIL)} FAIL: {FAIL}")
    sys.exit(1)
print("RESULT: TODOS LOS TESTS DE tool_vsock PASARON")
