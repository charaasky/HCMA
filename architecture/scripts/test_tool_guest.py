#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_tool_guest.py — guest init de herramienta (tool_guest.py), flujo de mensajes + _run_lean.

No arranca Firecracker: valida (a) el flujo one-shot `task → result` sobre un socketpair con el
framing real de `monitor_ipc`, y (b) `_run_lean` contra el binario `lean` real (si está disponible).
"""
import os
import socket
import sys
import threading
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import monitor_ipc as IPC  # noqa: E402
import tool_guest as TG  # noqa: E402

FAIL = []


def check(name, cond):
    print(f"  {'✔' if cond else '✘'} {name}")
    if not cond:
        FAIL.append(name)


print("[1] flujo one-shot task -> result (socketpair + run inyectable)")
a, b = socket.socketpair()

def fake_run(herramienta, entrada):
    assert herramienta == "lean", herramienta
    assert entrada["contenido"] == "theorem t : True := by trivial", entrada
    return "ok", {"n_errores": 0, "sorries": False, "salida": ""}

tid = uuid.uuid4().hex
res = {}

def guest_side():
    try:
        res["tarea_id"] = TG.handle_one_task(b, run=fake_run)
    except Exception as e:
        res["exc"] = repr(e)
    finally:
        b.close()

t = threading.Thread(target=guest_side)
t.start()
IPC.send_frame(a, {
    "tipo": "tool_task", "tarea_id": tid, "herramienta": "lean",
    "imagen": "sha256:" + "ab" * 32, "timeout_ms": 60000,
    "entrada": {"contenido": "theorem t : True := by trivial"},
})
r = IPC.receive_frame(a)
t.join(timeout=5)
a.close()

check("guest devuelve el mismo tarea_id", res.get("tarea_id") == tid)
check("result es 'tool_result'", r.get("tipo") == "tool_result")
check("estado ok", r.get("estado") == "ok")
check("resultado bien formado", r.get("resultado", {}).get("n_errores") == 0)
check("sin excepción en el guest", "exc" not in res)

print("[2] _run_lean contra el binario real (si existe)")
if os.path.exists(TG.LEAN_BIN):
    estado, out = TG._run_lean({"contenido": "theorem t : True := by trivial\n"})
    check("teorema trivial => ok", estado == "ok" and out["n_errores"] == 0)
    check("teorema trivial sin sorries", out["sorries"] is False)

    estado, out = TG._run_lean({"contenido": "theorem t : True := by sorry\n"})
    check("sorry detectado", out["sorries"] is True)
    # IMPORTANTE: lean sale 0 con `sorry` (placeholder válido, solo warning). El host DEBE
    # rechazar sorries=True; el guest solo reporta el flag.
    check("sorry NO hace fallar a lean (exit 0), lo decide el host", out["exit_code"] == 0)

    estado, out = TG._run_lean({"contenido": "this is not lean syntax\n"})
    check("sintaxis inválida => error", estado == "error")
    check("salida acotada", len(out.get("salida", "")) <= TG.MAX_SALIDA_BYTES)

    estado, out = TG._run_lean({})
    check("entrada sin contenido => error", estado == "error")
else:
    print("  (lean no disponible; se salta la parte real)")

print("[3] _run_lean verificación formal (3 fases, con nombre)")
if os.path.exists(TG.LEAN_BIN) and TG._find_leanchecker():
    estado, out = TG._run_lean({
        "contenido": ("theorem t_comm : ∀ p q : Prop, p ∧ q → q ∧ p := "
                       "fun p q h => And.intro h.right h.left\n"),
        "nombre": "t_comm",
    })
    check("formal: estado ok", estado == "ok")
    check("formal: sin axiomas", out.get("axiomas") == [])
    check("formal: recheck_ok", out.get("recheck_ok") is True)
    check("formal: sin sorries", out.get("sorries") is False)

    estado, out = TG._run_lean({
        "contenido": "theorem t_sorry : True := by sorry\n",
        "nombre": "t_sorry",
    })
    check("formal sorry: sorries True", out.get("sorries") is True)
    check("formal sorry: axiomas contiene sorryAx",
          bool(out.get("axiomas")) and "sorryAx" in out.get("axiomas"))
else:
    print("  (lean/leanchecker no disponible; se salta la parte formal)")

print()
if FAIL:
    print(f"RESULT: {len(FAIL)} FAIL: {FAIL}")
    sys.exit(1)
print("RESULT: TODOS LOS TESTS DE tool_guest PASARON")
