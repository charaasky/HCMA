#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_tool_supervisor.py — orquestación del supervisor (Firecracker fake, sin KVM).

Valida la lógica de ORQUESTACIÓN (state machine, timeouts, always-destroy, ledger append-only)
inyectando un `spawn` fake que simula al guest por vsock. La ruta KVM real ya está validada a mano
(2026-12-11), así que acá se prueba SOLO la orquestación, no el hypervisor ni el guest real.

Exit 0 = OK, 1 = FAIL.
"""
import json
import os
import socket
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
for p in (HERE, SCRIPTS):
    if p not in sys.path:
        sys.path.insert(0, p)

import monitor_ipc as IPC  # noqa: E402
from tool_supervisor import ToolSupervisor  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


class FakeProc:
    """Stand-in del proceso Firecracker: registra terminate/kill (para probar always-destroy)."""

    def __init__(self, pid=999999):
        self.pid = pid
        self.dead = False

    def poll(self):
        return 0 if self.dead else None

    def terminate(self):
        self.dead = True

    def kill(self):
        self.dead = True

    def wait(self, timeout=None):
        self.dead = True
        return 0


def _result(task_id):
    return {"tipo": "tool_result", "tarea_id": task_id, "estado": "ok",
            "resultado": {"n_errores": 0, "exit_code": 0, "sorries": False, "salida": ""},
            "artefacto_hash": None, "log_resumen": ""}


def _guest(uds, respond=True, silent=0.0):
    """Hilo que simula al guest: conecta a <uds>_5001, recibe el tool_task y (opcional) responde.

    `silent` = segundos que mantiene la conexión ABIERTA sin responder (para el caso timeout)."""

    def run():
        port_uds = "%s_5001" % uds
        for _ in range(200):
            if os.path.exists(port_uds):
                break
            time.sleep(0.01)
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.connect(port_uds)
        task = IPC.receive_frame(c)
        if respond:
            IPC.send_frame(c, _result(task["tarea_id"]))
        else:
            time.sleep(silent)
        c.close()

    t = threading.Thread(target=run)
    t.daemon = True
    return t


def _make(tmp, respond=True, silent=0.0):
    proc = FakeProc()

    def spawn(config_path, api_sock):
        cfg = json.load(open(config_path, encoding="utf-8"))
        _guest(cfg["vsock"]["uds_path"], respond=respond, silent=silent).start()
        return proc

    sv = ToolSupervisor(
        firecracker="/nonexistent/firecracker",
        kernel="/nonexistent/vmlinux",
        image="/nonexistent/rootfs-lean.ext4",
        vsock_base=os.path.join(tmp, "vsock", "tool"),
        api_base=os.path.join(tmp, "api"),
        log_path=os.path.join(tmp, "ledger.jsonl"),
        boot_timeout=2.0,
        spawn=spawn,
    )
    return sv, proc


def _task(timeout_ms=5000):
    return ("lean", {"contenido": "theorem t : True := by trivial\n"},
            "sha256:" + "ab" * 32, timeout_ms)


def test_happy_path():
    tmp = tempfile.mkdtemp()
    sv, proc = _make(tmp)
    tool, input_value, image_digest, timeout_ms = _task()
    r = sv.run_task("0" * 32, tool, input_value, image_digest, timeout_ms)
    check("happy: estado ok", r["estado"] == "ok", r)
    check("happy: resultado exit_code 0", r["resultado"].get("exit_code") == 0, r["resultado"])
    check("happy: VM destruida (always-destroy)", proc.dead is True)
    lines = open(sv.log_path, encoding="utf-8").read().splitlines()
    check("happy: ledger 1 línea", len(lines) == 1, len(lines))
    e = json.loads(lines[0])
    check("happy: ledger estado ok + cid 4", e["estado"] == "ok" and e["guest_cid"] == 4, e)


def test_exec_timeout():
    tmp = tempfile.mkdtemp()
    sv, proc = _make(tmp, respond=False, silent=10.0)
    tool, input_value, image_digest, _ = _task()
    r = sv.run_task("0" * 32, tool, input_value, image_digest, 100)  # 100 ms de exec
    check("timeout: estado timeout", r["estado"] == "timeout", r)
    check("timeout: motivo exec", "tool_result" in (r["motivo"] or ""), r["motivo"])
    check("timeout: VM destruida (always-destroy)", proc.dead is True)


def test_boot_timeout():
    tmp = tempfile.mkdtemp()
    proc = FakeProc()

    def spawn(config_path, api_sock):
        return proc  # nadie conecta: el guest nunca aparece

    sv = ToolSupervisor(firecracker="/x", kernel="/x/vmlinux", image="/x/rootfs.ext4",
                        vsock_base=os.path.join(tmp, "vsock", "tool"),
                        api_base=os.path.join(tmp, "api"),
                        log_path=os.path.join(tmp, "ledger.jsonl"),
                        boot_timeout=0.1, spawn=spawn)
    tool_name, task_input, image_digest, timeout_ms = _task()
    r = sv.run_task("0" * 32, tool_name, task_input, image_digest, timeout_ms)
    check("boot-timeout: estado timeout", r["estado"] == "timeout", r)
    check("boot-timeout: motivo boot", "boot" in (r["motivo"] or ""), r["motivo"])


def test_crash_always_destroy():
    tmp = tempfile.mkdtemp()
    proc = FakeProc()

    def spawn(config_path, api_sock):
        raise RuntimeError("boom")

    sv = ToolSupervisor(firecracker="/x", kernel="/x/vmlinux", image="/x/rootfs.ext4",
                        vsock_base=os.path.join(tmp, "vsock", "tool"),
                        api_base=os.path.join(tmp, "api"),
                        log_path=os.path.join(tmp, "ledger.jsonl"),
                        boot_timeout=2.0, spawn=spawn)
    tool_name, task_input, image_digest, timeout_ms = _task()
    r = sv.run_task("0" * 32, tool_name, task_input, image_digest, timeout_ms)
    check("crash: estado crash (no excepción hacia arriba)", r["estado"] == "crash", r)
    check("crash: motivo boom", "boom" in (r["motivo"] or ""), r["motivo"])
    lines = open(sv.log_path, encoding="utf-8").read().splitlines()
    check("crash: ledger 1 línea con estado crash",
          len(lines) == 1 and json.loads(lines[0])["estado"] == "crash")


if __name__ == "__main__":
    test_happy_path()
    test_exec_timeout()
    test_boot_timeout()
    test_crash_always_destroy()
    print("\nRESULT: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
