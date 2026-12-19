#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_tool_supervisor.py — orquestación del supervisor (Firecracker fake, sin KVM).

Valida la lógica de ORQUESTACIÓN (state machine, timeouts, always-destroy, ledger append-only)
inyectando un `spawn` fake que simula al guest por vsock. La ruta KVM real ya está validada a mano
(2026-12-11), así que acá se prueba SOLO la orquestación, no el hypervisor ni el guest real.

Exit 0 = OK, 1 = FAIL.
"""
import hashlib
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
    img = os.path.join(tmp, "img.ext4")
    with open(img, "wb") as f:
        f.write(b"x")

    def spawn(config_path, api_sock):
        cfg = json.load(open(config_path, encoding="utf-8"))
        _guest(cfg["vsock"]["uds_path"], respond=respond, silent=silent).start()
        return proc

    # hash_file inyectado: los tests de orquestación no usan una imagen real, así que el pin de
    # imagen se satisface con el mismo hash fijo que `_task()` ("ab"*32). El pin real (fail-closed
    # con sha256 del archivo) se prueba aparte en test_image_mismatch_fail_closed / ..._proceeds.
    sv = ToolSupervisor(
        firecracker="/nonexistent/firecracker",
        kernel="/nonexistent/vmlinux",
        image=img,
        vsock_base=os.path.join(tmp, "vsock", "tool"),
        api_base=os.path.join(tmp, "api"),
        log_path=os.path.join(tmp, "ledger.jsonl"),
        boot_timeout=2.0,
        spawn=spawn,
        hash_file=lambda path: "ab" * 32,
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

    img = os.path.join(tmp, "img.ext4")
    open(img, "wb").write(b"x")
    sv = ToolSupervisor(firecracker="/x", kernel="/x/vmlinux", image=img,
                        vsock_base=os.path.join(tmp, "vsock", "tool"),
                        api_base=os.path.join(tmp, "api"),
                        log_path=os.path.join(tmp, "ledger.jsonl"),
                        boot_timeout=0.1, spawn=spawn, hash_file=lambda path: "ab" * 32)
    tool_name, task_input, image_digest, timeout_ms = _task()
    r = sv.run_task("0" * 32, tool_name, task_input, image_digest, timeout_ms)
    check("boot-timeout: estado timeout", r["estado"] == "timeout", r)
    check("boot-timeout: motivo boot", "boot" in (r["motivo"] or ""), r["motivo"])


def test_crash_always_destroy():
    tmp = tempfile.mkdtemp()
    proc = FakeProc()

    def spawn(config_path, api_sock):
        raise RuntimeError("boom")

    img = os.path.join(tmp, "img.ext4")
    open(img, "wb").write(b"x")
    sv = ToolSupervisor(firecracker="/x", kernel="/x/vmlinux", image=img,
                        vsock_base=os.path.join(tmp, "vsock", "tool"),
                        api_base=os.path.join(tmp, "api"),
                        log_path=os.path.join(tmp, "ledger.jsonl"),
                        boot_timeout=2.0, spawn=spawn, hash_file=lambda path: "ab" * 32)
    tool_name, task_input, image_digest, timeout_ms = _task()
    r = sv.run_task("0" * 32, tool_name, task_input, image_digest, timeout_ms)
    check("crash: estado crash (no excepción hacia arriba)", r["estado"] == "crash", r)
    check("crash: motivo boom", "boom" in (r["motivo"] or ""), r["motivo"])
    lines = open(sv.log_path, encoding="utf-8").read().splitlines()
    check("crash: ledger 1 línea con estado crash",
          len(lines) == 1 and json.loads(lines[0])["estado"] == "crash")


def test_image_mismatch_fail_closed():
    """Pin de imagen: si el sha256 del .ext4 NO coincide con `imagen`, NO se arranca ninguna VM."""
    tmp = tempfile.mkdtemp()
    img = os.path.join(tmp, "img.ext4")
    with open(img, "wb") as f:
        f.write(b"contenido-real")

    proc = FakeProc()
    spawned = []

    def spawn(config_path, api_sock):
        spawned.append(True)
        return proc

    # hash_file REAL por defecto (no se inyecta): el archivo no matchea "ab"*32.
    sv = ToolSupervisor(firecracker="/x", kernel="/x/vmlinux", image=img,
                        vsock_base=os.path.join(tmp, "vsock", "tool"),
                        api_base=os.path.join(tmp, "api"),
                        log_path=os.path.join(tmp, "ledger.jsonl"),
                        boot_timeout=2.0, spawn=spawn)

    herramienta, entrada, imagen, timeout_ms = _task()  # imagen = "sha256:"+"ab"*32
    r = sv.run_task("0" * 32, herramienta, entrada, imagen, timeout_ms)
    check("mismatch: estado error (fail-closed)", r["estado"] == "error", r)
    check("mismatch: motivo menciona imagen", "imagen" in (r["motivo"] or ""), r["motivo"])
    check("mismatch: NO se arrancó ninguna VM", len(spawned) == 0, spawned)
    lines = open(sv.log_path, encoding="utf-8").read().splitlines()
    check("mismatch: ledger 1 línea estado error",
          len(lines) == 1 and json.loads(lines[0])["estado"] == "error")


def test_image_match_proceeds():
    """Pin de imagen: si el sha256 coincide, el task procede con normalidad."""
    tmp = tempfile.mkdtemp()
    img = os.path.join(tmp, "img.ext4")
    with open(img, "wb") as f:
        f.write(b"contenido-real")
    real = hashlib.sha256(b"contenido-real").hexdigest()

    proc = FakeProc()

    def spawn(config_path, api_sock):
        cfg = json.load(open(config_path, encoding="utf-8"))
        _guest(cfg["vsock"]["uds_path"]).start()
        return proc

    sv = ToolSupervisor(firecracker="/x", kernel="/x/vmlinux", image=img,
                        vsock_base=os.path.join(tmp, "vsock", "tool"),
                        api_base=os.path.join(tmp, "api"),
                        log_path=os.path.join(tmp, "ledger.jsonl"),
                        boot_timeout=2.0, spawn=spawn)

    r = sv.run_task("0" * 32, "lean", {"contenido": "theorem t : True := by trivial\n"},
                    "sha256:" + real, 5000)
    check("match: estado ok (hash correcto procede)", r["estado"] == "ok", r)
    check("match: VM destruida (always-destroy)", proc.dead is True)


def test_vcs_strict_blocks_before_vm():
    """Gate VCS centralizado: en STRICT sin CAPACITY verificada, NO se arranca la VM."""
    tmp = tempfile.mkdtemp()
    sv, proc = _make(tmp)
    os.environ["HCMA_VCS_MODE"] = "STRICT"
    os.environ["HCMA_VCS_REQUIRED"] = "CAPACITY_ISOLATION"
    try:
        herramienta, entrada, imagen, timeout_ms = _task()
        r = sv.run_task("0" * 32, herramienta, entrada, imagen, timeout_ms)
    finally:
        os.environ.pop("HCMA_VCS_MODE", None)
        os.environ.pop("HCMA_VCS_REQUIRED", None)
    check("vcs STRICT: bloquea antes de arrancar VM (estado error)", r["estado"] == "error", r)
    check("vcs STRICT: motivo menciona vcs", "vcs" in (r["motivo"] or "").lower(), r["motivo"])
    check("vcs STRICT: VM no arranca (proc.dead False)", proc.dead is False)
    lines = open(sv.log_path, encoding="utf-8").read().splitlines()
    check("vcs STRICT: ledger 1 línea estado error",
          len(lines) == 1 and json.loads(lines[0])["estado"] == "error")


def test_orphan_match_exacto():
    """(issue #223) sweep_orphans solo mata firecracker con NUESTRO --api-sock exacto."""
    api = "/run/hcma-firecracker/tool-4.sock"
    good = (b"/usr/bin/firecracker\x00--api-sock\x00" + api.encode() +
            b"\x00--config-file\x00/x.json\x00")
    check("firecracker con --api-sock exacto => True",
          ToolSupervisor._cmdline_is_firecracker(good, api) is True)
    other = b"/usr/bin/firecracker\x00--api-sock\x00/run/hcma-firecracker/tool-9.sock\x00"
    check("firecracker con OTRO --api-sock => False",
          ToolSupervisor._cmdline_is_firecracker(other, api) is False)
    principal = b"/usr/bin/firecracker\x00--api-sock\x00/run/hcma-firecracker/api.sock\x00"
    check("microVM principal del agente (api-sock distinto) => False",
          ToolSupervisor._cmdline_is_firecracker(principal, api) is False)
    nofire = b"/bin/sh\x00-c\x00echo firecracker\x00"
    check("no-firecracker con 'firecracker' en args => False",
          ToolSupervisor._cmdline_is_firecracker(nofire, api) is False)
    sinapi = b"/usr/bin/firecracker\x00--config-file\x00/x.json\x00"
    check("firecracker sin --api-sock => False",
          ToolSupervisor._cmdline_is_firecracker(sinapi, api) is False)


def test_sweep_orphans_parses_cid_and_no_false_kill():
    """(issue #223) sweep_orphans convierte cid a int y NO mata un PID cuyo cmdline no es firecracker.

    Ejercita el camino REAL de sweep_orphans (glob de .pid -> int(cid) -> _api(cid) ->
    _pid_is_firecracker(pid, api_sock)), no solo el helper puro."""
    tmp = tempfile.mkdtemp()
    api_base = os.path.join(tmp, "tool")  # el .pid es "<api_base>-<cid>.pid" (sibling)
    pidfile = api_base + "-4.pid"
    with open(pidfile, "w", encoding="utf-8") as f:
        f.write(str(os.getpid()))  # este proceso (python) NO es firecracker
    sockfile = api_base + "-4.sock"
    open(sockfile, "w").close()

    sv = ToolSupervisor(firecracker="/x", kernel="/x/vmlinux", image="/x",
                        vsock_base=os.path.join(tmp, "vsock", "tool"),
                        api_base=api_base, log_path=None)
    cleaned = sv.sweep_orphans()
    check("pidfile limpiado (cid -> int, sin TypeError)", not os.path.exists(pidfile))
    check("socket limpiado", not os.path.exists(sockfile))
    check("PID del test NO en cleaned (no es firecracker)", os.getpid() not in cleaned, cleaned)


if __name__ == "__main__":
    test_happy_path()
    test_exec_timeout()
    test_boot_timeout()
    test_crash_always_destroy()
    test_image_mismatch_fail_closed()
    test_image_match_proceeds()
    test_vcs_strict_blocks_before_vm()
    test_orphan_match_exacto()
    test_sweep_orphans_parses_cid_and_no_false_kill()
    print("\nRESULT: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
