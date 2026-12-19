#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_agent_launcher_bwrap.py — Modo B (process sandbox) del launcher del agente.

Verifica:
  1. La CONSTRUCCIÓN del comando bwrap (unit, sin ejecutar): namespaces, uid/gid, cap-drop,
     binds mínimos (solo IPC client + entrypoint, nunca el store ni módulos del monitor).
  2. END-TO-END (si bwrap + user namespaces están disponibles): el agente corre bajo bwrap y sus
     ops llegan al monitor por fd 3.

Se corre como:  python3 architecture/scripts/test_agent_launcher_bwrap.py
Exit 0 = OK, 1 = FAIL.
"""
import os
import shutil
import socket
import subprocess
import sys
import threading
import time

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import agent_launcher as A  # noqa: E402
import monitor_ipc as IPC  # noqa: E402
import monitor_multiplex as MP  # noqa: E402
from monitor_facade import MonitorFacade  # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def test_bwrap_cmd_construction():
    """La construcción del comando bwrap debe aislar y NO exponer el store ni los módulos del monitor."""
    cmd = A._bwrap_cmd()
    check("bwrap es el binario", cmd[0] == A.BWRAP, cmd[0])
    check("unshare-all (user+pid+net+ipc+uts+mount)", "--unshare-all" in cmd)
    uid, gid = A._agent_ids()
    check("uid del agente (no root)", cmd[cmd.index("--uid") + 1] == str(uid) and uid != 0,
          cmd[cmd.index("--uid") + 1])
    check("gid del agente", cmd[cmd.index("--gid") + 1] == str(gid), cmd[cmd.index("--gid") + 1])
    check("cap-drop ALL", "--cap-drop" in cmd and cmd[cmd.index("--cap-drop") + 1] == "ALL")
    check("red aislada (unshare-net via unshare-all)", "--unshare-all" in cmd)

    # binds: solo IPC client + entrypoint, NUNCA el store ni los módulos del monitor
    srcs = [cmd[i + 1] for i, x in enumerate(cmd) if x == "--ro-bind"]
    check("bind del IPC client", any(x.endswith("monitor_ipc.py") for x in srcs), srcs)
    check("bind del entrypoint", any(x.endswith(A.ENTRYPOINT) for x in srcs), srcs)
    forbidden = ("sqlite_memory.py", "monitor_facade.py", "monitor_multiplex.py",
                 "action_governance.py", "calculator.py", "skill_lib.py")
    leak = [x for x in srcs if any(x.endswith(f) for f in forbidden)]
    check("NO se bindea el store ni los módulos del monitor", not leak, leak)

    # final: python3 + entrypoint en el dir guest; fd 3 inyectado por env
    check("python3 es el proceso final", cmd[-2] == "/usr/bin/python3", cmd[-2])
    check("entrypoint en el dir guest", cmd[-1] == os.path.join(A.AGENT_GUEST_DIR, A.ENTRYPOINT), cmd[-1])
    fd_idx = cmd.index("HCMA_AGENT_FD")
    check("HCMA_AGENT_FD=3", cmd[fd_idx + 1] == "3", cmd[fd_idx + 1])


def _bwrap_usable():
    if not shutil.which("bwrap"):
        return False
    try:
        subprocess.run(
            ["bwrap", "--unshare-all", "--ro-bind", "/usr", "/usr",
             "--ro-bind", "/bin", "/bin", "--ro-bind", "/lib", "/lib",
             "--ro-bind", "/lib64", "/lib64", "--ro-bind", "/etc", "/etc",
             "--", "/bin/true"],
            timeout=10, capture_output=True, check=True)
        return True
    except Exception:
        return False


def test_bwrap_agent_end_to_end():
    """El agente corre bajo bwrap (Modo B) y sus ops llegan al monitor por fd 3."""
    if not _bwrap_usable():
        print("  ⏭  bwrap/user-namespaces no disponibles: salteo end-to-end")
        return

    import tempfile
    tmp = tempfile.mkdtemp(prefix="bwrap_ag_")
    sock_path = os.path.join(tmp, "monitor.sock")
    # (fix flake) el test reimplementa `lanzar_bwrap`, que hace `dup2(host_fd, GUEST_FD)` con
    # GUEST_FD=3. Si `lsock` cae en fd 3, ese dup2 lo pisa mientras el monitor hace accept() sobre
    # el MISMO fd => accept() EINVAL y el agente recibe BrokenPipe (race de handshake). En producción
    # `connect_monitor()` devuelve fd 3 (host_fd == GUEST_FD) y no hay dup2. Acá reservamos fd 3 con un
    # placeholder ANTES de crear el socket de escucha, así `lsock` toma fd >= 4 y el dup2 solo
    # reemplaza el placeholder (no pisa el socket de escucha).
    os.dup(0)  # placeholder en fd 3 (dup de stdin); el dup2 de abajo lo pisa
    lsock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    lsock.bind(sock_path)
    lsock.listen(4)
    ready = threading.Event()

    def _servir():
        m = HCMAMemorySQLite(":memory:")
        facade = MonitorFacade(m, current_epoch=0)
        loop = MP.MultiAgentLoop(facade, lsock, max_conns=4, idle_timeout=30.0)
        ready.set()
        loop.run()

    t = threading.Thread(target=_servir, daemon=True)
    t.start()
    if not ready.wait(timeout=5):
        check("el loop del monitor arranca", False, "timeout: run() no señaló ready")
        return

    # launcher: conecta + saluda, luego lanza el agente bajo bwrap (fd 3)
    A.MONITOR_SOCK = sock_path
    s = A.connect_monitor()
    A.saludar(s, agent_id="bwrap-test", model="test", lanzamiento="t")
    host_fd = s.fileno()
    if host_fd != A.GUEST_FD:
        os.dup2(host_fd, A.GUEST_FD)

    r = subprocess.run(A._bwrap_cmd(), pass_fds=(A.GUEST_FD,),
                       capture_output=True, text=True, timeout=60)

    s.close()
    lsock.close()
    t.join(timeout=2)

    check("agente bwrap salió 0", r.returncode == 0, r.returncode)
    check("agente bwrap leyó el estado del monitor", "[agent] monitor status:" in r.stdout, r.stdout[:160])
    check("agente bwrap propuso write (llegó al monitor)",
          "[agent] propuesta_write:" in r.stdout and "'ok': True" in r.stdout, r.stdout[-300:])


if __name__ == "__main__":
    test_bwrap_cmd_construction()
    test_bwrap_agent_end_to_end()
    print("\nRESULT: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
