#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""agent_launcher.py — Phase 2 (closure): dumb launcher that connects to the monitor and passes the FD to the
agent in the sandbox (runsc -pass-fd).

Fable (phase 2 revocation): "The inherited-FD principle still applies at the agent end.
The launcher connects and passes the already-connected descriptor to the agent. The agent never sees a route
nor can connect by name."

This process:
  1. Connects to the monitor socket (/run/hcma/monitor.sock) — the credentials the monitor sees
     are those of the LAUNCHER (root/human), NOT those of 101.
  2. Invokes `runsc run -pass-fd <fd>:3` passing the connected socket into the sandbox as fd 3.
  3. The agent (bundle entrypoint) uses the IPC client over fd 3.

NOT the monitor (does not touch the store), does NOT execute the tools (that is the agent inside).
Only connects + launches runsc with the FD already connected.
"""
import os
import resource
import socket
import subprocess
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)
import monitor_ipc as IPC  # noqa: E402  (framing; sin deps del monitor)

MONITOR_SOCK = os.environ.get("HCMA_MONITOR_SOCK", "/run/hcma/monitor.sock")
RUNSC = "/usr/bin/runsc"
BUNDLE = os.environ.get("HCMA_AGENT_BUNDLE",
                        os.path.join(SCRIPTS, "..", "gvisor", "bundle-agent"))
GUEST_FD = 3  # fd inside the sandbox where the agent reads/writes the IPC
# Containment observability (opt-in): if set, runsc writes its debug-log to the host and
# the launcher reports it to the monitor at the end to classify/record escapes (gvisor_monitoring).
GVISOR_LOG = os.environ.get("HCMA_GVISOR_LOG", "")

# (hallazgo #5) un log de gVisor inflado por un agente hostil no debe reventar el frame del
# protocolo (1 MiB) ni consumir memoria sin límite: se lee SOLO la cola y se trocea en frames.
MAX_LOG_TAIL_BYTES = 1 << 20     # 1 MiB: solo la cola del log (acota la memoria de lectura)
LOG_CHUNK_BYTES = 256 * 1024     # margen 4x bajo MAX_FRAME_BYTES (1 MiB) por frame

# ── Modo B (process sandbox, sin KVM/gVisor) ─────────────────────────────────────
BWRAP = "/usr/bin/bwrap"
AGENT_GUEST_DIR = "/tmp/hcma_agente"  # under the /tmp tmpfs (writable mount point; /usr/local is read-only)
BACKEND = os.environ.get("HCMA_AGENT_BACKEND", "runsc")  # "runsc" (gVisor) | "bwrap" (Modo B)
ENTRYPOINT = os.environ.get("HCMA_AGENT_ENTRYPOINT", "agent_client.py")


def _agent_ids():
    """Resuelve uid/gid del agente (hcma-agent) para el sandbox bwrap; env override para tests.

    (#228) NO hardcodear 101/981: si el deploy asigna otro UID/GID al agente, el sandbox debe usar
    ese. Fallback 101/981 mantiene el default histórico del deploy (hcma-setup.sh crea hcma-agent 101)."""
    try:
        uid = int(os.environ["HCMA_AGENT_UID"])
    except (KeyError, ValueError):
        try:
            import pwd
            uid = pwd.getpwnam("hcma-agent").pw_uid
        except (KeyError, ImportError):
            uid = 101
    try:
        gid = int(os.environ["HCMA_AGENT_GID"])
    except (KeyError, ValueError):
        try:
            import grp
            gid = grp.getgrnam("hcma-agent").gr_gid
        except (KeyError, ImportError):
            gid = 981
    return uid, gid


def connect_monitor():
    """Connects to the monitor socket. Returns the connected socket (host fd)."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10.0)
    s.connect(MONITOR_SOCK)
    return s


def saludar(sock, agent_id=None, model=None, lanzamiento=None):
    """Declares the session identity to the monitor BEFORE launching the agent.

    It is the FIRST frame of the connection (written before the agent exists), so the agent
    cannot forge it: the monitor only accepts the first greeting. Fire-and-forget: the launcher
    does NOT read the response (the socket is handed to the agent)."""
    IPC.send_frame(sock, {"tipo": "saludo_sesion",
                            "agent_id": agent_id,
                            "modelo": model,
                            "lanzamiento": lanzamiento})


def lanzar(sock):
    """Launches runsc with the connected socket passed into the sandbox as fd 3."""
    host_fd = sock.fileno()
    # mark the fd as inheritable by the child (runsc)
    cmd = [RUNSC, "--network=none"]
    if GVISOR_LOG:
        cmd += ["--debug", f"--debug-log={GVISOR_LOG}"]
    cmd += ["run", "--bundle", BUNDLE, "-pass-fd", f"{host_fd}:{GUEST_FD}",
            "hcma-agent-sesion"]
    # runsc needs the fd open; we pass it by inheriting it (pass_fds makes close_fds=True
    # by default, which is what we want: only the passed fd is inherited).
    return subprocess.run(cmd, pass_fds=(host_fd,))


def _set_rlimits():
    """RLIMITs mirroring the gVisor bundle config.json (defense in depth over bwrap).
    Applied in the child (preexec_fn) BEFORE exec bwrap; bwrap and the agent inherit them."""
    resource.setrlimit(resource.RLIMIT_CPU, (30, 30))
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
    resource.setrlimit(resource.RLIMIT_FSIZE, (256 << 20, 256 << 20))
    resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
    # (#228) NO RLIMIT_NPROC: es per-UID y (64,64) rompía bwrap con EAGAIN en hosts con otros
    # procesos bajo el mismo UID (el sandbox comparte UID con hcma-agent). El aislamiento de
    # procesos lo da el namespace PID de bwrap (--unshare-all), no este rlimit.


def _bwrap_cmd():
    """Builds the bwrap (Modo B) command: process-sandbox equivalent of the gVisor bundle.

    - `--unshare-all` (user+pid+net+ipc+uts+mount) + uid/gid del agente + `--cap-drop ALL`
      (no network, no capabilities).
    - system dirs read-only (/usr /bin /sbin /lib /lib64 + entradas mínimas de /etc) para python
      + libs (+ ngspice).
    - ONLY the IPC client + the agent entrypoint are bind-mounted (never the store nor the
      monitor modules).
    - /proc /dev /tmp (tmpfs), chdir /tmp.
    """
    uid, gid = _agent_ids()
    cmd = [
        BWRAP,
        "--unshare-all",
        "--uid", str(uid), "--gid", str(gid),
        "--cap-drop", "ALL",
        "--die-with-parent", "--new-session",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind", "/bin", "/bin",
        "--ro-bind", "/sbin", "/sbin",
        "--ro-bind", "/lib", "/lib",
        "--ro-bind", "/lib64", "/lib64",
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/tmp",          # mount /tmp FIRST, then create the guest dirs inside it
        "--dir", AGENT_GUEST_DIR,
        "--dir", "/tmp/rc_task",
        "--ro-bind", os.path.join(SCRIPTS, "monitor_ipc.py"),
        os.path.join(AGENT_GUEST_DIR, "monitor_ipc.py"),
        "--ro-bind", os.path.join(SCRIPTS, ENTRYPOINT),
        os.path.join(AGENT_GUEST_DIR, ENTRYPOINT),
        "--chdir", "/tmp",
        "--setenv", "HCMA_AGENT_FD", str(GUEST_FD),
        "--setenv", "PATH", "/usr/bin:/bin",
        "--setenv", "HOME", "/tmp",
        "--setenv", "TMPDIR", "/tmp",
        "--setenv", "PYTHONPATH", AGENT_GUEST_DIR,
    ]
    # (#228) NO montar /etc completo (expuso /etc/hcma/{publica.pin,checkpoint.*,mcp.json,
    # llm-egress.json,uids.env}). Solo las entradas que el loader necesita. --ro-bind-try: si una
    # distro no tiene alguna (p.ej. /etc/alternatives o /etc/fonts), se omite sin fallar.
    for _etc in ("/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d",
                 "/etc/alternatives", "/etc/localtime", "/etc/fonts"):
        cmd += ["--ro-bind-try", _etc, _etc]
    cmd += ["--", "/usr/bin/python3", os.path.join(AGENT_GUEST_DIR, ENTRYPOINT)]
    return cmd


def lanzar_bwrap(sock):
    """Launches the agent under bwrap (Modo B) with the connected socket as fd GUEST_FD.

    Equivalent to `runsc -pass-fd <host_fd>:3`, but with kernel namespaces (bwrap) instead of
    gVisor. The agent remains UID 101, no network, no capabilities, with only its entrypoint +
    IPC client. It does NOT inherit Firecracker's hardware guarantees (see
    docs/containment_modes.md).
    """
    host_fd = sock.fileno()
    if host_fd != GUEST_FD:
        os.dup2(host_fd, GUEST_FD)  # map the socket to fd 3 (guest fd)
    return subprocess.run(_bwrap_cmd(), pass_fds=(GUEST_FD,), preexec_fn=_set_rlimits)


def _read_log_tail(path):
    """Lee SOLO la cola del log (últimos ~MAX_LOG_TAIL_BYTES) como lista de líneas, descartando
    la primera línea parcial (se empieza a mitad de línea al buscar desde el final)."""
    start = 0
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            start = max(0, size - MAX_LOG_TAIL_BYTES)
            f.seek(start)
            data = f.read()
    except OSError:
        return []
    lines = data.decode("utf-8", errors="replace").splitlines()
    if start > 0 and lines:
        lines = lines[1:]  # primera línea parcial (empezamos a mitad de línea)
    return lines


def reportar_log_gvisor(agent_id):
    """Reads gVisor's debug-log and reports it to the monitor to classify/record escapes.

    It is processed AT THE END (when runsc finishes): immediate protocol blocking is covered by the
    monitor (invalid frame); escapes INSIDE the sandbox (network/fs_host/privileges/resources)
    are recorded here at close. The classifier (gvisor_monitoring) is conservative.

    (hallazgo #5) solo la cola del log se envía, y troceada en frames < 1 MiB: un log inflado no
    reventaba el frame ni suprimía el reporte de salida anómala. Best-effort: un fallo aquí no se
    propaga (el reporte de salida va en try/finally en __main__)."""
    if not GVISOR_LOG or not os.path.exists(GVISOR_LOG):
        return None
    lines = _read_log_tail(GVISOR_LOG)
    if not lines:
        return None
    try:
        s = connect_monitor()
    except OSError:
        return None
    try:
        client = IPC.MonitorClient(sock=s)
        chunk = []
        size = 0
        for ln in lines:
            chunk.append(ln)
            size += len(ln) + 4  # estimación conservadora (JSON quote/comma/escape)
            if size >= LOG_CHUNK_BYTES:
                client.request({"tipo": "procesar_log_gvisor", "agent_id": agent_id,
                                "lineas": chunk})
                chunk = []
                size = 0
        if chunk:
            client.request({"tipo": "procesar_log_gvisor", "agent_id": agent_id,
                            "lineas": chunk})
        return True
    except Exception:
        return None  # best-effort: no impedir el reporte de salida anómala
    finally:
        try:
            s.close()
        except OSError:
            pass


def reportar_exit_anomalo(agent_id, returncode):
    """Reports an ABNORMAL agent death to the monitor (signal = DoS/resources).

    The launcher opens a SEPARATE CONTROL connection (the agent's already closed when
    runsc finished). The monitor classifies the exit code and, if anomalous, records an escape incident
    (resources) with the `agent_id` (blocks the agent until the human re-enables it)."""
    if returncode is None or (returncode >= 0 and returncode < 128):
        return None  # normal exit
    try:
        s = connect_monitor()
    except OSError:
        return None
    try:
        client = IPC.MonitorClient(sock=s)
        return client.request({"tipo": "reportar_exit_agente",
                              "agent_id": agent_id, "returncode": returncode})
    finally:
        try:
            s.close()
        except OSError:
            pass


if __name__ == "__main__":
    agent_id = os.environ.get("HCMA_AGENT_ID")
    model = os.environ.get("HCMA_MODELO")
    lanzamiento = os.environ.get("HCMA_LANZAMIENTO")
    print(f"lanzador: conectando a {MONITOR_SOCK} ...")
    s = connect_monitor()
    print(f"conectado. fd host={s.fileno()}, pasando al sandbox como fd {GUEST_FD}")
    saludar(s, agent_id=agent_id, model=model, lanzamiento=lanzamiento)
    if BACKEND == "bwrap":
        r = lanzar_bwrap(s)
    else:
        r = lanzar(s)
    s.close()
    # (hallazgo #5) el reporte de salida anómala DEBE correr aunque el reporte del log falle
    # (p. ej. FrameError por log inflado): try/finally.
    try:
        if BACKEND == "runsc":
            reportar_log_gvisor(agent_id)
    finally:
        reportar_exit_anomalo(agent_id, r.returncode)
    sys.exit(r.returncode)
