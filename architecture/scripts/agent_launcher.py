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

# ── Modo B (process sandbox, sin KVM/gVisor) ─────────────────────────────────────
BWRAP = "/usr/bin/bwrap"
AGENT_GUEST_DIR = "/tmp/hcma_agente"  # under the /tmp tmpfs (writable mount point; /usr/local is read-only)
BACKEND = os.environ.get("HCMA_AGENT_BACKEND", "runsc")  # "runsc" (gVisor) | "bwrap" (Modo B)
ENTRYPOINT = os.environ.get("HCMA_AGENT_ENTRYPOINT", "agent_client.py")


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
    resource.setrlimit(resource.RLIMIT_NPROC, (64, 64))


def _bwrap_cmd():
    """Builds the bwrap (Modo B) command: process-sandbox equivalent of the gVisor bundle.

    - `--unshare-all` (user+pid+net+ipc+uts+mount) + uid/gid 101/981 + `--cap-drop ALL`
      (no network, no capabilities).
    - system dirs read-only (/usr /bin /sbin /lib /lib64 /etc) for python + libs (+ ngspice).
    - ONLY the IPC client + the agent entrypoint are bind-mounted (never the store nor the
      monitor modules).
    - /proc /dev /tmp (tmpfs), chdir /tmp.
    """
    return [
        BWRAP,
        "--unshare-all",
        "--uid", "101", "--gid", "981",
        "--cap-drop", "ALL",
        "--die-with-parent", "--new-session",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind", "/bin", "/bin",
        "--ro-bind", "/sbin", "/sbin",
        "--ro-bind", "/lib", "/lib",
        "--ro-bind", "/lib64", "/lib64",
        "--ro-bind", "/etc", "/etc",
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
        "--",
        "/usr/bin/python3", os.path.join(AGENT_GUEST_DIR, ENTRYPOINT),
    ]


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


def reportar_log_gvisor(agent_id):
    """Reads gVisor's debug-log and reports it to the monitor to classify/record escapes.

    It is processed AT THE END (when runsc finishes): immediate protocol blocking is covered by the
    monitor (invalid frame); escapes INSIDE the sandbox (network/fs_host/privileges/resources)
    are recorded here at close. The classifier (gvisor_monitoring) is conservative."""
    if not GVISOR_LOG or not os.path.exists(GVISOR_LOG):
        return None
    try:
        with open(GVISOR_LOG, "r", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError:
        return None
    if not lines:
        return None
    try:
        s = connect_monitor()
    except OSError:
        return None
    try:
        return IPC.MonitorClient(sock=s).request(
            {"tipo": "procesar_log_gvisor", "agent_id": agent_id, "lineas": lines})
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
    if BACKEND == "runsc":
        reportar_log_gvisor(agent_id)
    reportar_exit_anomalo(agent_id, r.returncode)
    sys.exit(r.returncode)
