#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""agent_supervisor.py — PID 1 supervisor inside the Firecracker microVM.

guest_init mounts the pseudo-filesystems as root (the only step that needs root), then
execs this supervisor as PID 1. The supervisor drops privileges to the non-root agent UID
(101) and runs, under that UID, the agent (agent_vsock.py) and —if the rootfs includes it—
the LLM vsock shim (llm_vsock_shim.py). If either exits, it is respawned after a short
backoff so PID 1 never exits (which would shut the guest down — see Restart=no).

The privilege drop uses Python's os.setuid/setgid (always available on POSIX) rather than
busybox `su`/`setpriv`, whose applets are not guaranteed in Debian's busybox-static build.
"""
import os
import subprocess
import sys
import time

AGENT = "/usr/local/lib/hcma_agente/agent_vsock.py"
SHIM = "/usr/local/lib/hcma_agente/llm_vsock_shim.py"
AGENT_UID = 101
AGENT_GID = 101
BACKOFF_S = 5


def _drop_privileges():
    # Order matters: clear supplementary groups, then setgid, then setuid.
    try:
        os.setgroups([])
    except (AttributeError, OSError):
        pass
    os.setgid(AGENT_GID)
    os.setuid(AGENT_UID)
    # Refuse to run as root: if the drop failed, fail closed (exit -> guest stops).
    return os.geteuid() != 0 and os.getuid() != 0


def _children():
    """Scripts a supervisar (todos bajo uid 101).

    El shim del LLM es opcional: solo se supervisa si el rootfs lo incluye (lo copia
    build_rootfs_firecracker.sh). En un rootfs sin shim, el agente sigue funcionando solo."""
    paths = [AGENT]
    if os.path.exists(SHIM):
        paths.append(SHIM)
    return paths


def main():
    if not _drop_privileges():
        print("[guest] FAILED to drop to uid %d; refusing to run as root" % AGENT_UID,
              file=sys.stderr)
        sys.exit(1)
    children = _children()
    print("[guest] supervising as uid %d: %s" % (os.getuid(), ", ".join(children)), flush=True)
    procs = {path: subprocess.Popen([sys.executable, path]) for path in children}
    while True:
        time.sleep(1)
        for path in list(procs):
            p = procs[path]
            if p.poll() is not None:
                print("[guest] respawning %s (exit %s)" % (path, p.returncode), flush=True)
                time.sleep(BACKOFF_S)
                procs[path] = subprocess.Popen([sys.executable, path])


if __name__ == "__main__":
    main()
