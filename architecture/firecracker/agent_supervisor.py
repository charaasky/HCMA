#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""agent_supervisor.py — PID 1 supervisor inside the Firecracker microVM.

guest_init mounts the pseudo-filesystems as root (the only step that needs root), then
execs this supervisor as PID 1. The supervisor drops privileges to the non-root agent UID
(101) and runs agent_vsock.py under that UID. If the agent exits, it is respawned after a
short backoff so PID 1 never exits (which would shut the guest down — see Restart=no).

The privilege drop uses Python's os.setuid/setgid (always available on POSIX) rather than
busybox `su`/`setpriv`, whose applets are not guaranteed in Debian's busybox-static build.
"""
import os
import subprocess
import sys
import time

AGENT = "/usr/local/lib/hcma_agente/agent_vsock.py"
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
    # Refuse to run the agent as root: if the drop failed, fail closed (exit -> guest stops).
    return os.geteuid() != 0 and os.getuid() != 0


def main():
    if not _drop_privileges():
        print("[guest] FAILED to drop to uid %d; refusing to run the agent as root" % AGENT_UID,
              file=sys.stderr)
        sys.exit(1)
    print("[guest] supervising agent as uid %d" % os.getuid(), flush=True)
    while True:
        # subprocess.call waits for the child, so the direct agent child is reaped here.
        subprocess.call([sys.executable, AGENT])
        time.sleep(BACKOFF_S)


if __name__ == "__main__":
    main()
