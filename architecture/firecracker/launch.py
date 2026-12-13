#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""launch.py — Firecracker microVM launcher (hardware boundary).

Replaces agent_launcher.py (runsc). Firecracker does not pass file descriptors:
agent-to-monitor communication uses virtio-vsock.

The config's vsock.uds_path is the BASE UDS. Firecracker maps each guest port to
<base>_<port>, and the monitor listens on that per-port socket. Firecracker binds
the base socket and may leave it behind after termination, so _limpiar_uds_stale
removes it before startup. This launcher does not touch the monitor's per-port socket.

It checks the binary and config exist, then runs Firecracker in the foreground.
Monitor IPC framing, session identity, greeting, and governance remain unchanged.
"""
import json
import os
import subprocess
import sys

FIRECRACKER = os.environ.get("HCMA_FIRECRACKER", "/usr/bin/firecracker")
CONFIG = os.environ.get("HCMA_FIRECRACKER_CONFIG", "/var/lib/hcma-firecracker/config.json")
VSOCK_UDS = "/run/hcma/vsock.sock_5000"
API_SOCK = os.environ.get("HCMA_FIRECRACKER_API_SOCK", "/run/hcma-firecracker/api.sock")


def _cleanup_stale_uds(config_path):
    """Remove a stale Firecracker base vsock UDS left by an earlier run.

    A stale socket can cause an address-in-use error. Cleanup is best effort;
    Firecracker reports any remaining startup error in the journal.
    """
    try:
        with open(config_path, encoding="utf-8") as f:
            cfg = json.load(f)
        uds = (cfg.get("vsock") or {}).get("uds_path")
        if uds and os.path.exists(uds):
            os.unlink(uds)
    except (OSError, ValueError):
        pass


def _cleanup_stale_api():
    """Remove a stale Firecracker API socket left by an earlier failed run.

    Firecracker does not always unlink its API socket when it exits on a startup error (e.g.
    missing rootfs), so a leftover makes the next launch fail with 'Failed to open the API
    socket ... already used'. Best effort; no other Firecracker is expected during a manual run.
    """
    try:
        if os.path.exists(API_SOCK):
            os.unlink(API_SOCK)
    except OSError:
        pass


def main():
    if not os.path.exists(FIRECRACKER):
        print(f"firecracker not found at {FIRECRACKER}", file=sys.stderr)
        sys.exit(1)
    if not os.path.exists(CONFIG):
        print(f"config.json not found at {CONFIG}", file=sys.stderr)
        sys.exit(1)
    _cleanup_stale_uds(CONFIG)
    _cleanup_stale_api()
    print(f"starting firecracker with {CONFIG} (vsock → {VSOCK_UDS}, UDS created by the monitor)")
    # Firecracker stays in the foreground; systemd manages it (Restart=no, fail-closed).
    r = subprocess.run([FIRECRACKER, "--api-sock", API_SOCK, "--config-file", CONFIG])
    sys.exit(r.returncode)


# Historical function names remain available.
_limpiar_uds_stale = _cleanup_stale_uds
_legacy_limpiar_uds_stale = _limpiar_uds_stale
_limpiar_api_stale = _cleanup_stale_api
_legacy_limpiar_api_stale = _limpiar_api_stale


if __name__ == "__main__":
    main()
