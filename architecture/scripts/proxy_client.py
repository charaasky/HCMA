#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""proxy_client.py — MONITOR client to the egress network proxy.

Design A (DISENO_RED_MCP.md §3): the MONITOR is the only one that connects to the proxy. When the
monitor has DECIDED an intent (risk <=1 with current authorization, or an approved template), this
client sends the intent to the proxy over the Unix socket /run/hcma-proxy.sock and returns the
snapshot.

The AGENT never uses this module (it has no route to the proxy socket, only to the monitor via fd).
"""
import os
import socket
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)
import monitor_ipc as IPC  # noqa: E402  (reusa framing estricto)


PROXY_SOCK = os.environ.get("HCMA_PROXY_SOCK", "/run/hcma-proxy/proxy.sock")


def request_egress(intent, sock_path=None, timeout=40.0, nonce=None, epoch=None, action_hash=None):
    """Connects to the proxy, sends {v, intent, nonce, epoch, action_hash}, receives the snapshot.

    nonce/epoch/action_hash travel SEPARATE from the intent (the canonical intent does not admit
    extra fields). The monitor provides them after consuming the authorization; the proxy uses them
    for the external execution ledger. The frame is versioned (v:1) per docs/ipc_frame_schema.md.
    Fail-closed: no proxy or broken framing => {ok:False, blocked:True}.
    """
    path = sock_path or PROXY_SOCK
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(path)
        frame = {"v": 1, "intent": intent}
        if nonce is not None:
            frame["nonce"] = nonce
        if epoch is not None:
            frame["epoch"] = epoch
        if action_hash is not None:
            frame["action_hash"] = action_hash
        IPC.send_frame(s, frame)
        return IPC.receive_frame(s)
    except (OSError, IPC.FrameError) as e:
        return {"ok": False, "blocked": True, "detail": f"proxy inalcanzable: {e}"}
    finally:
        try:
            s.close()
        except OSError:
            pass


if __name__ == "__main__":
    import json
    # smoke: attempts an egress (fails if no proxy is running, but confirms the plumbing)
    r = request_egress({
        "schema": 1, "tipo": "http", "metodo": "GET", "scheme": "https",
        "host": "example.com", "puerto": 443, "path": "/",
    })
    print(json.dumps(r, ensure_ascii=False, default=str))
