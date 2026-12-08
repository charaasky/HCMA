#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_llm_vsock_forward.py — unit tests del forwarder host (loopback -> vsock UDS).

No arranca ningún VMM ni bindea puertos reales: verifica `pipe()` (relé bidireccional con
half-close) y `handle()` (TCP <-> UDS) con socketpairs y un backend UDS falso.

Uso:  python3 architecture/firecracker/test_llm_vsock_forward.py
Exit 0 = OK, 1 = FAIL.
"""
import importlib.util
import os
import socket
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
FWD = os.path.join(HERE, "..", "scripts", "llm_vsock_forward.py")

FAIL = []


def check(cond, label):
    print(("  ✅ " if cond else "  ❌ ") + label)
    if not cond:
        FAIL.append(label)


spec = importlib.util.spec_from_file_location("llm_vsock_forward_t", FWD)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

tmp = tempfile.mkdtemp(prefix="llm_fwd_")

print("== test_llm_vsock_forward (pipe + handle) ==")

# --- pipe(): relé bidireccional con half-close ---
ca, cb = socket.socketpair()
sa, sb = socket.socketpair()
t = threading.Thread(target=m.pipe, args=(ca, sa), daemon=True)
t.start()

cb.sendall(b"hello")
check(sb.recv(5) == b"hello", "pipe: a -> b")
sb.sendall(b"world")
check(cb.recv(5) == b"world", "pipe: b -> a")

cb.shutdown(socket.SHUT_WR)
check(sb.recv(1) == b"", "pipe: half-close propaga EOF (a -> b)")
cb.close()
sb.close()
t.join(timeout=3)
check(not t.is_alive(), "pipe: termina al cerrar ambos lados")

# --- handle(): TCP <-> UDS ---
m.UDS_BASE = os.path.join(tmp, "v")
m.VSOCK_PORT = 5001
uds_path = m.uds_path()
uds_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
uds_srv.bind(uds_path)
uds_srv.listen(1)


def fake_backend():
    c, _ = uds_srv.accept()
    data = c.recv(1024)
    c.sendall(b"echo:" + data)
    c.close()


client, conn = socket.socketpair()
t_backend = threading.Thread(target=fake_backend, daemon=True)
t_backend.start()
t_handle = threading.Thread(target=m.handle, args=(conn,), daemon=True)
t_handle.start()

client.sendall(b"ping")
check(client.recv(1024) == b"echo:ping", "handle: TCP <-> UDS reenvía request/response")

client.close()
t_backend.join(timeout=3)
t_handle.join(timeout=3)
check(not t_handle.is_alive(), "handle: cierra la conexión al terminar")

# --- handle(): backend ausente cierra sin colgar (fail-closed) ---
m.UDS_BASE = os.path.join(tmp, "no_existe")
client2, conn2 = socket.socketpair()
t_handle2 = threading.Thread(target=m.handle, args=(conn2,), daemon=True)
t_handle2.start()
# el gateway ve la conexión caída (recv -> b"") sin datos
client2.settimeout(3)
try:
    got = client2.recv(1)
    check(got == b"", "handle: backend ausente -> conexión cerrada (sin datos)")
except socket.timeout:
    check(False, "handle: backend ausente -> conexión cerrada (sin datos)")
client2.close()
t_handle2.join(timeout=3)

uds_srv.close()
print(f"\nRESULT: {len(FAIL)} FAIL")
sys.exit(1 if FAIL else 0)
