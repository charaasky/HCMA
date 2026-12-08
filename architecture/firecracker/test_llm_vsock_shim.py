#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_llm_vsock_shim.py — unit tests del shim guest (vsock -> loopback).

No necesita AF_VSOCK real (el host no tiene /dev/vsock): `handle()` se prueba con un socketpair
como stand-in de la conexión vsock y un backend TCP falso (llama-server). `pipe()` comparte
lógica con el forwarder y se re-verifica acá.

Uso:  python3 architecture/firecracker/test_llm_vsock_shim.py
Exit 0 = OK, 1 = FAIL.
"""
import importlib.util
import os
import socket
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
SHIM = os.path.join(HERE, "..", "scripts", "llm_vsock_shim.py")

FAIL = []


def check(cond, label):
    print(("  ✅ " if cond else "  ❌ ") + label)
    if not cond:
        FAIL.append(label)


spec = importlib.util.spec_from_file_location("llm_vsock_shim_t", SHIM)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

tmp = tempfile.mkdtemp(prefix="llm_shim_")

print("== test_llm_vsock_shim (pipe + handle) ==")

check(m.VSOCK_PORT == 5001, "shim: VSOCK_PORT default 5001 (distinto del 5000 del agente)")
check(m.LLM_PORT == 8080, "shim: LLM_PORT default 8080")
check(m.CID_ANY in (getattr(socket, "VMADDR_CID_ANY", -1), -1), "shim: CID_ANY resuelto")

# --- pipe(): relé bidireccional con half-close ---
ca, cb = socket.socketpair()
sa, sb = socket.socketpair()
t = threading.Thread(target=m.pipe, args=(ca, sa), daemon=True)
t.start()

cb.sendall(b"hi")
check(sb.recv(2) == b"hi", "pipe: a -> b")
sb.sendall(b"ok")
check(cb.recv(2) == b"ok", "pipe: b -> a")
cb.shutdown(socket.SHUT_WR)
check(sb.recv(1) == b"", "pipe: half-close propaga EOF")
cb.close()
sb.close()
t.join(timeout=3)
check(not t.is_alive(), "pipe: termina al cerrar ambos lados")

# --- handle(): vsock <-> TCP (llama-server falso) ---
fake = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
fake.bind(("127.0.0.1", 0))
fake.listen(1)
m.LLM_PORT = fake.getsockname()[1]


def fake_llama():
    c, _ = fake.accept()
    data = c.recv(1024)
    c.sendall(b"echo:" + data)
    c.close()


client, conn = socket.socketpair()  # stand-in de la conexión vsock
t_backend = threading.Thread(target=fake_llama, daemon=True)
t_backend.start()
t_handle = threading.Thread(target=m.handle, args=(conn,), daemon=True)
t_handle.start()

client.sendall(b"ping")
check(client.recv(1024) == b"echo:ping", "handle: vsock <-> TCP reenvía request/response")

client.close()
t_backend.join(timeout=3)
t_handle.join(timeout=3)
check(not t_handle.is_alive(), "handle: cierra la conexión al terminar")

# --- handle(): llama-server ausente cierra sin colgar (fail-closed) ---
fake.close()  # ya no hay listener en ese puerto
client2, conn2 = socket.socketpair()
t_handle2 = threading.Thread(target=m.handle, args=(conn2,), daemon=True)
t_handle2.start()
client2.settimeout(3)
try:
    got = client2.recv(1)
    check(got == b"", "handle: llama-server ausente -> conexión cerrada (sin datos)")
except socket.timeout:
    check(False, "handle: llama-server ausente -> conexión cerrada (sin datos)")
client2.close()
t_handle2.join(timeout=3)

print(f"\nRESULT: {len(FAIL)} FAIL")
sys.exit(1 if FAIL else 0)
