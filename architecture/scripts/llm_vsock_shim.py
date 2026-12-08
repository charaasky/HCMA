#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""llm_vsock_shim.py — shim dentro del guest: vsock -> loopback al LLM.

Escucha en el puerto vsock `<vsock_port>` (el forwarder del host conecta al UDS
`<uds_path>_<vsock_port>` del VMM, que llega a este listener) y reenvía cada conexión a
`127.0.0.1:<llm_port>`, donde corre el runtime de inferencia (llama.cpp `server` / ollama).

Corre como UID 101 (no-root), igual que el agente. No toca red ni disco; solo reenvía bytes.

Env:
  HCMA_LLM_VSOCK_PORT  puerto vsock del LLM (default 5001; distinto del 5000 del agente)
  HCMA_LLM_PORT        puerto TCP del llama-server en el guest (default 8080)
"""
import os
import select
import socket
import threading

VSOCK_PORT = int(os.environ.get("HCMA_LLM_VSOCK_PORT", "5001"))
LLM_PORT = int(os.environ.get("HCMA_LLM_PORT", "8080"))
CID_ANY = getattr(socket, "VMADDR_CID_ANY", -1)


def pipe(a, b):
    """Relé bidireccional con half-close (idéntico al del forwarder). Ver `llm_vsock_forward.py`."""
    a_open = b_open = True
    while a_open or b_open:
        readers = [s for s, o in ((a, a_open), (b, b_open)) if o]
        if not readers:
            break
        r, _, _ = select.select(readers, [], [])
        for s in r:
            other = b if s is a else a
            try:
                data = s.recv(65536)
            except OSError:
                data = b""
            if data:
                try:
                    other.sendall(data)
                except OSError:
                    a_open = b_open = False
                    break
            else:
                try:
                    other.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                if s is a:
                    a_open = False
                else:
                    b_open = False


def handle(conn):
    """Atiende UNA conexión vsock: la reenvía a 127.0.0.1:<llm_port> con `pipe()`.

    Si el llama-server aún no está arriba, la conexión se cierra sin datos (el forwarder y el
    gateway lo ven como conexión caída)."""
    backend = None
    try:
        backend = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        backend.connect(("127.0.0.1", LLM_PORT))
        pipe(conn, backend)
    except OSError:
        pass
    finally:
        for s in (conn, backend):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass


def main():
    srv = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((CID_ANY, VSOCK_PORT))
    srv.listen(64)
    print("llm_vsock_shim: vsock port %d -> 127.0.0.1:%d" % (VSOCK_PORT, LLM_PORT), flush=True)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
