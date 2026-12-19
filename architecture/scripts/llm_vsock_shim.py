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
import selectors
import socket
import threading

VSOCK_PORT = int(os.environ.get("HCMA_LLM_VSOCK_PORT", "5001"))
LLM_PORT = int(os.environ.get("HCMA_LLM_PORT", "8080"))
CID_ANY = getattr(socket, "VMADDR_CID_ANY", -1)
# (issue #225) cota de hilos concurrentes + timeout de inactividad.
MAX_CONNS = int(os.environ.get("HCMA_LLM_VSOCK_MAX_CONNS", "32"))
IDLE_TIMEOUT_S = float(os.environ.get("HCMA_LLM_VSOCK_IDLE_TIMEOUT", "300"))


def pipe(a, b, timeout=IDLE_TIMEOUT_S):
    """Relé bidireccional con half-close (idéntico al del forwarder). Ver `llm_vsock_forward.py`.

    (issue #225) `selectors.DefaultSelector` (sin techo FD_SETSIZE) + timeout de inactividad."""
    a.settimeout(timeout)
    b.settimeout(timeout)
    sel = selectors.DefaultSelector()
    a_open = b_open = True
    sel.register(a, selectors.EVENT_READ, b)
    sel.register(b, selectors.EVENT_READ, a)
    try:
        while a_open or b_open:
            events = sel.select(timeout=timeout)
            if not events:
                break
            for key, _ in events:
                s = key.fileobj
                other = key.data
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
                    try:
                        sel.unregister(s)
                    except Exception:
                        pass
    finally:
        sel.close()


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
    sem = threading.BoundedSemaphore(MAX_CONNS)
    print("llm_vsock_shim: vsock port %d -> 127.0.0.1:%d" % (VSOCK_PORT, LLM_PORT), flush=True)

    def _worker(c):
        try:
            handle(c)
        finally:
            sem.release()

    while True:
        conn, _ = srv.accept()
        if not sem.acquire(blocking=False):
            try:
                conn.close()
            except OSError:
                pass
            continue
        threading.Thread(target=_worker, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
