#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""llm_vsock_forward.py — forwarder host: expone el LLM del guest en loopback SIN red.

El gateway (`local_llm.enabled`) resuelve a `http://127.0.0.1:<port>/v1`. Este forwarder escucha
en ese loopback y reenvía cada conexión TCP por virtio-vsock al shim dentro del guest, vía el UDS
`<uds_path>_<vsock_port>` que expone el VMM (Firecracker o Cloud Hypervisor). La VM NO tiene
interfaz de red (`network-interfaces: []` / sin `--net`): el único camino es vsock.

Cadena: gateway -> 127.0.0.1:<listen> (acá) -> vsock UDS -> shim guest -> 127.0.0.1:<llm_port> (llama).

Env:
  HCMA_LLM_FORWARD_LISTEN  host:port donde escucha (default 127.0.0.1:8080)
  HCMA_VSOCK_UDS           UDS base del vsock (default /run/hcma/vsock.sock)
  HCMA_LLM_VSOCK_PORT      puerto vsock del LLM (default 5001; distinto del 5000 del agente)

`pipe()` y `handle()` son puros y testeables sin VMM. `main()` escucha y atiende con un hilo por
conexión (tráfico LLM bajo; un hilo por request es suficiente).
"""
import os
import selectors
import socket
import threading

LISTEN = os.environ.get("HCMA_LLM_FORWARD_LISTEN", "127.0.0.1:8080")
UDS_BASE = os.environ.get("HCMA_VSOCK_UDS", "/run/hcma/vsock.sock")
VSOCK_PORT = int(os.environ.get("HCMA_LLM_VSOCK_PORT", "5001"))
# (issue #225) cota de hilos concurrentes: un hilo por conexión no puede crecer sin cota.
MAX_CONNS = int(os.environ.get("HCMA_LLM_FORWARD_MAX_CONNS", "32"))
IDLE_TIMEOUT_S = float(os.environ.get("HCMA_LLM_VSOCK_IDLE_TIMEOUT", "300"))


def uds_path():
    """UDS que expone el VMM para el puerto vsock del LLM (host -> guest)."""
    return "%s_%d" % (UDS_BASE, VSOCK_PORT)


def pipe(a, b, timeout=IDLE_TIMEOUT_S):
    """Relé bidireccional con half-close: copia a<->b hasta que AMBOS lados cierran.

    (issue #225) usa `selectors.DefaultSelector` (sin el techo FD_SETSIZE=1024 de select.select) y
    un timeout de inactividad: un par que no envía ni cierra no retiene el hilo indefinidamente.
    Cuando un lado hace EOF (recv -> b''), se propaga el half-close (shutdown(SHUT_WR)) al otro."""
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
                break  # inactividad: cortar el relé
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
                        a_open = b_open = False  # el otro lado se cayó: cerrar ambas direcciones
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
    """Atiende UNA conexión TCP: la reenvía al UDS del vsock con `pipe()`, y limpia ambos extremos.

    Si el backend (guest) no está disponible, la conexión se cierra sin datos: el gateway ve la
    conexión caída (equivalente a un 502), sin reintentos ni buffering."""
    backend = None
    try:
        backend = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        backend.connect(uds_path())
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
    host, _, port = LISTEN.rpartition(":")
    port = int(port)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(64)
    sem = threading.BoundedSemaphore(MAX_CONNS)
    print("llm_vsock_forward: %s -> %s" % (LISTEN, uds_path()), flush=True)

    def _worker(c):
        try:
            handle(c)
        finally:
            sem.release()

    while True:
        conn, _ = srv.accept()
        if not sem.acquire(blocking=False):
            # saturado: cerrar sin atender (evita hilos/FDs sin cota)
            try:
                conn.close()
            except OSError:
                pass
            continue
        threading.Thread(target=_worker, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
