#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""agente_vsock.py — entrypoint del AGENTE dentro de la microVM Firecracker.

A diferencia de agente_cliente.py (gVisor, fd heredado), acá el transporte es virtio-vsock:
el guest conecta a CID_HOST=2, puerto 5000, y Firecracker reenvía al UDS /run/hcma/vsock.sock_5000
que el MONITOR crea y escucha.

El framing NO cambia (monitor_ipc): el agente PROPOSE, el monitor DECIDE.
"""
import os
import socket
import sys
import time

SCRIPTS = "/usr/local/lib/hcma_agente"
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import monitor_ipc as IPC  # noqa: E402

VSOCK_PORT = int(os.environ.get("HCMA_VSOCK_PORT", "5000"))
CID_HOST = getattr(socket, "VMADDR_CID_HOST", 2)


def main():
    # Conexión PERSISTENTE (no one-shot): la demo anterior hacía connect→estado→propuesta_write→
    # close cada 5s, inflando facts_log con `agente.demo` (75k filas) y abriendo/cerrando una
    # sesión por ciclo. Ahora la conexión viva es la prueba de vida: una sola op read-only al
    # conectar, y queda idle hasta que el monitor cierra el peer (idle_timeout=120s) -> reconecta.
    while True:
        sock = None
        try:
            sock = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
            sock.settimeout(30.0)
            sock.connect((CID_HOST, VSOCK_PORT))
            cliente = IPC.ClienteMonitor(sock=sock)
            print("[agente-vsock] conectado al monitor (cid=%d, port=%d)" % (CID_HOST, VSOCK_PORT))

            # Prueba de canal read-only (barata, no escribe al store).
            r = cliente.pedir({"tipo": "leer_clave", "key": "skill:selector_capacitor:spec"})
            print("[agente-vsock] canal ok:", "ok" if r.get("ok") else r)

            # Idle: el monitor cierra peers inactivos a los 120s; recv() devuelve b"" al cerrar.
            sock.settimeout(120.0)
            while True:
                if not sock.recv(4096):
                    break
        except Exception as e:
            print("[agente-vsock] reconectando (%s)" % e, file=sys.stderr)
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
        time.sleep(5)


if __name__ == "__main__":
    main()
