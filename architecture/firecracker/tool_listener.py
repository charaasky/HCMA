#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""tool_listener.py — arnés one-shot para la prueba manual de la VM de herramienta (Lean).

Hace EXACTAMENTE una cosa: abre el UDS del vsock de la tool, acepta UNA conexión (que Firecracker
establece cuando el guest conecta a CID=2:5001), manda UN `tool_task` con un archivo `.lean` de
prueba, espera UN `tool_result` con timeout generoso, imprime el payload crudo recibido y sale.

NO valida ni reintenta: para la primera corrida manual queremos ver EXACTAMENTE qué llega, no una
versión interpretada. La validación la hará el supervisor después.

Uso (host, con la VM ya arrancada con config-lean.json):
  sudo python3 tool_listener.py [archivo.lean]
    # si no se pasa archivo, usa un teorema trivial por defecto
  sudo HCMA_TOOL_UDS=/run/hcma/vsock-tool.sock_5001 python3 tool_listener.py

El vsock: config-lean.json tiene uds_path=/run/hcma/vsock-tool.sock y guest_cid=4. El guest
(tool_guest.py) conecta a CID=2:5001 -> Firecracker reenvía a /run/hcma/vsock-tool.sock_5001,
que es el socket que ESTE listener posee (bind+listen), igual que el monitor posee el del agente.
"""
import json
import os
import socket
import sys
import time
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import monitor_ipc as IPC  # noqa: E402

UDS = os.environ.get("HCMA_TOOL_UDS", "/run/hcma/vsock-tool.sock_5001")
TIMEOUT = float(os.environ.get("HCMA_TOOL_LISTEN_TIMEOUT", "180"))  # generoso: corrida manual
DEFAULT_LEAN = "theorem t_manual : True := by trivial\n"


def _read_test():
    if len(sys.argv) > 1:
        with open(sys.argv[1], encoding="utf-8") as f:
            return f.read()
    if os.environ.get("HCMA_TOOL_TEST_FILE"):
        with open(os.environ["HCMA_TOOL_TEST_FILE"], encoding="utf-8") as f:
            return f.read()
    return DEFAULT_LEAN


def main():
    # El listener es el dueño del UDS (igual que el monitor con el del agente): limpia el stale.
    if os.path.exists(UDS):
        os.unlink(UDS)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(UDS)
    srv.listen(1)
    srv.settimeout(TIMEOUT)
    print("[tool-listener] escuchando en %s (timeout %.0fs)" % (UDS, TIMEOUT), flush=True)

    conn, _ = srv.accept()
    conn.settimeout(TIMEOUT)
    print("[tool-listener] guest conectado", flush=True)

    task = {
        "tipo": "tool_task",
        "tarea_id": uuid.uuid4().hex,
        "herramienta": "lean",
        # placeholder: para la corrida manual no importa el hash (la VM ya está arrancada con el rootfs).
        "imagen": "sha256:" + "ab" * 32,
        "timeout_ms": int(TIMEOUT * 1000),
        "entrada": {"contenido": _read_test()},
    }
    IPC.send_frame(conn, task)
    print("[tool-listener] enviado tool_task (tarea_id=%s)" % task["tarea_id"], flush=True)

    result = IPC.receive_frame(conn)
    print("[tool-listener] RAW tool_result recibido:\n%s" %
          json.dumps(result, indent=2, ensure_ascii=False), flush=True)

    conn.close()
    srv.close()
    if os.path.exists(UDS):
        os.unlink(UDS)


if __name__ == "__main__":
    main()
