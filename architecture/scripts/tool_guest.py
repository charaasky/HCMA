#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""tool_guest.py — guest init de una microVM de HERRAMIENTA (primero: Lean).

Contraparte guest de `tool_vsock.py` (el contrato). Corre DENTRO de una VM Firecracker efímera por
herramienta: conecta al supervisor (CID=2, puerto fijo) por vsock, recibe UN `tool_task`, ejecuta la
herramienta sobre la entrada, manda UN único `tool_result` y se apaga.

NO valida al host ni arranca VMs: solo produce un resultado bien formado y termina. El supervisor
valida y destruye la VM. El framing es `monitor_ipc` (uint32 BE + JSON), idéntico al agente.

Por qué one-shot (no un loop de servicio como `agent_vsock.py`): una tarea de herramienta es un
solo ciclo `task → result`. Mantener la VM viva para otra tarea ampliaría la superficie (estado
residual entre tareas); el modelo es VM efímera por tarea.
"""
import os
import socket
import subprocess
import sys
import tempfile
import time

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import monitor_ipc as IPC  # noqa: E402

VSOCK_PORT = int(os.environ.get("HCMA_TOOL_VSOCK_PORT", "5001"))
CID_HOST = getattr(socket, "VMADDR_CID_HOST", 2)

# UID no-root del guest de herramienta (drop-privileges, mismo patrón que agent_supervisor.py).
TOOL_UID = int(os.environ.get("HCMA_TOOL_UID", "1000"))
TOOL_GID = int(os.environ.get("HCMA_TOOL_GID", "1000"))


def _resolve_lean_bin():
    # El rootfs de Lean instala el binario en /usr/local/bin/lean; en dev/host está en ~/.elan.
    for c in (os.environ.get("HCMA_LEAN_BIN"), "/usr/local/bin/lean",
              os.path.expanduser("~/.elan/bin/lean")):
        if c and os.path.exists(c):
            return c
    return "/usr/local/bin/lean"


LEAN_BIN = _resolve_lean_bin()

# elan resuelve su home con ELAN_HOME (o $HOME/.elan). En el GUEST (VM) el toolchain vive en
# /usr/local/elan y hay que forzar ELAN_HOME (el tool corre como hcma-tool, cuyo ~/.elan está
# vacío). En el HOST (test/dev) el toolchain vive en ~/.elan y NO hay que forzarlo: por eso solo
# se fuerza cuando el directorio del guest existe. Configurable vía HCMA_ELAN_HOME.
_ELAN_HOME_GUEST = "/usr/local/elan"
ELAN_HOME = os.environ.get("HCMA_ELAN_HOME")
if ELAN_HOME is None:
    ELAN_HOME = _ELAN_HOME_GUEST if os.path.isdir(_ELAN_HOME_GUEST + "/toolchains") else None


def _uptime():
    """Segundos desde el arranque del guest (para el desglose de tiempos del supervisor)."""
    try:
        with open("/proc/uptime") as f:
            return float(f.read().split()[0])
    except Exception:
        return -1.0

# tope del fragmento de salida que se manda en el result (el resto no sale de la VM).
MAX_SALIDA_BYTES = 4096


def _run_lean(entrada):
    """Ejecuta `lean` sobre el contenido de `entrada`. Devuelve (estado, resultado).

    `entrada` = {"contenido": <fuente .lean>}. La salida se acota a MAX_SALIDA_BYTES: nunca sale el
    stdout/stderr crudo completo de la VM.

    Nota: `lean` sale 0 aunque la prueba use `sorry` (placeholder válido, solo warning). Por eso
    `sorries` se reporta como METADATO aparte: es el HOST el que debe rechazar una prueba con
    `sorries=True` (el guest no decide si una prueba es real).
    """
    src = (entrada or {}).get("contenido")
    if not isinstance(src, str) or not src.strip():
        return "error", {"n_errores": 1, "salida": "entrada sin contenido", "sorries": False}
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "input.lean")
        with open(path, "w", encoding="utf-8") as f:
            f.write(src)
        try:
            env = dict(os.environ)
            if ELAN_HOME:
                env["ELAN_HOME"] = ELAN_HOME
            r = subprocess.run([LEAN_BIN, path], capture_output=True, text=True, timeout=120, env=env)
        except (subprocess.TimeoutExpired, OSError) as e:
            return "error", {"n_errores": 1, "salida": repr(e)[:MAX_SALIDA_BYTES], "sorries": False}
    out = (r.stdout or "") + (r.stderr or "")
    sorries = "sorry" in out.lower()
    return ("ok" if r.returncode == 0 else "error"), {
        "n_errores": 0 if r.returncode == 0 else 1,
        "exit_code": r.returncode,
        "sorries": sorries,
        "salida": out[:MAX_SALIDA_BYTES],
    }


def run_tool(herramienta, entrada):
    """Dispatcher por herramienta. Solo `lean` está soportada en este guest mínimo."""
    if herramienta == "lean":
        return _run_lean(entrada)
    return "error", {"n_errores": 1,
                     "salida": f"herramienta no soportada en este guest: {herramienta!r}"}


def handle_one_task(sock, run=run_tool):
    """Recibe UN `tool_task`, ejecuta la tool, manda UN `tool_result`. Devuelve `tarea_id`.

    `run` es inyectable para tests (no exige el binario `lean` en el flujo de mensajes).
    """
    op = IPC.receive_frame(sock)
    tarea_id = op.get("tarea_id")
    herramienta = op.get("herramienta")
    t0 = time.time()
    estado, resultado = run(herramienta, op.get("entrada", {}))
    t_run = time.time() - t0
    print("[tool-guest] tool run %.2fs" % t_run, file=sys.stderr)
    salida = (resultado or {}).get("salida", "") or ""
    IPC.send_frame(sock, {
        "tipo": "tool_result",
        "tarea_id": tarea_id,
        "estado": estado,                 # "ok" | "error"
        "resultado": resultado,
        "artefacto_hash": None,           # Lean no produce artefacto de salida
        "log_resumen": salida[:1024],
    })
    return tarea_id


def _drop_privileges():
    # Mismo patrón que agent_supervisor.py: clear groups, setgid, setuid; fail-closed si queda root.
    try:
        os.setgroups([])
    except (AttributeError, OSError):
        pass
    try:
        os.setgid(TOOL_GID)
        os.setuid(TOOL_UID)
    except OSError:
        return False
    return os.geteuid() != 0 and os.getuid() != 0


def main():
    # one-shot: conecta, resuelve UNA tarea, y RETORNA (exit). El `poweroff` lo hace /init como
    # root (este proceso corre sin privilegios). Reintenta solo si el connect falla (el supervisor
    # puede no estar escuchando todavía en el arranque).
    if not _drop_privileges():
        print("[tool-guest] FAILED to drop privileges; refusing to run as root", file=sys.stderr)
        return
    while True:
        sock = None
        try:
            sock = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
            sock.settimeout(15.0)
            sock.connect((CID_HOST, VSOCK_PORT))
            print("[tool-guest] connected uptime=%.2f" % _uptime(), file=sys.stderr)
            handle_one_task(sock)
            print("[tool-guest] done uptime=%.2f" % _uptime(), file=sys.stderr)
            return
        except Exception as e:
            print("[tool-guest] reconectando (%s)" % e, file=sys.stderr)
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
        time.sleep(2)


if __name__ == "__main__":
    main()
