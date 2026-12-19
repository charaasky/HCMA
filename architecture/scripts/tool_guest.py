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
import glob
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
MAX_OUTPUT_BYTES = 4096

# Historical public name remains available.
MAX_SALIDA_BYTES = MAX_OUTPUT_BYTES
LEGACY_MAX_SALIDA_BYTES = MAX_SALIDA_BYTES


def _find_leanchecker():
    """Resuelve `leanchecker` (binario hermano del `lean` real, en <toolchain>/bin)."""
    homes = []
    if ELAN_HOME:
        homes.append(ELAN_HOME)
    homes.append(os.path.expanduser("~/.elan"))
    for h in homes:
        for c in glob.glob(os.path.join(h, "toolchains", "*", "bin", "leanchecker")):
            if os.path.exists(c):
                return c
    return None


def _parsear_axiomas(output, name):
    """Extrae la lista de axiomas de `#print axioms {name}`. None si no hay línea (fail-closed).

    Espejo de `lean_verifier._parsear_axiomas`: el guest es autocontenido y no importa el host.
    El HOST decide si la lista ⊆ permitidos; acá solo se EXTrae mecánicamente."""
    if not output:
        return None
    marcador = f"'{name}'"
    for line in output.splitlines():
        line = line.strip()
        if marcador not in line:
            continue
        if "does not depend on any axioms" in line:
            return []
        if "depends on axioms:" in line:
            i = line.find("[")
            j = line.find("]")
            if i != -1 and j != -1 and j > i:
                inner = line[i + 1:j].strip()
                if not inner:
                    return []
                return [a.strip() for a in inner.split(",") if a.strip()]
            return None
    return None


def _run_lean(input_value):
    """Ejecuta `lean` sobre `entrada`. Devuelve (estado, resultado).

    - `entrada = {"contenido": <fuente .lean>}` -> chequeo simple (compilar + reportar).
    - `entrada = {"contenido": <fuente .lean>, "nombre": <teorema>}` -> verificación formal en
      3 fases: (1) compilar `Proof.lean`, (2) auditar axiomas con `import Proof` + `#print axioms
      {nombre}`, (3) re-chequear con `leanchecker`. El guest es core-Lean (sin Mathlib): un
      `import Mathlib` falla fail-closed.

    El HOST es quien DECIDE (axiomas ⊆ permitidos, `sorries`) a partir de estos campos; el guest
    solo reporta. `lean` sale 0 con `sorry` (placeholder válido): `sorries` es metadata aparte.
    """
    src = (input_value or {}).get("contenido")
    if not isinstance(src, str) or not src.strip():
        return "error", {"n_errores": 1, "salida": "entrada sin contenido", "sorries": False,
                         "axiomas": None, "recheck_ok": False}
    name = (input_value or {}).get("nombre")

    env = dict(os.environ)
    if ELAN_HOME:
        env["ELAN_HOME"] = ELAN_HOME
    env["LEAN_NUM_THREADS"] = "1"
    env["LEAN_SRC_PATH"] = ""

    if not name:
        # chequeo simple: un solo archivo, sin auditoría de axiomas ni re-chequeo.
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "input.lean")
            with open(path, "w", encoding="utf-8") as f:
                f.write(src)
            try:
                r = subprocess.run([LEAN_BIN, path], capture_output=True, text=True,
                                   timeout=120, env=env)
            except (subprocess.TimeoutExpired, OSError) as e:
                return "error", {"n_errores": 1, "salida": repr(e)[:MAX_OUTPUT_BYTES],
                                 "sorries": False, "axiomas": None, "recheck_ok": False}
        out = (r.stdout or "") + (r.stderr or "")
        return ("ok" if r.returncode == 0 else "error"), {
            "n_errores": 0 if r.returncode == 0 else 1,
            "exit_code": r.returncode,
            "sorries": "sorry" in out.lower(),
            "salida": out[:MAX_OUTPUT_BYTES],
            "axiomas": None, "recheck_ok": False,
        }

    # verificación formal (3 fases). Sin leanchecker no hay re-chequeo: fail-closed.
    checker = _find_leanchecker()
    if checker is None:
        return "error", {"n_errores": 1, "salida": "leanchecker no disponible", "sorries": False,
                         "axiomas": None, "recheck_ok": False}
    troot = os.path.dirname(os.path.dirname(checker))  # <toolchain>/bin/leanchecker -> <toolchain>

    with tempfile.TemporaryDirectory() as d:
        proof = os.path.join(d, "Proof.lean")
        with open(proof, "w", encoding="utf-8") as f:
            f.write(src)
        audit = os.path.join(d, "Audit.lean")
        with open(audit, "w", encoding="utf-8") as f:
            f.write(f"import Proof\n#print axioms {name}\n")
        env["LEAN_PATH"] = d + ":" + os.path.join(troot, "lib", "lean")
        # leanchecker invoca `lean` como proceso EXTERNO (no usa LEAN_BIN): su bin/ debe estar
        # en PATH (mismo que lean_verifier._execute_leanchecker).
        env["PATH"] = os.path.dirname(checker) + ":" + env.get("PATH", "/usr/bin:/bin")
        try:
            # `-o Proof.olean` es necesario: `lean` por defecto no escribe el .olean (solo
            # type-checkea), y el audit (import Proof) + leanchecker lo necesitan.
            r1 = subprocess.run([LEAN_BIN, "-o", "Proof.olean", "Proof.lean"],
                                capture_output=True, text=True, timeout=120, env=env, cwd=d)
            r2 = subprocess.run([LEAN_BIN, "Audit.lean"],
                                capture_output=True, text=True, timeout=120, env=env, cwd=d)
            r3 = subprocess.run([checker, "Proof"],
                                capture_output=True, text=True, timeout=120, env=env, cwd=d)
        except (subprocess.TimeoutExpired, OSError) as e:
            return "error", {"n_errores": 1, "salida": repr(e)[:MAX_OUTPUT_BYTES],
                             "sorries": False, "axiomas": None, "recheck_ok": False}

    out = (r1.stdout or "") + (r1.stderr or "")
    axiomas = _parsear_axiomas((r2.stdout or "") + "\n" + (r2.stderr or ""), name)
    return ("ok" if r1.returncode == 0 else "error"), {
        "n_errores": 0 if r1.returncode == 0 else 1,
        "exit_code": r1.returncode,
        "sorries": "sorry" in out.lower(),
        "salida": out[:MAX_OUTPUT_BYTES],
        "axiomas": axiomas,
        "recheck_ok": r3.returncode == 0,
    }


import functools as _api_compat_functools

_LEGACY_API_KEYWORDS = {'herramienta': 'tool', 'entrada': 'input_data'}


def _accept_legacy_api_keywords(function):
    """Accept historical keyword names without changing serialized fields."""
    @_api_compat_functools.wraps(function)
    def wrapper(*args, **kwargs):
        for old, new in _LEGACY_API_KEYWORDS.items():
            if old in kwargs:
                if new in kwargs:
                    raise TypeError(f"{function.__name__} received both {old} and {new}")
                kwargs[new] = kwargs.pop(old)
        return function(*args, **kwargs)
    return wrapper


@_accept_legacy_api_keywords
def run_tool(tool, input_data):
    """Dispatcher por herramienta. Solo `lean` está soportada en este guest mínimo."""
    if tool == "lean":
        return _run_lean(input_data)
    return "error", {"n_errores": 1,
                     "salida": f"herramienta no soportada en este guest: {tool!r}"}


def handle_one_task(sock, run=run_tool):
    """Recibe UN `tool_task`, ejecuta la tool, manda UN `tool_result`. Devuelve `tarea_id`.

    `run` es inyectable para tests (no exige el binario `lean` en el flujo de mensajes).
    """
    op = IPC.receive_frame(sock)
    task_id = op.get("tarea_id")
    tool = op.get("herramienta")
    t0 = time.time()
    state, result = run(tool, op.get("entrada", {}))
    t_run = time.time() - t0
    print("[tool-guest] tool run %.2fs" % t_run, file=sys.stderr)
    output = (result or {}).get("salida", "") or ""
    IPC.send_frame(sock, {
        "tipo": "tool_result",
        "tarea_id": task_id,
        "estado": state,                 # "ok" | "error"
        "resultado": result,
        "artefacto_hash": None,           # Lean no produce artefacto de salida
        "log_resumen": output[:1024],
    })
    return task_id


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


CONNECT_MAX_TRIES = int(os.environ.get("HCMA_TOOL_CONNECT_TRIES", "10"))
CONNECT_RETRY_S = float(os.environ.get("HCMA_TOOL_CONNECT_RETRY", "2.0"))


def main():
    # one-shot: conecta (retry acotado SOLO del connect), resuelve UNA tarea, y RETORNA siempre.
    # El `poweroff` lo hace /init como root (este proceso corre sin privilegios).
    if not _drop_privileges():
        print("[tool-guest] FAILED to drop privileges; refusing to run as root", file=sys.stderr)
        return

    # (issue #223) retry del connect SOLO, acotado en intentos: el supervisor puede no estar
    # escuchando todavía en el arranque. Una tarea que falló tras conectar NO debe reintentar.
    sock = None
    for intento in range(CONNECT_MAX_TRIES):
        try:
            sock = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
            sock.settimeout(15.0)
            sock.connect((CID_HOST, VSOCK_PORT))
            break
        except Exception as e:
            print("[tool-guest] conectando (%d/%d): %s" % (intento + 1, CONNECT_MAX_TRIES, e),
                  file=sys.stderr)
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
                sock = None
            time.sleep(CONNECT_RETRY_S)
    else:
        print("[tool-guest] connect agotado (%d intentos); apagando la VM" % CONNECT_MAX_TRIES,
              file=sys.stderr)
        return

    print("[tool-guest] connected uptime=%.2f" % _uptime(), file=sys.stderr)

    # (issue #223) UNA sola tarea, en try/finally que cierra el socket; SIEMPRE retorna (incluso
    # ante error de framing/tarea) para que /init apague la VM en vez de reintentar hasta exec_timeout.
    try:
        handle_one_task(sock)
        print("[tool-guest] done uptime=%.2f" % _uptime(), file=sys.stderr)
    except Exception as e:
        print("[tool-guest] task error (apagando): %s" % e, file=sys.stderr)
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


if __name__ == "__main__":
    main()
