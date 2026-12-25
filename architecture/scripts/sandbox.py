#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""sandbox.py — helper genérico de bwrap (aislamiento de proceso por tool).

Extraído del patrón de `lean_verifier._bwrap` para reusarlo en otras tools (openfoam, kicad, …).
Propiedades del sandbox:
  - sin red (`--unshare-all` incluye net)
  - sin capabilities (`--cap-drop ALL`)
  - rootfs read-only salvo `/work` (el `run_dir`) y `/tmp` privado (tmpfs)
  - env limpio (`--clearenv`): no hereda el env del proceso (evita leaks de API keys)
  - `HOME`/`TMPDIR` apuntan a `/work`

Sin `bwrap` el sandbox no está disponible: el caller debe fallar cerrado (ver `sandbox_available`).
"""
import hashlib
import os
import shutil
import subprocess
import sys

_SANDBOX_DIR = os.path.dirname(os.path.abspath(__file__))
if _SANDBOX_DIR not in sys.path:
    sys.path.insert(0, _SANDBOX_DIR)

import vcs as _vcs  # noqa: E402


def sandbox_available():
    """¿Hay bwrap? Sin él, el sandbox no está disponible (fail-closed)."""
    return shutil.which("bwrap") is not None


def python_interpreter():
    """Resuelve un python3 bajo /usr o /bin (montados en el sandbox) para los workers stdlib-only.

    calculator/skill_lib ejecutan un worker inline (stdlib-only) con `[<python>, "-c", ...]`. Ese
    intérprete DEBE estar montado en el sandbox (`--ro-bind /usr /lib /lib64 /bin`). En CI con
    `setup-python@v5`, `sys.executable` apunta a `/opt/hostedtoolcache` (NO montado) y bwrap fallaría
    al ejecutarlo. Devuelve una ruta bajo /usr o /bin si existe; si no, cae a `sys.executable` (el
    caller detectará el fallo al ejecutar dentro del sandbox).
    """
    for cand in (shutil.which("python3"), "/usr/bin/python3", "/bin/python3"):
        if cand and os.path.exists(cand) and (cand.startswith("/usr/") or cand.startswith("/bin/")):
            return cand
    exe = sys.executable
    if exe.startswith(("/usr/", "/bin/")):
        return exe
    return shutil.which("python3") or exe


def python_site_packages():
    """Devuelve el directorio site-packages que contiene a fitz (pymupdf), para ro-bind + sys.path
    en el sandbox. fitz vive FUERA de /usr (p. ej. ~/.local/lib/python3.14/site-packages), así que sin
    este ro-bind el worker bwrap no puede importarlo. Devuelve None si fitz no es importable (el
    caller debe fallar cerrado).

    Importar fitz acá solo carga el módulo (no parsea PDFs): el riesgo de MuPDF está en `fitz.open()`
    sobre bytes no confiables, que es lo que el worker ejecuta DENTRO del sandbox.
    """
    try:
        import fitz
    except Exception:
        return None
    f = getattr(fitz, "__file__", None)
    if not f:
        return None
    d = os.path.dirname(os.path.abspath(f))
    # fitz es un paquete (…/site-packages/fitz/__init__.py) → subir al site-packages;
    # si fuera un módulo suelto (…/site-packages/fitz.py) → el directorio ya es site-packages.
    if os.path.basename(f).startswith("__init__."):
        d = os.path.dirname(d)
    return d


def _command(run_dir, cmd_args, ro_bind=None, env=None):
    """Construye el argv de bwrap (sin ejecutar)."""
    cmd = [
        "bwrap",
        "--die-with-parent",
        "--unshare-all",       # user+ipc+pid+net+uts+cgroup (aislamiento completo)
        "--new-session",
        "--clearenv",          # no heredar el env (evita leaks de API keys)
        "--cap-drop", "ALL",   # sin capabilities dentro del sandbox
        # read-only rootfs (libc/ld + libs de sistema). NO /etc completo (expuso /etc/hcma/*).
        "--ro-bind", "/usr", "/usr",
        "--ro-bind", "/lib", "/lib",
        "--ro-bind", "/lib64", "/lib64",
        "--ro-bind", "/bin", "/bin",
    ]
    for src, dst in (ro_bind or []):
        cmd += ["--ro-bind", src, dst]
    cmd += [
        "--bind", run_dir, "/work",   # run dir (rw) montado en /work
        "--tmpfs", "/tmp",            # /tmp privado (no filtra entre runs)
        "--proc", "/proc",
        "--dev", "/dev",
        "--chdir", "/work",
        "--setenv", "HOME", "/work",
        "--setenv", "TMPDIR", "/work",
    ]
    # ro-bind SOLO las entradas de /etc que el loader necesita (no /etc completo).
    for _etc in ("/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d",
                 "/etc/alternatives", "/etc/localtime", "/etc/fonts"):
        if os.path.exists(_etc):
            cmd += ["--ro-bind", _etc, _etc]
    for k, v in (env or {}).items():
        cmd += ["--setenv", k, v]
    cmd += ["--"] + list(cmd_args)
    return cmd


def run_sandboxed(run_dir, cmd_args, *, ro_bind=None, env=None, timeout=60, preexec_fn=None,
                  input=None):
    """Ejecuta `cmd_args` en bwrap. Devuelve el `CompletedProcess` (el exit code es el del comando
    interno; bwrap lo propaga). `ro_bind` = iterable de (src, dst) extra; `env` = variables extra
    (HOME/TMPDIR ya apuntan a /work). `input` = texto a escribir en stdin del comando interno
    (bwrap lo propaga por pipe), opcional.

    Gate VCS centralizado (fail-closed) ANTES de ejecutar: `vcs.execution_gate()`. Política por
    env (default COMPATIBLE => continúa y declara honesto; STRICT => bloquea si falta la garantía).
    La decisión queda en `result.vcs_decision` (declaration/decision/missing)."""
    vcs_decision = _vcs.execution_gate()
    cmd = _command(run_dir, cmd_args, ro_bind=ro_bind, env=env)
    r = subprocess.run(cmd, capture_output=True, text=True, check=False,
                       timeout=timeout, start_new_session=True,
                       preexec_fn=preexec_fn, input=input)
    try:
        r.vcs_decision = vcs_decision
    except AttributeError:
        pass
    return r


def check_version(expected, version_cmd, *, timeout=30):
    """Ejecuta `version_cmd` (p. ej. `["lean", "--version"]`) y verifica que el output contenga
    `expected` (versión EXACTA). Devuelve `(ok, detalle)`; fail-closed: si no coincide, el detalle
    es "versión esperada X, resuelta Y"."""
    try:
        r = subprocess.run(list(version_cmd), capture_output=True, text=True,
                           timeout=timeout, check=False)
    except FileNotFoundError:
        return False, f"comando de versión no encontrado: {list(version_cmd)[0]}"
    except subprocess.TimeoutExpired:
        return False, f"timeout ({timeout}s) obteniendo la versión"
    out = " ".join(((r.stdout or "") + " " + (r.stderr or "")).split())
    if expected in out:
        return True, out[:120]
    return False, f"versión esperada {expected}, resuelta {out[:120]}"


def tree_sha256(root):
    """sha256 del árbol `root`: hash ordenado de (ruta_relativa + contenido) de cada archivo."""
    h = hashlib.sha256()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for fn in sorted(filenames):
            p = os.path.join(dirpath, fn)
            rel = os.path.relpath(p, root)
            h.update(rel.encode()); h.update(b"\0")
            with open(p, "rb") as f:
                h.update(f.read())
            h.update(b"\0")
    return "sha256:" + h.hexdigest()


def check_tree_hash(root, expected):
    """Verifica que el sha256 del árbol `root` coincida con `expected` (pin por hash).
    Devuelve `(ok, detalle)`; fail-closed si no coincide."""
    actual = tree_sha256(root)
    if actual == expected:
        return True, actual
    return False, f"hash esperado {expected}, resuelto {actual}"
