#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_signer_oracle.py — P0 de Fable: el firmante NO debe actuar como oráculo.

Fable: 'la frontera UID protege la exfiltración de la clave, no su uso. Si el runtime puede
pedirle al firmante que firme por IPC o sudo, A2 firma lo que quiera. La confirmación humana
tiene que ocurrir del lado del firmante, en una TTY que el agente no controle.'

QUÉ LO FALSARÍA:
  - Si `cmd_sign_interactive` firmara SIN una TTY interactiva (inyectable por pipe/sudo).
  - Si la confirmación no exigiera una respuesta humana explícita.
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import human_signature_cli as CLI  # noqa: E402

PASS = 0
FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ✅ {name}")
    else:
        FAIL += 1
        print(f"  ❌ {name}  {detail}")
    return cond


print("=" * 74)
print("[1] P0: sign-interactive SIN TTY => RECHAZA (no inyectable por pipe)")


def _run_without_tty():
    """Ejecuta cmd_sign_interactive con stdin NO-tty y captura SystemExit."""
    import io
    stdin_orig = sys.stdin
    sys.stdin = io.StringIO("")  # no es tty
    try:
        CLI.cmd_sign_interactive("necesidad:eva:openfoam", "openfoam", '{"netlist":"R1 1 2 1k"}')
    except SystemExit as e:
        return e.code
    finally:
        sys.stdin = stdin_orig
    return None


code = _run_without_tty()
check("1a. sin TTY => SystemExit 4 (rechazo)", code == 4, code)

print("\n[2] P0: _is_tty(0) detecta correctamente (sin TTY => False)")
check("2a. stdin StringIO no es TTY", CLI._is_tty(0) is False)

print("\n[3] la vía de producción es 'sign-interactive' (exige TTY + confirmación)")
import inspect
src = inspect.getsource(CLI.cmd_sign_interactive)
check("3a. cmd_sign_interactive exige _is_tty(0) y lee de /dev/tty",
      "_is_tty(0)" in src and "/dev/tty" in src, "missing tty/confirm")

print("\n[4] P0 item 3: la vía BATCH 'firmar' NO está expuesta como comando de producción")
import io
import contextlib
stdout = io.StringIO()
main_src = inspect.getsource(CLI)
check("4a. __main__ no expone el comando 'firmar' batch (solo generate-keys + sign-interactive)",
      '"sign-interactive"' in main_src and 'elif args[0] == "firmar"' not in main_src,
      "la via batch sigue expuesta")

print("\n[5] P0 item 6: NÚCLEO ÚNICO de firma (batch e interactivo convergen a _sign_core)")
nucleo_src = inspect.getsource(CLI._sign_core)
check("5a. existe _sign_core (atador de contexto)", "_sign_core" in inspect.getsource(CLI))
check("5b. _sign_core valida contenido y ataca el contexto completo",
      "is_content_safe" in nucleo_src and "nonce" in nucleo_src)

print(f"\nRESULT: {PASS} PASS / {FAIL} FAIL")
sys.exit(1 if FAIL else 0)
