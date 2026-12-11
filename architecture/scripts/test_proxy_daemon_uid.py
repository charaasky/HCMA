#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_proxy_daemon_uid.py — fail-closed del UID del monitor en hcma_proxy_daemon.main().

`main()` debe morir (exit 1) si NO resuelve el UID del monitor (sin `/etc/hcma/uids.env` ni
`HCMA_MONITOR_UID`), y proseguir (crear el socket) si lo resuelve. Cubre el camino que
`test_proxy_daemon_frame.py` NO toca (main(), no `_atender_frame`).
"""
import contextlib
import io
import os
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import hcma_proxy_daemon as DA  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _run_main():
    """Ejecuta DA.main() capturando el sys.exit y el stderr. Devuelve (exit_code, stderr)."""
    buf = io.StringIO()
    exit_code = [None]
    orig_exit = sys.exit

    def fake_exit(code=0):
        exit_code[0] = code
        raise SystemExit(code)

    sys.exit = fake_exit
    try:
        with contextlib.redirect_stderr(buf):
            DA.main()
    except SystemExit:
        pass
    finally:
        sys.exit = orig_exit
    return exit_code[0], buf.getvalue()


def main():
    saved_uid = DA.MONITOR_UID
    saved_sock = DA._create_socket_own

    # 1) sin UID => main() muere ANTES de tocar el socket
    DA.MONITOR_UID = None
    code, err = _run_main()
    check("sin UID: main() muere (exit 1)", code == 1, code)
    check("sin UID: mensaje fail-closed", "HCMA_MONITOR_UID no resuelto" in err,
          err.strip()[:80])

    # 2) con UID => main() NO muere por UID; llega a crear el socket (forzamos su fallo)
    DA.MONITOR_UID = 999
    called = []

    def fake_sock():
        called.append(True)
        raise RuntimeError("socket mock")

    DA._create_socket_own = fake_sock
    try:
        code2, err2 = _run_main()
    finally:
        DA._create_socket_own = saved_sock
        DA.MONITOR_UID = saved_uid

    check("con UID: main() llega a crear el socket (no muere por UID)", called == [True], called)
    check("con UID: falla en el socket, no en el UID",
          "no se pudo crear el socket" in err2, err2.strip()[:80])

    print(f"\nRESULT: {len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
