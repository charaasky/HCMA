#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Regresión (auditoría #5): un log de gVisor inflado no suprime el reporte de escape/salida.

Antes `reportar_log_gvisor` leía TODO el log y lo mandaba en UN frame; un log > 1 MiB reventaba
`FrameError` sin capturar, así que `reportar_exit_anomalo` nunca corría. Ahora se lee SOLO la cola
y se trocea en frames < 1 MiB; y en `__main__` el reporte de salida va en `finally`.
"""
import json
import os
import sys
import tempfile

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import agent_launcher as A  # noqa: E402
import monitor_ipc as IPC  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(f"  [{'OK' if cond else 'FAIL'}] {name}" + (f"  {detail}" if not cond else ""))
    if not cond:
        FAIL.append(name)
    return cond


class _FakeSock:
    def close(self):
        pass


def test_read_log_tail():
    tmp = tempfile.mkdtemp(prefix="tail_")
    path = os.path.join(tmp, "log")
    N = 200_000
    with open(path, "w") as f:
        for i in range(N):
            f.write("l%07d\n" % i)  # ~10 bytes/line => ~2 MB total (> MAX_LOG_TAIL_BYTES)
    lines = A._read_log_tail(path)
    check("lee solo la cola (acotado, no todo)", 0 < len(lines) < N, len(lines))
    check("la última línea está presente", lines[-1] == "l%07d" % (N - 1), lines[-1])


def test_log_chunked_no_frame_error():
    tmp = tempfile.mkdtemp(prefix="glog_")
    A.GVISOR_LOG = os.path.join(tmp, "debug.log")
    line = "x" * 100
    with open(A.GVISOR_LOG, "w") as f:
        for _ in range(18_000):  # 18k * 100 = 1.8 MB (> 1 MiB frame)
            f.write(line + "\n")

    frames = []

    class FakeClient:
        def __init__(self, sock):
            self.sock = sock

        def request(self, op):
            payload = json.dumps(op, ensure_ascii=False).encode("utf-8")
            assert len(payload) < IPC.MAX_FRAME_BYTES, "frame excede 1 MiB"
            frames.append(op)
            return {"ok": True}

    orig_connect = A.connect_monitor
    orig_client = A.IPC.MonitorClient
    A.connect_monitor = lambda: _FakeSock()
    A.IPC.MonitorClient = FakeClient
    try:
        r = A.reportar_log_gvisor("ag-1")
    finally:
        A.connect_monitor = orig_connect
        A.IPC.MonitorClient = orig_client

    check("reportar_log_gvisor no lanza con log de 1.8 MB", r is True, r)
    check("se troceó en varios frames", len(frames) >= 2, f"frames={len(frames)}")
    total = sum(len(op["lineas"]) for op in frames)
    check("se enviaron líneas (la cola)", total > 0, total)


if __name__ == "__main__":
    test_read_log_tail()
    test_log_chunked_no_frame_error()
    print("\nRESULTADO:", "OK" if not FAIL else f"{len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)
