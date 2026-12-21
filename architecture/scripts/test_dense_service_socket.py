#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_dense_service_socket.py — tests del servicio dense SIN numpy (corren en CI estándar).

A diferencia de `test_dense_service.py` (que exige `.venv-semantic`/numpy y hace SKIP sin él), este
cubre los bordes de transporte/concurrencia/robustez del fix #254 con solo stdlib (socketpair +
framing IPC + monkeypatch de `retrieve`):

  1. `_clamp_top_k`: acota top_k a [1,100]; entradas no numéricas/None caen a 5.
  2. `_reject_saturated`: ante saturación responde `saturado` y cierra sin bloquear el accept.
  3. `_handle_conn`: ante un error interno (retrieve lanza) loguea tipo+motivo a stderr (sin el
     query ni valores), devuelve `{"ok": True, "facts": []}` (degrada a sparse) y libera el slot.

Exit 0 = OK, 1 = FAIL.
"""
import io
import os
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import dense_retrieval_service as D  # noqa: E402  (numpy/torch solo se importan lazy)
import monitor_ipc as IPC  # noqa: E402

FAIL = []


def check(cond, label):
    print(("  ✅ " if cond else "  ❌ ") + label)
    if not cond:
        FAIL.append(label)


def test_clamp_top_k():
    check(D._clamp_top_k(5) == 5, "top_k válido (5) se conserva")
    check(D._clamp_top_k(1) == 1, "top_k 1 se conserva")
    check(D._clamp_top_k(100) == 100, "top_k 100 se conserva")
    check(D._clamp_top_k(0) == 1, "top_k 0 -> 1")
    check(D._clamp_top_k(-3) == 1, "top_k negativo -> 1")
    check(D._clamp_top_k(10000) == 100, "top_k >100 -> 100")
    check(D._clamp_top_k("abc") == 5, "top_k no numérico -> 5")
    check(D._clamp_top_k(None) == 5, "top_k None -> 5")
    check(D._clamp_top_k(True) == 5, "top_k bool True -> 5 (int(True)==1, rechazado)")
    check(D._clamp_top_k(False) == 5, "top_k bool False -> 5 (rechazado)")


def test_reject_saturated():
    import socket
    a, b = socket.socketpair()
    try:
        b.settimeout(10.0)
        D._reject_saturated(a)
        resp = IPC.receive_frame(b)
        check(resp.get("ok") is False and resp.get("saturado") is True,
              f"saturación: responde 'saturado' y cierra ({resp})")
    finally:
        a.close()
        b.close()


def test_handle_conn_logging_and_fallback():
    import socket
    a, b = socket.socketpair()
    orig_retrieve = D.retrieve
    orig_peer = D.PEER_UID
    D.PEER_UID = os.getuid()
    # retrieve lanza un error interno (store caído, etc.): debe degradar a facts vacíos y loguear.
    D.retrieve = lambda query, top_k, user: (_ for _ in ()).throw(RuntimeError("boom interno"))
    err_buf = io.StringIO()
    old_stderr = sys.stderr
    try:
        # contrato: _handle_conn corre tras un acquire exitoso; libera el slot en finally.
        check(D._sem.acquire(blocking=False), "pre: semáforo adquiere un slot")
        sys.stderr = err_buf
        b.settimeout(10.0)
        t = threading.Thread(target=lambda: D._handle_conn(a))
        t.start()
        IPC.send_frame(b, {"query": "hola", "top_k": 5, "usuario": None})
        resp = IPC.receive_frame(b)
        t.join(timeout=10.0)
        check(resp == {"ok": True, "facts": []},
              f"fallback: facts vacíos ante error interno ({resp})")
        check(not t.is_alive(), "hilo de atención terminó")
        # el slot debe haberse liberado (no quedó retenido por el error).
        check(D._sem.acquire(blocking=False), "semáforo liberado tras _handle_conn")
        D._sem.release()
    finally:
        sys.stderr = old_stderr
        D.retrieve = orig_retrieve
        D.PEER_UID = orig_peer
        a.close()
        b.close()
    err_text = err_buf.getvalue()
    check("RuntimeError" in err_text, f"log: tipo de error al stderr (stderr={err_text!r})")
    check("boom interno" in err_text, "log: motivo resumido al stderr")
    check("hola" not in err_text, "log: NO filtra el texto del query")


def test_get_index_retry_bounded():
    # Si el store cambia durante CADA build (seq_after != seq), _get_index reintenta ACOTADO y
    # degrada a (None, None) sin girar (el gateway cae a sparse). No toca numpy (_build fakeado).
    orig_sv = D._store_version
    orig_build = D._build
    orig_load = D._load_index
    state = {"v": 1}
    calls = {"n": 0}
    D._caches.clear()
    D._caches_order.clear()
    try:
        D._load_index = lambda user, seq: None
        D._store_version = lambda: state["v"]

        def fake_build(user):
            calls["n"] += 1
            state["v"] += 1  # escritura concurrente durante el build => seq_after != seq
            return {"docs": [], "embs": []}
        D._build = fake_build
        res = D._get_index(None)
        check(res == (None, None), f"_get_index agota reintentos y degrada a (None, None): {res}")
        check(calls["n"] <= 1 + D._MAX_BUILD_RETRIES,
              f"build acotado: calls={calls['n']} <= {1 + D._MAX_BUILD_RETRIES}")
    finally:
        D._store_version = orig_sv
        D._build = orig_build
        D._load_index = orig_load
        D._caches.clear()
        D._caches_order.clear()


def test_max_workers_from_env():
    # _max_workers_from_env lee el env en cada llamada (no el valor module-level _MAX_WORKERS).
    saved = dict(os.environ)
    try:
        for val, exp in [("8", 8), ("4", 4), ("abc", 8), ("-3", 8), ("0", 8), ("", 8)]:
            os.environ["HCMA_DENSE_MAX_WORKERS"] = val
            check(D._max_workers_from_env() == exp, f"_max_workers_from_env({val!r}) == {exp}")
        os.environ.pop("HCMA_DENSE_MAX_WORKERS", None)
        check(D._max_workers_from_env() == 8, "_max_workers_from_env(sin env) == 8 (default)")
    finally:
        os.environ.clear()
        os.environ.update(saved)


def main():
    print("== test_dense_service_socket (top_k + saturación + logging, sin numpy) ==")
    test_clamp_top_k()
    test_max_workers_from_env()
    test_reject_saturated()
    test_handle_conn_logging_and_fallback()
    test_get_index_retry_bounded()
    print(f"\nRESULT: {len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
