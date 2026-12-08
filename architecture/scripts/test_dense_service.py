#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_dense_service.py — tests del servicio dense (punto 4 + fixes 1-3).

Corre bajo `.venv-semantic` (numpy; no carga el modelo MiniLM real: `_build` se monkeypatchea con
un modelo determinista). Cubre:

  1. SO_PEERCRED (`_peer_uid`): el peer se autentica por UID.
  2. Cache-invalidation end-to-end: build -> delete() -> query -> el hecho NO aparece (el bug real
     estaba en el cache, no en `all_current_scoped`). La firma es MAX(seq) de `facts_log`.
  3. Concurrencia alice/bob: una request no lee el índice del otro usuario (captura dentro del lock).

Uso:  .venv-semantic/bin/python architecture/scripts/test_dense_service.py
"""
import os
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import dense_retrieval_service as D  # noqa: E402  (no importa torch en load)
from sqlite_memory import HCMAMemorySQLite  # noqa: E402

FAIL = []


def check(cond, label):
    print(("  ✅ " if cond else "  ❌ ") + label)
    if not cond:
        FAIL.append(label)


class _FakeModel:
    """Modelo determinista sin torch: vector = suma posicional de los caracteres (normalizado)."""

    def __init__(self, dim=8):
        self.dim = dim

    def encode(self, texts, normalize_embeddings=True, convert_to_numpy=True):
        import numpy as np
        items = texts if isinstance(texts, list) else [texts]
        arr = np.zeros((len(items), self.dim), dtype=np.float32)
        for i, t in enumerate(items):
            for j, ch in enumerate(str(t)):
                arr[i, j % self.dim] += (ord(ch) % 3) + 1.0
        norms = np.linalg.norm(arr, axis=1, keepdims=True) + 1e-9
        return (arr / norms).astype(np.float32)


def _fake_build(usuario):
    """Igual que D._build pero con un modelo determinista (sin SentenceTransformer)."""
    m = HCMAMemorySQLite(D.DB, create_schema=False, read_only=True)
    try:
        facts = m.all_current_scoped(usuario=usuario)
        sv = m.conn.execute("SELECT COALESCE(MAX(seq),0) FROM facts_log").fetchone()[0] or 0
    finally:
        m.close()
    if not facts:
        return None
    model = _FakeModel()
    embs = model.encode([D._text(f) for f in facts])
    return {"model": model, "docs": facts, "embs": embs, "usuario": usuario, "store_version": sv}


def _reset():
    D._cache.update({"model": None, "docs": None, "embs": None, "usuario": None,
                     "store_version": None})


def test_peer_uid():
    import socket
    a, b = socket.socketpair()
    try:
        uid = D._peer_uid(a)  # el peer de 'a' es 'b' (mismo proceso) => os.getuid()
        check(uid == os.getuid(), f"SO_PEERCRED: _peer_uid devuelve el UID del par ({uid})")
    finally:
        a.close()
        b.close()


def test_cache_invalidation_end_to_end():
    fd, db = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    m = HCMAMemorySQLite(db, create_schema=True)
    m.write("color_perro", "gris", source="usuario", verified=True)
    m.close()

    D.DB = db
    orig_build = D._build
    D._build = _fake_build
    _reset()
    try:
        r0 = D.retrieve("color perro", top_k=3, usuario=None)
        check(any(f["key"] == "color_perro" for f in r0),
              "end-to-end: el hecho está antes de revocar")

        m = HCMAMemorySQLite(db, create_schema=False)
        m.delete("color_perro", author="alice", reason="otro", category="otro")
        m.close()

        # La firma facts_log debe invalidar el cache: la 2ª query NO devuelve el hecho retirado.
        r1 = D.retrieve("color perro", top_k=3, usuario=None)
        check(not any(f["key"] == "color_perro" for f in r1),
              "end-to-end: tras delete() el cache se invalida y el hecho NO aparece")
    finally:
        D._build = orig_build
        _reset()
        os.remove(db)


def test_concurrency_alice_bob():
    fd, db = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    m = HCMAMemorySQLite(db, create_schema=True)
    m.write("u:alice:pin_alice", "1111", source="usuario", verified=True)
    m.write("u:bob:pin_bob", "2222", source="usuario", verified=True)
    m.close()

    D.DB = db
    orig_build = D._build
    D._build = _fake_build
    _reset()
    errors = []
    try:
        def worker(u, forbidden):
            try:
                for _ in range(40):
                    facts = D.retrieve("pin", top_k=10, usuario=u)
                    if any(f["key"] == forbidden for f in facts):
                        errors.append((u, forbidden))
            except Exception as e:  # noqa: BLE001
                errors.append(("exc", repr(e)))

        t1 = threading.Thread(target=worker, args=("alice", "u:bob:pin_bob"))
        t2 = threading.Thread(target=worker, args=("bob", "u:alice:pin_alice"))
        t1.start()
        t2.start()
        t1.join()
        t2.join()
    finally:
        D._build = orig_build
        _reset()
        os.remove(db)
    check(not errors, f"concurrencia alice/bob: sin fuga cruzada (errors={errors[:3]})")


def main():
    try:
        import numpy  # noqa: F401  (retrieve/_fake_build lo necesitan)
    except ImportError:
        print("SKIP: numpy no disponible (correr con .venv-semantic/bin/python)")
        sys.exit(0)

    print("== test_dense_service (punto 4 + fixes 1-3) ==")
    test_peer_uid()
    test_cache_invalidation_end_to_end()
    test_concurrency_alice_bob()
    print(f"\nRESULT: {len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
