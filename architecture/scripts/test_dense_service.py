#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_dense_service.py — tests del servicio dense (SO_PEERCRED + invalidación + concurrencia + A/B).

Corre bajo `.venv-semantic` (numpy; no carga el modelo MiniLM real: se setea `D._model` con un
modelo determinista). Cubre:

  1. SO_PEERCRED (`_peer_uid`): el peer se autentica por UID.
  2. Cache-invalidation end-to-end: build -> delete() -> query -> el hecho NO aparece. La firma es
     MAX(seq) de `facts_log` (cambia en delete Y en restore, no solo en INSERT).
  3. Concurrencia alice/bob: una request no lee el índice del otro usuario (captura dentro del lock).
  4. (B) Persistencia: build -> reset memoria -> carga del disco SIN rebuild y responde.

Uso:  .venv-semantic/bin/python architecture/scripts/test_dense_service.py
"""
import os
import shutil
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


def _reset():
    D._caches.clear()
    D._caches_order.clear()


def _setup(db):
    """Prepara el servicio para un store hermético: DB + CACHE_DIR temp + modelo fake (A)."""
    D.DB = db
    D.CACHE_DIR = tempfile.mkdtemp(prefix="dense_cache_")
    D._model = _FakeModel()
    _reset()


class _FakeReranker:
    """Cross-encoder determinista (sin torch): relevancia = nº de tokens compartidos query/candidato."""

    def predict(self, pairs):
        import numpy as np
        return np.array([float(len(set(q.split()) & set(c.split()))) for q, c in pairs],
                        dtype=np.float32)


def _teardown(cache_dir):
    D._model = None
    _reset()
    if cache_dir:
        shutil.rmtree(cache_dir, ignore_errors=True)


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

    _setup(db)
    cache_dir = D.CACHE_DIR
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
        _teardown(cache_dir)
        os.remove(db)


def test_concurrency_alice_bob():
    fd, db = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    m = HCMAMemorySQLite(db, create_schema=True)
    m.write("u:alice:pin_alice", "1111", source="usuario", verified=True)
    m.write("u:bob:pin_bob", "2222", source="usuario", verified=True)
    m.close()

    _setup(db)
    cache_dir = D.CACHE_DIR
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
        _teardown(cache_dir)
        os.remove(db)
    check(not errors, f"concurrencia alice/bob: sin fuga cruzada (errors={errors[:3]})")


def test_persistence_rebuild_from_disk():
    fd, db = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    m = HCMAMemorySQLite(db, create_schema=True)
    m.write("color_perro", "gris", source="usuario", verified=True)
    m.close()

    _setup(db)
    cache_dir = D.CACHE_DIR
    orig_build = D._build
    try:
        r0 = D.retrieve("color perro", top_k=3, usuario=None)
        check(any(f["key"] == "color_perro" for f in r0), "persistencia: build y retrieve OK")
        seq = D._store_version()
        ep, dp = D._cache_files(None, seq)
        check(os.path.exists(ep) and os.path.exists(dp),
              "persistencia: índice escrito en disco (.npy + .json)")

        # reset memoria + prohibir rebuild: retrieve debe cargar del disco (B) y responder.
        _reset()
        D._build = lambda user: (_ for _ in ()).throw(AssertionError("no debe rebuild"))
        r1 = D.retrieve("color perro", top_k=3, usuario=None)
        check(any(f["key"] == "color_perro" for f in r1),
              "persistencia: tras reset, carga del disco SIN rebuild y responde")
    finally:
        D._build = orig_build
        _teardown(cache_dir)
        os.remove(db)


def test_delete_invalidates_persisted_index():
    """El borrado gobernado debe invalidar el índice persistido Y limpiar los archivos viejos.

    Caso real: hablo de mi perra con sinónimos/apodos, borro todo por árbol, y tras un reinicio
    el índice denso no debe servir el hecho borrado ni dejar su valor en claro en el cache viejo."""
    fd, db = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    m = HCMAMemorySQLite(db, create_schema=True)
    m.write("color_perro", "gris", source="usuario", verified=True)
    m.write("alias_perra", "luna", source="usuario", verified=True)
    m.close()

    _setup(db)
    cache_dir = D.CACHE_DIR
    try:
        r0 = D.retrieve("perro", top_k=5, usuario=None)
        check(any(f["key"] == "color_perro" for f in r0), "delete: hecho presente antes de borrar")
        seq_before = D._store_version()
        check(len(os.listdir(cache_dir)) == 2, "delete: índice persistido (2 archivos) antes de borrar")

        m = HCMAMemorySQLite(db, create_schema=False)
        m.delete("color_perro", author="alice", reason="pii", category="pii")
        m.close()
        check(D._store_version() > seq_before, "delete: MAX(seq) cambió tras borrar")

        # restart (reset de memoria): reconstruye/recarga y el hecho borrado no aparece
        _reset()
        r1 = D.retrieve("perro", top_k=5, usuario=None)
        check(not any(f["key"] == "color_perro" for f in r1),
              "delete: tras restart el hecho borrado NO se sirve")

        # derecho al olvido: los archivos del seq VIEJO se eliminaron (no queda el valor en claro)
        stale = [f for f in os.listdir(cache_dir) if (".%d." % seq_before) in f]
        check(not stale, f"delete: archivos del seq viejo limpiados (stale={stale})")
    finally:
        _teardown(cache_dir)
        os.remove(db)


def test_rerank():
    """rerank(query, candidates): reordena por score, agrega rerank_score y degrada a la lista
    original si el modelo no está disponible (fail-open en la métrica; el gateway cae a hybrid)."""
    orig_reranker = D._reranker
    D._reranker = _FakeReranker()
    q = "color del perro"
    cands = [
        {"key": "auto_color", "value": "rojo"},
        {"key": "color_perro", "value": "negro"},
        {"key": "ciudad", "value": "paris"},
    ]
    try:
        out = D.rerank(q, cands)
        check([c["key"] for c in out][0] == "color_perro",
              "rerank: el candidato más relevante queda primero")
        check("rerank_score" in out[0], "rerank: agrega rerank_score")
        check(D.rerank(q, []) == [], "rerank: lista vacía -> []")
        check(D.rerank(q, cands, top_k=2) and len(D.rerank(q, cands, top_k=2)) == 2,
              "rerank: top_k recorta")
    finally:
        D._reranker = orig_reranker

    # degradación: si el modelo no carga, devuelve la lista ORIGINAL (sin reordenar).
    orig_get = D._get_reranker
    D._reranker = None
    D._get_reranker = lambda: (_ for _ in ()).throw(RuntimeError("modelo ausente"))
    try:
        out2 = D.rerank(q, cands)
        check([c["key"] for c in out2] == ["auto_color", "color_perro", "ciudad"],
              "rerank: degrada a la lista original si el modelo no está disponible")
    finally:
        D._get_reranker = orig_get
        D._reranker = orig_reranker


def main():
    try:
        import numpy  # noqa: F401  (retrieve lo necesita)
    except ImportError:
        print("SKIP: numpy no disponible (correr con .venv-semantic/bin/python)")
        sys.exit(0)

    print("== test_dense_service (SO_PEERCRED + invalidación + concurrencia + A/B + borrado + rerank) ==")
    test_peer_uid()
    test_cache_invalidation_end_to_end()
    test_concurrency_alice_bob()
    test_persistence_rebuild_from_disk()
    test_delete_invalidates_persisted_index()
    test_rerank()
    print(f"\nRESULT: {len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
