#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""dense_retrieval_service.py — proceso APARTE de recuperación dense (MiniLM) para el híbrido.

Corre con el venv (.venv-semantic), donde están torch + sentence_transformers. Expone un HTTP en
localhost (solo 127.0.0.1) que, dado un query y un usuario, devuelve los top-k hechos authority=1
visibles al usuario por similitud coseno. Es el "proceso aparte" que el gateway (sin torch) llama
para el modo `hybrid`.

Uso:  .venv-semantic/bin/python architecture/scripts/dense_retrieval_service.py

Env:
  HCMA_DENSE_LISTEN  host:port (default 127.0.0.1:8765)
  HCMA_DENSE_DB      ruta del store (default /var/lib/hcma-monitor/store/memoria.db)
  HCMA_DENSE_MODEL   modelo (default paraphrase-multilingual-MiniLM-L12-v2)
"""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

LISTEN = os.environ.get("HCMA_DENSE_LISTEN", "127.0.0.1:8765")
DB = os.environ.get("HCMA_DENSE_DB", "/var/lib/hcma-monitor/store/memoria.db")
MODEL = os.environ.get("HCMA_DENSE_MODEL", "paraphrase-multilingual-MiniLM-L12-v2")

_cache = {"model": None, "docs": None, "embs": None, "usuario": None}
_lock = threading.Lock()


def _text(f):
    from sqlite_memory import sin_prefijo
    key = sin_prefijo(f.get("key") or "")
    val = f.get("value") or ""
    return (key.replace(":", " ").replace("_", " ") + " " + str(val)).strip()


def _store_version():
    """Firma barata del store para invalidar el índice dense cacheado: MAX(version) (monótono,
    cambia en cada INSERT, incluidos los tombstones de revocación). Si difiere del valor cacheado
    se reconstruye el índice, así un hecho revocado (stale=1, authority=0) desaparece aunque el
    servicio dense siga vivo."""
    import sqlite3
    conn = sqlite3.connect("file:%s?mode=ro" % DB, uri=True)
    try:
        return conn.execute("SELECT COALESCE(MAX(version),0) FROM facts").fetchone()[0] or 0
    finally:
        conn.close()


def _build(usuario):
    """Construye el índice dense sobre los hechos visibles a `usuario` (scope). Devuelve None si no
    hay hechos. Incluye `store_version` para invalidar el cache cuando cambia el store (revocación,
    nuevo hecho, etc.), no solo cuando cambia el usuario."""
    from sqlite_memory import HCMAMemorySQLite
    import numpy as np
    from sentence_transformers import SentenceTransformer
    m = HCMAMemorySQLite(DB, create_schema=False, read_only=True)
    try:
        facts = m.all_current_scoped(usuario=usuario)
        store_version = m.conn.execute("SELECT COALESCE(MAX(version),0) FROM facts").fetchone()[0] or 0
    finally:
        m.close()
    if not facts:
        return None
    model = SentenceTransformer(MODEL)
    texts = [_text(f) for f in facts]
    embs = model.encode(texts, normalize_embeddings=True, convert_to_numpy=True)
    return {"model": model, "docs": facts, "embs": embs, "usuario": usuario,
            "store_version": store_version}


def retrieve(query, top_k, usuario):
    import numpy as np
    with _lock:
        sv = _store_version()
        if (_cache["model"] is None or _cache["usuario"] != usuario
                or _cache.get("store_version") != sv):
            built = _build(usuario)
            if built is None:
                # Store sin hechos vigentes: invalidar el índice cacheado para no servir
                # contenido retirado (p.ej. todo revocado desde la última build).
                _cache.update({"model": None, "docs": None, "embs": None,
                               "usuario": usuario, "store_version": sv})
                return []
            _cache.update(built)
    q = _cache["model"].encode([query], normalize_embeddings=True, convert_to_numpy=True)[0]
    sims = _cache["embs"] @ q
    order = np.argsort(-sims, kind="stable")[:top_k]
    out = []
    for i in order:
        d = _cache["docs"][i]
        out.append({"key": d["key"], "value": d["value"], "unit": d["unit"],
                    "fuente": d["fuente"], "version": d["version"], "score": float(sims[i])})
    return out


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if urlparse(self.path).path != "/retrieve":
            self.send_error(404)
            return
        try:
            n = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(n) or b"{}")
            facts = retrieve(body.get("query", ""), int(body.get("top_k", 5)), body.get("usuario"))
            data = json.dumps({"facts": facts}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except Exception as e:
            self.send_error(500, str(e)[:200])

    def log_message(self, *a):
        pass


def main():
    host, _, port = LISTEN.rpartition(":")
    srv = ThreadingHTTPServer((host, int(port)), Handler)
    print("dense_retrieval_service: %s (model=%s)" % (LISTEN, MODEL), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
