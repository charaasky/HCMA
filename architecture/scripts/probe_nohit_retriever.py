#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""probe_nohit_retriever.py — compara recuperadores para la ruta NO_HIT (B) sobre un conjunto chico.

PROBE (no benchmark): siembra un store HCMA con hechos de ejemplo y mide, sobre consultas
etiquetadas (verbatim + sinónimo + paráfrasis + multilingüe + negativo), qué recuperador devuelve
la clave canónica correcta en top-1.

Recuperadores:
  - sparse: `sqlite_memory.search` (FTS5 bm25 sobre facts_fts, authority=1, scope). YA existe.
  - dense:  MiniLM multilingüe (coseno). Requiere torch + sentence_transformers.

Uso:
  python3 architecture/scripts/probe_nohit_retriever.py            # solo sparse (sin deps dense)
  .venv-semantic/bin/python architecture/scripts/probe_nohit_retriever.py   # sparse + dense
"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402

# Hechos públicos y verificados (clave canónica -> valor). Sin scope de usuario.
FACTS = [
    ("color_perro", "gris"),
    ("color_gato", "negro"),
    ("nombre_perra", "luna"),
    ("ciudad", "buenos aires"),
]

# (query, clave esperada, categoría)
QUERIES = [
    ("de qué color es mi perro", "color_perro", "verbatim"),
    ("qué color tiene el perro", "color_perro", "sinonimo"),
    ("cuál es la tonalidad del can", "color_perro", "parafrasis"),
    ("the shade of my dog's coat", "color_perro", "multilingue"),
    ("de qué color es mi gato", "color_gato", "negativo_misma_categoria"),
    ("cómo se llama mi perra", "nombre_perra", "verbatim"),
    ("en qué ciudad vivo", "ciudad", "parafrasis"),
]

DENSE_MODEL = os.environ.get("ARQ_DENSE_MODEL", "paraphrase-multilingual-MiniLM-L12-v2")
_dense_cache = {"model": None, "docs": None, "embs": None}


def seed_store():
    fd, path = tempfile.mkstemp(suffix=".db", prefix="probe_nohit_")
    os.close(fd)
    m = HCMAMemorySQLite(path, create_schema=True)
    for key, value in FACTS:
        m.write(key, value, unit="", source="usuario", verified=True)
    return m, path


def sparse(m, query, k=3):
    return [r["key"] for r in m.search(query, top_k=k)]


def dense_available():
    try:
        import torch  # noqa: F401
        import sentence_transformers  # noqa: F401
        return True
    except Exception:
        return False


def _dense_facts_text(key, value):
    # El tokenizador no separa guiones bajos; usamos la forma legible para que el embedding
    # entienda "color perro gris" en vez de "color_perro gris".
    return key.replace("_", " ") + " " + value


def _build_dense():
    import numpy as np
    from sentence_transformers import SentenceTransformer
    model = SentenceTransformer(DENSE_MODEL)
    docs = [k for k, _ in FACTS]
    texts = [_dense_facts_text(k, v) for k, v in FACTS]
    embs = model.encode(texts, normalize_embeddings=True, convert_to_numpy=True)
    return model, docs, embs, texts


def dense(query, k=3):
    import numpy as np
    if _dense_cache["model"] is None:
        _dense_cache["model"], _dense_cache["docs"], _dense_cache["embs"], _ = _build_dense()
    model, docs, embs = (_dense_cache["model"], _dense_cache["docs"], _dense_cache["embs"])
    q = model.encode([query], normalize_embeddings=True, convert_to_numpy=True)[0]
    sims = embs @ q
    order = np.argsort(-sims, kind="stable")
    return [(docs[i], float(sims[i])) for i in order[:k]]


def hybrid(m, query, k=3, rrf_k=60):
    """Reciprocal-rank fusion de sparse + dense (misma idea que prototype._retrieve_hybrid)."""
    scores = {}
    for rank, key in enumerate(sparse(m, query, k=20)):
        scores[key] = scores.get(key, 0.0) + 1.0 / (rrf_k + rank + 1)
    for rank, (key, _s) in enumerate(dense(query, k=20)):
        scores[key] = scores.get(key, 0.0) + 1.0 / (rrf_k + rank + 1)
    order = sorted(scores.items(), key=lambda kv: -kv[1])
    return [key for key, _ in order[:k]]


def main():
    m, path = seed_store()
    try:
        print("Hechos:", ", ".join(f"{k}={v}" for k, v in FACTS))
        print()

        print("== sparse (FTS5 bm25, ya en sqlite_memory) ==")
        ok = 0
        for query, expected, cat in QUERIES:
            top = sparse(m, query)
            hit = bool(top) and top[0] == expected
            ok += hit
            mark = "✅" if hit else "❌"
            print(f"  {mark} [{cat:24}] {query!r:34} -> top1={top[0] if top else None!r} (esperado {expected!r})")
        print(f"\n  sparse top-1 accuracy: {ok}/{len(QUERIES)}")

        print("\n== dense (MiniLM multilingüe) ==")
        if not dense_available():
            print("  ⏭  no disponible: torch / sentence_transformers no instalados.")
            print("     pip install torch --index-url https://download.pytorch.org/whl/cpu")
            print("     pip install sentence-transformers")
        else:
            ok = 0
            for query, expected, cat in QUERIES:
                top = dense(query)
                hit = bool(top) and top[0][0] == expected
                ok += hit
                mark = "✅" if hit else "❌"
                detail = ", ".join(f"{k}:{s:.2f}" for k, s in top)
                print(f"  {mark} [{cat:24}] {query!r:34} -> {detail} (esperado {expected!r})")
            print(f"\n  dense top-1 accuracy: {ok}/{len(QUERIES)}")

            print("\n== hybrid (RRF: sparse + dense) ==")
            ok = 0
            for query, expected, cat in QUERIES:
                top = hybrid(m, query)
                hit = bool(top) and top[0] == expected
                ok += hit
                mark = "✅" if hit else "❌"
                print(f"  {mark} [{cat:24}] {query!r:34} -> top1={top[0] if top else None!r} (esperado {expected!r})")
            print(f"\n  hybrid top-1 accuracy: {ok}/{len(QUERIES)}")
    finally:
        m.close()
        os.remove(path)


if __name__ == "__main__":
    main()
