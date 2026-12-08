#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""bench_dense_persistence.py — ¿persistir el índice dense (DiskCache / .npz) vale la pena?

Mide el costo de reconstruir el índice dense contra el costo de cargar un índice persistido.
El servicio dense (`dense_retrieval_service.py`) hoy reconstruye en cada rebuild: (a) carga el
modelo SentenceTransformer, (b) encoda los N hechos visibles. La persistencia solo evitaría (b);
el modelo SIEMPRE hay que cargarlo para codificar el query.

Esto responde: ¿a qué N el encode domina sobre la carga del modelo, y por tanto persistir el
índice (embs en .npz / DiskCache) ahorra arranque de forma significativa?

Uso:  .venv-semantic/bin/python architecture/benchmark/bench_dense_persistence.py
"""
import os
import sys
import tempfile
import time

import numpy as np

MODEL = os.environ.get("HCMA_DENSE_MODEL", "paraphrase-multilingual-MiniLM-L12-v2")
DIM = 384  # MiniLM-L12


def _texts(n):
    """Sintético, con la forma de `_text(f)` del servicio dense: 'clave valor'. Misma longitud
    media que un hecho gobernado típico (clave + valor corto)."""
    out = []
    for i in range(n):
        out.append("clave_%d valor numero %d" % (i, i % 1000))
    return out


def main():
    from sentence_transformers import SentenceTransformer

    t0 = time.time()
    model = SentenceTransformer(MODEL, trust_remote_code=False)
    t_load = time.time() - t0
    print(f"modelo: {MODEL}")
    print(f"carga del modelo (fija, se paga en cada rebuild): {t_load:.2f}s")
    print()

    # warmup (evita el costo de inicialización perezosa de torch en la primera encode)
    model.encode(["warmup"], normalize_embeddings=True, convert_to_numpy=True,
                 show_progress_bar=False)

    print(f"{'N hechos':>8} {'encode(s)':>10} {'npz_save(s)':>12} {'npz_load(s)':>12} "
          f"{'encode/load':>12} {'load+carga(s)':>14}")
    for n in (100, 1000, 5000, 20000):
        texts = _texts(n)

        t0 = time.time()
        embs = model.encode(texts, normalize_embeddings=True, convert_to_numpy=True,
                            show_progress_bar=False)
        t_enc = time.time() - t0

        fd, path = tempfile.mkstemp(suffix=".npz", prefix="dense_")
        os.close(fd)
        t0 = time.time()
        np.savez_compressed(path, embs=embs)
        t_save = time.time() - t0

        t0 = time.time()
        with np.load(path) as z:
            _ = z["embs"]
        t_ld = time.time() - t0
        os.remove(path)

        ratio = t_enc / max(t_ld, 1e-6)
        # costo total de un rebuild CON persistencia = carga del modelo + load del índice
        print(f"{n:>8} {t_enc:>10.2f} {t_save:>12.2f} {t_ld:>12.3f} "
              f"{ratio:>11.0f}x {t_load + t_ld:>14.2f}")

    print()
    print("Lectura:")
    print(f"  - Rebuild SIN persistencia = carga del modelo ({t_load:.2f}s) + encode(N).")
    print(f"  - Rebuild CON persistencia = carga del modelo ({t_load:.2f}s) + load del índice.")
    print("  - La persistencia solo evita encode(N); el modelo se carga igual (para el query).")
    print("  - Vale la pena si encode(N) >> load(N) Y N es lo bastante grande para que la")
    print("    diferencia sea relevante frente a la carga del modelo.")


if __name__ == "__main__":
    sys.exit(main())
