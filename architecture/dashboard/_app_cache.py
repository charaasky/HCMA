# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Bounded TTL single-flight cache and heavy-endpoint serialization lock for dashboard."""
import os
import sys
import threading
import time

_APP_MOD = None


def _bind_app(mod):
    global _APP_MOD
    _APP_MOD = mod


def _app():
    return _APP_MOD or sys.modules.get("app") or sys.modules[__name__]


_TTL_CACHE = {}
_TTL_LOCK = threading.Lock()
_TTL_LOCKS = {}   # key -> threading.Lock (single-flight por key)
# (issue #219) tope duro de entradas del TTL cache: endpoints parametrizados generan keys dinámicas
# (memory_events:<limit>:<before_seq>, memory_lineage:<ver>:<dir>, memory_arbol:<key>); sin evicción,
# _TTL_CACHE y _TTL_LOCKS crecen sin límite (una entrada + un threading.Lock por key).
_TTL_MAX_ENTRIES = int(os.environ.get("HCMA_TTL_MAX_ENTRIES", "4096"))


def _ttl_evict():
    """Poda las entradas más viejas (y sus locks) cuando el cache excede el tope. Se llama bajo
    _TTL_LOCK. NO toca un lock que otro hilo tiene tomado (single-flight): si se borrara el lock de
    una key cuyo scan pesado está en curso, una request concurrente crearía un segundo Lock() y
    correría en paralelo."""
    if len(_TTL_CACHE) <= _app()._TTL_MAX_ENTRIES:
        return
    candidates = sorted(_TTL_CACHE, key=lambda k: _TTL_CACHE[k][0])
    for k in candidates:
        if len(_TTL_CACHE) <= _app()._TTL_MAX_ENTRIES:
            break
        lk = _TTL_LOCKS.get(k)
        if lk is not None and lk.locked():
            continue  # en uso: no tocar (single-flight)
        _TTL_CACHE.pop(k, None)
        _TTL_LOCKS.pop(k, None)
# Scans full-table (verificación de cadena, timeline, SOC) son O(n) sobre ~91k filas; sha256/regex
# liberan el GIL, así que si varios TTL vencen juntos corren en paralelo y saturan varios cores
# (pico de CPU + cuelgue del dashboard). Un lock global los serializa (decorador _serial).
_HEAVY_LOCK = threading.Lock()


def _serial(fn):
    """Serializa un scan full-table detrás de _HEAVY_LOCK (evita que N keys venzan y saturen cores)."""
    def _wrapped(*a, **k):
        with _HEAVY_LOCK:
            return fn(*a, **k)
    _wrapped.__name__ = getattr(fn, "__name__", "serial")
    return _wrapped



def _ttl(key, ttl, fn):
    """TTL cache con single-flight: sirve el valor cacheado si no venció; si venció, UNA sola
    corrida de `fn` por key (las demás esperan) en vez de N corridas concurrentes (dogpile).

    El cómputo corre FUERA del lock global, pero detrás de un lock POR KEY: con agregados caros
    (scan/re-hash de 75k filas) el vencimiento simultáneo de los endpoints paralelos del poll
    disparaba N scans del mismo key a la vez. Ahora el segundo hilo que llega bloquea en el lock
    por key y, al entrar, re-chequea el cache (double-checked locking) y devuelve el valor fresco."""
    now = time.monotonic()
    with _TTL_LOCK:
        ent = _TTL_CACHE.get(key)
        if ent is not None and now - ent[0] < ttl:
            return ent[1]
        lock = _TTL_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _TTL_LOCKS[key] = lock
    with lock:
        with _TTL_LOCK:
            ent = _TTL_CACHE.get(key)
            if ent is not None and now - ent[0] < ttl:
                return ent[1]
        val = fn()
        with _TTL_LOCK:
            _TTL_CACHE[key] = (time.monotonic(), val)
            _ttl_evict()
        return val


