#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""dense_retrieval_service.py — proceso APARTE de recuperación dense (MiniLM) para el híbrido.

Corre con el venv (.venv-semantic), donde están torch + sentence_transformers. Expone un Unix
socket (NO TCP) en el que, dado un query y un usuario, devuelve los top-k hechos authority=1
visibles al usuario por similitud coseno. Es el "proceso aparte" que el gateway (sin torch) llama
para el modo `hybrid`.

Frontera de confianza (dictamen de revisión #4):
  - UID dedicado `hcma-dense` (no el del dashboard). Lee el store read-only vía grupo hcma-audit.
  - Transporte = Unix socket + SO_PEERCRED. Solo el UID del gateway (dashboard) puede consultar;
    un proceso local arbitrario NO puede elegir el `usuario` (el scope se fijaría a dedo y
    saltaría el filtro SQL). El gateway pasa la identidad del usuario YA autenticada; el servicio
    nunca la acepta de un cliente no autorizado.
  - El índice dense se invalida cuando cambia el store: firma = MAX(seq) de `facts_log` (monótono,
    cambia en cada op — escribe, revoca, restaura — no solo en INSERT a `facts`). Un hecho revocado
    (stale=1, authority=0) desaparece del índice aunque el servicio siga vivo.

Optimizaciones (medidas con `architecture/benchmark/bench_dense_persistence.py`):
  A. El modelo SentenceTransformer se carga UNA vez al arrancar y se comparte entre usuarios y
     rebuilds (antes se recargaba en cada `_build`, ~1.86 s fijos por rebuild y hasta 8 instancias
     en RAM).
  B. El índice (embs + docs) se persiste en disco (`.npy` + `.json`, sin pickle) por (usuario, seq)
     para que, tras un reinicio, un rebuild sea "cargar índice + recodar el query" y no re-encodar
     los N hechos (ahorra ~64 s a 20k hechos). El índice es dato derivado: se descarta si el seq
     no coincide.

Env:
  HCMA_DENSE_SOCK       path del Unix socket (default /run/hcma-dense/dense.sock)
  HCMA_DENSE_DB         ruta del store (default /var/lib/hcma-monitor/store/memoria.db)
  HCMA_DENSE_MODEL      modelo (default paraphrase-multilingual-MiniLM-L12-v2)
  HCMA_DENSE_CACHE_DIR  dir del índice persistido (default /var/lib/hcma-dense/cache; 0700, hcma-dense)
  HCMA_DENSE_PEER_USER  usuario cuyo UID puede consultar (default: ninguno → fail-closed)
  HCMA_DENSE_PEER_UID   UID numérico permitido (fallback si PEER_USER no resuelve)
"""
import hashlib
import json
import os
import pwd
import socket
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import monitor_ipc as IPC  # noqa: E402  (framing estricto + FrameError, mismo que el monitor)
import dense_model_verify as MV  # noqa: E402  (verifica el modelo contra el manifiesto pineado)

SOCK = os.environ.get("HCMA_DENSE_SOCK", "/run/hcma-dense/dense.sock")
DB = os.environ.get("HCMA_DENSE_DB", "/var/lib/hcma-monitor/store/memoria.db")
MODEL = os.environ.get("HCMA_DENSE_MODEL", "paraphrase-multilingual-MiniLM-L12-v2")
RERANK_MODEL = os.environ.get("HCMA_RERANK_MODEL", "cross-encoder/mmarco-mMiniLMv2-L12-H384-v1")
CACHE_DIR = os.environ.get("HCMA_DENSE_CACHE_DIR", "/var/lib/hcma-dense/cache")

# (A) modelo compartido, cargado UNA vez (al arrancar, ver main()). No se recarga por rebuild.
_model = None
# Cross-encoder de rerank (mmarco-mMiniLMv2-L12-H384-v1), carga PEREZOSA (solo si se pide op=rerank).
_reranker = None

# Cache por usuario (LRU acotado): docs + embs + firma del store. Alternar usuarios no reconstruye
# el índice (disponibilidad). La firma es GLOBAL (MAX(seq) de facts_log): conservadora — una
# escritura de cualquier usuario invalida a todos (correcto, solo re-trabajo; ver §8b.3).
_caches = {}
_caches_order = []
_MAX_CACHES = 8
_lock = threading.Lock()

# (head-of-line #254): el accept() despacha cada conexión a un hilo acotado. Sin esto, una conexión
# lenta (peer que no drena) bloquea a todas las demás en el bucle inline. BoundedSemaphore =>
# saturación fail-closed (se responde "saturado" y se cierra), sin cola ilimitada de hilos.
def _max_workers_from_env():
    """Parsea HCMA_DENSE_MAX_WORKERS: entero >= 1 (default 8). No-numérico o <= 0 cae al default
    (fallback limpio, no rompe el import con int()/ValueError)."""
    raw = os.environ.get("HCMA_DENSE_MAX_WORKERS", "8") or "8"
    try:
        v = int(raw)
    except (TypeError, ValueError):
        return 8
    return v if v >= 1 else 8


_MAX_WORKERS = _max_workers_from_env()
_sem = threading.BoundedSemaphore(_MAX_WORKERS)

# Reintentos máximos del build del índice dense si el store cambia durante el encode (revocación):
# acota el bucle de `_get_index` para no dejar un worker girando ante escrituras continuas.
_MAX_BUILD_RETRIES = 3


def _resolve_peer_uid():
    """UID del proceso que puede consultar (el gateway/dashboard). Fail-closed: sin UID resuelto,
    el servicio no arranca (nadie puede consultar)."""
    user = os.environ.get("HCMA_DENSE_PEER_USER", "").strip()
    if user:
        try:
            return pwd.getpwnam(user).pw_uid
        except KeyError:
            pass
    raw = os.environ.get("HCMA_DENSE_PEER_UID", "").strip()
    if raw.isdigit():
        return int(raw)
    return None


PEER_UID = _resolve_peer_uid()


def _peer_uid(conn):
    """UID del proceso que conectó (SO_PEERCRED), o None si no se puede determinar."""
    try:
        import struct
        SO_PEERCRED = 17  # linux/socket.h
        cred = conn.getsockopt(socket.SOL_SOCKET, SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", cred)
        return uid
    except Exception:
        return None


def _clamp_top_k(top_k):
    """Acota top_k a [1, 100] (#254). Entradas no numéricas/None caen al default 5. Un bool se
    rechaza explícitamente: en Python `int(True) == 1`, y un booleano no es un top_k válido."""
    if isinstance(top_k, bool):
        return 5
    try:
        top_k = int(top_k)
    except (TypeError, ValueError):
        return 5
    return max(1, min(100, top_k))


def _log_error(e):
    """Log de error interno SIN fugas (#254): solo tipo + motivo resumido, nunca el query ni
    valores de hechos. El motivo se trunca para no volcar payloads largos al journal."""
    reason = str(e)
    if len(reason) > 200:
        reason = reason[:200] + "…"
    print("[dense_retrieval] ERROR interno (%s): %s" % (type(e).__name__, reason),
          file=sys.stderr)


def _get_model():
    """(A) devuelve el modelo compartido; `main()` lo precarga al arrancar (fail-closed), así que
    en el bucle de atención multi-hilo ya está listo. La carga perezosa es solo fallback (tests)."""
    global _model
    if _model is None:
        from sentence_transformers import SentenceTransformer
        _model = SentenceTransformer(MODEL, trust_remote_code=False)
    return _model


def _text(f):
    from sqlite_memory import strip_private_prefix
    key = strip_private_prefix(f.get("key") or "")
    val = f.get("value") or ""
    return (key.replace(":", " ").replace("_", " ") + " " + str(val)).strip()


def _store_version():
    """Firma barata del store para invalidar el índice cacheado: MAX(seq) de `facts_log`
    (AUTOINCREMENT, monótono). Cambia en cada operación (write/delete/restore/stale), a diferencia
    de MAX(version) de `facts` que solo cambia en INSERT. Si difiere del valor cacheado se
    reconstruye el índice."""
    import sqlite3
    conn = sqlite3.connect("file:%s?mode=ro" % DB, uri=True)
    try:
        return conn.execute("SELECT COALESCE(MAX(seq),0) FROM facts_log").fetchone()[0] or 0
    finally:
        conn.close()


def _safe_user(user):
    """Nombre de archivo estable y sin caracteres raros para la entrada del índice persistido."""
    return hashlib.sha256((user or "").encode("utf-8")).hexdigest()[:16]


def _cache_files(user, seq):
    base = os.path.join(CACHE_DIR, "%s.%d" % (_safe_user(user), seq))
    return base + ".embs.npy", base + ".docs.json"


def _cleanup_stale(user, keep_seq):
    """Borra los índices persistidos VIEJOS de `usuario` (derecho al olvido).

    Cuando el store cambia (borrado/revocación), el índice del seq anterior quedaba en disco con el
    valor del hecho borrado EN CLARO (docs.json). Se conserva solo el seq vigente (`keep_seq`); los
    demás archivos de `usuario` se eliminan. Mejor esfuerzo (si no se puede borrar, el contenido
    viejo no se sirve — está keyeado por un seq que ya no es vigente —, pero conviene no dejarlo)."""
    prefix = _safe_user(user) + "."
    try:
        names = os.listdir(CACHE_DIR)
    except OSError:
        return
    for name in names:
        if not name.startswith(prefix):
            continue
        try:
            seq = int(name[len(prefix):].split(".", 1)[0])
        except (ValueError, IndexError):
            continue
        if seq != keep_seq:
            try:
                os.remove(os.path.join(CACHE_DIR, name))
            except OSError:
                pass


def _save_index(user, seq, embs, docs):
    """(B) persiste el índice (embs float32 → .npy, docs → .json) por (usuario, seq). Escritura
    atómica (temp + replace), sin pickle. Mejor esfuerzo: si falla, solo se pierde el cache (el
    próximo request reconstruye)."""
    import numpy as np
    try:
        os.makedirs(CACHE_DIR, mode=0o700, exist_ok=True)
    except OSError:
        return
    ep, dp = _cache_files(user, seq)
    try:
        fd, tmp = tempfile.mkstemp(dir=CACHE_DIR, prefix=".embs_", suffix=".npy")
        os.close(fd)
        np.save(tmp, embs)
        os.chmod(tmp, 0o600)
        os.replace(tmp, ep)
    except OSError:
        return
    try:
        fd, tmp = tempfile.mkstemp(dir=CACHE_DIR, prefix=".docs_", suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(docs, f, ensure_ascii=False)
        os.chmod(tmp, 0o600)
        os.replace(tmp, dp)
    except OSError:
        return
    # derecho al olvido: tras escribir el índice nuevo (seq vigente), quitar los viejos de este
    # usuario para no dejar en claro el valor de hechos ya borrados/revocados.
    _cleanup_stale(user, seq)


def _load_index(user, seq):
    """(B) carga el índice persistido si existe para (usuario, seq) y es consistente. Devuelve
    (docs, embs) o None (para reconstruir). Sin pickle (allow_pickle=False)."""
    import numpy as np
    ep, dp = _cache_files(user, seq)
    try:
        embs = np.load(ep, allow_pickle=False)
    except (OSError, ValueError):
        return None
    try:
        with open(dp, "r", encoding="utf-8") as f:
            docs = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(embs, np.ndarray) or len(embs) != len(docs):
        return None
    return docs, embs


def _build(user):
    """Construye el índice dense sobre los hechos visibles a `usuario` (scope EN la query SQL,
    nunca post-filtro). Devuelve None si no hay hechos. El modelo es el compartido (A)."""
    from sqlite_memory import HCMAMemorySQLite
    m = HCMAMemorySQLite(DB, create_schema=False, read_only=True)
    try:
        facts = m.all_current_scoped(usuario=user)
    finally:
        m.close()
    if not facts:
        return None
    model = _get_model()
    texts = [_text(f) for f in facts]
    embs = model.encode(texts, normalize_embeddings=True, convert_to_numpy=True)
    return {"docs": facts, "embs": embs}


def _touch(user):
    """Marca a `usuario` como recién usado (LRU) y evita que el cache crezca sin cota."""
    if user in _caches_order:
        _caches_order.remove(user)
    _caches_order.append(user)
    while len(_caches_order) > _MAX_CACHES:
        old = _caches_order.pop(0)
        _caches.pop(old, None)


def _get_index(user):
    """(docs, embs) vigentes para `usuario`, o (None, None) si no hay hechos visibles. Orden:
    memoria (mismo seq) → disco (B) → encode (build). El build (`model.encode`, costoso) corre
    FUERA de `_lock` para no bloquear consultas de otros usuarios (#254); solo el dict de caches
    y el LRU se tocan bajo `_lock`.

    Carrera de revocación: si el store cambia (delete/restore) mientras encodeamos, el índice
    quedaría desfasado. Se re-lee MAX(seq) al terminar el build (`seq_after`); si difiere, NO se
    guarda (ni caché ni disco) y se reintenta con el seq vigente, ACOTADO a `_MAX_BUILD_RETRIES`
    (si el store sigue cambiando, se degrada a (None, None) antes que girar). El doble chequeo usa
    `>= seq` para que un build viejo nunca pise una versión ya cacheada más nueva. El chequeo de
    `seq_after != seq` corre ANTES de la rama `built is None`, así tampoco se cachea un índice vacío
    bajo un seq desfasado."""
    for _ in range(1 + _MAX_BUILD_RETRIES):
        seq = _store_version()
        with _lock:
            c = _caches.get(user)
            if c is not None and c.get("store_version", -1) >= seq:
                return c["docs"], c["embs"]
        # (B) cargar del disco FUERA del lock: np.load/json.load son I/O y no deben bloquear
        # consultas de otros usuarios. El re-chequeo bajo lock evita pisar un índice más nuevo.
        loaded = _load_index(user, seq)
        if loaded is not None:
            docs, embs = loaded
            with _lock:
                c = _caches.get(user)
                if c is not None and c.get("store_version", -1) >= seq:
                    return c["docs"], c["embs"]
                _caches[user] = {"docs": docs, "embs": embs, "usuario": user, "store_version": seq}
                _touch(user)
            return docs, embs
        # build (encode) FUERA del lock: otra request de otro usuario no se bloquea acá.
        built = _build(user)
        seq_after = _store_version()
        with _lock:
            # doble chequeo: si otra request cacheó una versión >= seq (p.ej. hubo un delete() y ya
            # se reconstruyó el seq nuevo), usamos esa y NO pisamos con un build más viejo.
            c = _caches.get(user)
            if c is not None and c.get("store_version", -1) >= seq:
                return c["docs"], c["embs"]
            if seq_after != seq:
                # El store cambió durante el build: no guardar un índice desfasado; reintentar
                # (acotado por el for).
                continue
            if built is None:
                # Store sin hechos vigentes para este usuario: cachear vacío para no servir
                # contenido retirado (p.ej. todo revocado desde la última build).
                _caches[user] = {"docs": None, "embs": None, "usuario": user, "store_version": seq}
                _touch(user)
                return None, None
            _caches[user] = {"docs": built["docs"], "embs": built["embs"],
                             "usuario": user, "store_version": seq}
            _touch(user)
        _save_index(user, seq, built["embs"], built["docs"])
        return built["docs"], built["embs"]
    # Agotados los reintentos: el store siguió cambiando durante cada build; degradar a vacío
    # (el gateway cae a sparse) antes que dejar un worker girando.
    return None, None


import functools as _user_compat_functools


def _accept_legacy_user_keyword(function):
    """Keep accepting the historical usuario keyword at the Python boundary."""
    @_user_compat_functools.wraps(function)
    def wrapper(*args, **kwargs):
        if "usuario" in kwargs:
            if "user" in kwargs:
                raise TypeError(f"{function.__name__} received both usuario and user")
            kwargs["user"] = kwargs.pop("usuario")
        return function(*args, **kwargs)
    return wrapper


@_accept_legacy_user_keyword
def retrieve(query, top_k, user):
    """Devuelve top-k hechos por similitud. `_get_index` gestiona su propio locking (un request no
    lee el índice de OTRO usuario: cada usuario tiene su propia entrada de cache, capturada bajo
    `_lock` dentro de `_get_index`). `top_k` se acota a [1,100] (#254); el encode del query corre
    FUERA del lock."""
    top_k = _clamp_top_k(top_k)
    docs, embs = _get_index(user)
    if docs is None:
        return []
    import numpy as np
    model = _get_model()
    q = model.encode([query], normalize_embeddings=True, convert_to_numpy=True)[0]
    sims = embs @ q
    order = np.argsort(-sims, kind="stable")[:top_k]
    out = []
    for i in order:
        d = docs[i]
        out.append({"key": d["key"], "value": d["value"], "unit": d["unit"],
                    "fuente": d["fuente"], "version": d["version"], "score": float(sims[i])})
    return out


def _get_reranker():
    """Cross-encoder (mmarco-mMiniLMv2-L12-H384-v1), carga PEREZOSA + `local_files_only=True` (no
    descarga en runtime: sin el modelo cacheado lanza y `rerank()` degrada a la lista original)."""
    global _reranker
    if _reranker is None:
        from sentence_transformers import CrossEncoder
        _reranker = CrossEncoder(RERANK_MODEL, max_length=512,
                                 model_kwargs={"local_files_only": True})
    return _reranker


def rerank(query, candidates, top_k=None):
    """Re-ordena `candidates` (hechos key/value, o dicts con 'text') por relevancia cross-encoder.

    Devuelve la lista re-ordenada con `rerank_score` agregado. Degradación LIMPIA: si el modelo no
    está disponible (no cacheado en CI / sin torch), devuelve la lista ORIGINAL sin reordenar (el
    gateway cae a hybrid/sparse). El score se calcula sobre la representación texto del candidato.
    """
    if not candidates:
        return []
    try:
        model = _get_reranker()
        texts = [(_text(c) if not (isinstance(c, dict) and "text" in c) else str(c["text"]))
                 for c in candidates]
        scores = model.predict([(query, t) for t in texts])
        vals = scores.tolist() if hasattr(scores, "tolist") else list(scores)
    except Exception:
        return list(candidates)
    ranked = sorted(zip(candidates, vals), key=lambda x: -float(x[1]))
    out = [dict(c, rerank_score=float(s)) for c, s in ranked]
    if top_k:
        out = out[:int(top_k)]
    return out


def _create_socket_own():
    """Crea el Unix socket en runtime (fail-closed: el listener vive y muere con el proceso)."""
    if os.path.exists(SOCK):
        try:
            os.unlink(SOCK)
        except OSError:
            pass
    dir_sock = os.path.dirname(SOCK)
    if dir_sock and not os.path.isdir(dir_sock):
        try:
            os.makedirs(dir_sock, mode=0o750, exist_ok=True)
        except OSError as e:
            raise RuntimeError(f"no se pudo crear el dir del socket {dir_sock}: {e}")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    # umask(0o117) alrededor del bind: el socket nace 0660 directo (sin ventana 0644 por el umask
    # del proceso). Se restaura el umask previo en finally (es global al proceso) ANTES de levantar
    # hilos. Se mantiene chmod(0660) por si el directorio tiene setgid.
    prev_umask = os.umask(0o117)
    try:
        s.bind(SOCK)
    finally:
        os.umask(prev_umask)
    # 0660: solo el grupo (hcma-audit, donde está el dashboard) puede conectar. El daemon además
    # verifica SO_PEERCRED == PEER_UID en cada conexión (doble control: permiso + par).
    try:
        os.chmod(SOCK, 0o660)
    except OSError:
        os.chmod(SOCK, 0o600)
    s.listen(16)
    return s


def _reject_saturated(conn):
    """Responde 'saturado' y cierra (head-of-line #254). Un peer lento no debe bloquear el
    accept: settimeout(2.0) acota el send_frame; conn.close() en finally. NO toca `_sem` (el
    acquire(blocking=False) ya devolvió False)."""
    try:
        conn.settimeout(2.0)
        IPC.send_frame(conn, {"ok": False, "saturado": True,
                              "detalle": "dense service saturado, reintentá"})
    except (OSError, IPC.FrameError):
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def _handle_conn(conn):
    """Atiende UNA conexión en un hilo acotado. Corre tras `_sem.acquire(blocking=False)` exitoso y
    libera el slot en `finally` SIEMPRE. Cierra `conn` siempre (sin filtrar FDs)."""
    try:
        conn.settimeout(30.0)
        uid = _peer_uid(conn)
        if uid != PEER_UID:
            # Solo el gateway (dashboard) puede consultar; cualquier otro UID es rechazado.
            try:
                IPC.send_frame(conn, {"ok": False, "bloqueado": True,
                                      "detalle": "par no autorizado (uid=%s)" % uid})
            except (OSError, IPC.FrameError):
                pass
            return
        frame = IPC.receive_frame(conn)
        if not isinstance(frame, dict):
            raise IPC.FrameError("frame no es dict")
        op = frame.get("op", "retrieve")
        if op == "rerank":
            facts = rerank(frame.get("query", ""), frame.get("candidates", []),
                           frame.get("top_k"))
        else:
            facts = retrieve(frame.get("query", ""), frame.get("top_k", 5), frame.get("usuario"))
        IPC.send_frame(conn, {"ok": True, "facts": facts})
    except Exception as e:
        # Error interno (store caído, etc.) => facts vacíos; el gateway degrada a sparse.
        _log_error(e)
        try:
            IPC.send_frame(conn, {"ok": True, "facts": []})
        except (OSError, IPC.FrameError):
            pass
    finally:
        try:
            conn.close()
        except OSError:
            pass
        _sem.release()


def main():
    if PEER_UID is None:
        print("DENSE-SERVICE MUERE: HCMA_DENSE_PEER_USER/UID no resuelto (fail-closed, nadie consulta)",
              file=sys.stderr)
        sys.exit(1)
    # (revisión #1) verificar el modelo contra el manifiesto pineado en cada arranque (fail-closed).
    # El cache puede cambiar después de instalar; re-verificar acá protege contra eso.
    manifest = os.environ.get("HCMA_DENSE_MODEL_MANIFEST", "")
    if not manifest:
        print("DENSE-SERVICE MUERE: HCMA_DENSE_MODEL_MANIFEST no definido (fail-closed)", file=sys.stderr)
        sys.exit(1)
    try:
        MV.verify_model(os.environ.get("HF_HOME", ""), manifest, MODEL)
    except MV.ModelVerifyError as e:
        print(f"DENSE-SERVICE MUERE: verificación del modelo falló: {e}", file=sys.stderr)
        sys.exit(1)
    # (A) cargar el modelo UNA vez al arrancar (fail-closed): si no carga, muere acá y no en la
    # primera consulta.
    try:
        _get_model()
    except Exception as e:
        print(f"DENSE-SERVICE MUERE: no se pudo cargar el modelo {MODEL}: {e}", file=sys.stderr)
        sys.exit(1)
    try:
        s = _create_socket_own()
    except Exception as e:
        print(f"DENSE-SERVICE MUERE: no se pudo crear el socket: {e}", file=sys.stderr)
        sys.exit(1)
    print("dense_retrieval_service: %s (model=%s, peer_uid=%d, cache=%s)" %
          (SOCK, MODEL, PEER_UID, CACHE_DIR), flush=True)
    try:
        while True:
            try:
                conn, _ = s.accept()
            except OSError:
                continue
            if not _sem.acquire(blocking=False):
                # Saturado (head-of-line #254): responder error y cerrar, sin encolar hilos.
                _reject_saturated(conn)
                continue
            try:
                threading.Thread(target=_handle_conn, args=(conn,), daemon=True).start()
            except Exception:
                # Si no se pudo arrancar el hilo, liberar el slot y cerrar (no filtrar FDs).
                try:
                    conn.close()
                except OSError:
                    pass
                _sem.release()
    finally:
        try:
            s.close()
            os.unlink(SOCK)
        except OSError:
            pass


if __name__ == "__main__":
    main()
