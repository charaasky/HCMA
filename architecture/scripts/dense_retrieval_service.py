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

Env:
  HCMA_DENSE_SOCK       path del Unix socket (default /run/hcma-dense/dense.sock)
  HCMA_DENSE_DB         ruta del store (default /var/lib/hcma-monitor/store/memoria.db)
  HCMA_DENSE_MODEL      modelo (default paraphrase-multilingual-MiniLM-L12-v2)
  HCMA_DENSE_PEER_USER  usuario cuyo UID puede consultar (default: ninguno → fail-closed)
  HCMA_DENSE_PEER_UID   UID numérico permitido (fallback si PEER_USER no resuelve)
"""
import os
import pwd
import socket
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import monitor_ipc as IPC  # noqa: E402  (framing estricto + FrameError, mismo que el monitor)
import dense_model_verify as MV  # noqa: E402  (verifica el modelo contra el manifiesto pineado)

SOCK = os.environ.get("HCMA_DENSE_SOCK", "/run/hcma-dense/dense.sock")
DB = os.environ.get("HCMA_DENSE_DB", "/var/lib/hcma-monitor/store/memoria.db")
MODEL = os.environ.get("HCMA_DENSE_MODEL", "paraphrase-multilingual-MiniLM-L12-v2")

# Cache por usuario (LRU acotado): alternar usuarios no reconstruye el índice (disponibilidad).
# La firma es GLOBAL (MAX(seq) de facts_log): conservadora — una escritura de cualquier usuario
# invalida a todos (correcto, solo re-trabajo; ver §8b.3 de docs/alias_proposer.md).
_caches = {}
_caches_order = []
_MAX_CACHES = 8
_lock = threading.Lock()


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


def _text(f):
    from sqlite_memory import sin_prefijo
    key = sin_prefijo(f.get("key") or "")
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


def _build(usuario):
    """Construye el índice dense sobre los hechos visibles a `usuario` (scope EN la query SQL,
    nunca post-filtro). Devuelve None si no hay hechos. Incluye `store_version` para invalidar el
    cache cuando cambia el store (revocación, nuevo hecho, restauración...)."""
    from sqlite_memory import HCMAMemorySQLite
    import numpy as np
    from sentence_transformers import SentenceTransformer
    m = HCMAMemorySQLite(DB, create_schema=False, read_only=True)
    try:
        facts = m.all_current_scoped(usuario=usuario)
        store_version = m.conn.execute(
            "SELECT COALESCE(MAX(seq),0) FROM facts_log").fetchone()[0] or 0
    finally:
        m.close()
    if not facts:
        return None
    model = SentenceTransformer(MODEL, trust_remote_code=False)
    texts = [_text(f) for f in facts]
    embs = model.encode(texts, normalize_embeddings=True, convert_to_numpy=True)
    return {"model": model, "docs": facts, "embs": embs, "usuario": usuario,
            "store_version": store_version}


def _touch(usuario):
    """Marca a `usuario` como recién usado (LRU) y evita que el cache crezca sin cota."""
    if usuario in _caches_order:
        _caches_order.remove(usuario)
    _caches_order.append(usuario)
    while len(_caches_order) > _MAX_CACHES:
        old = _caches_order.pop(0)
        _caches.pop(old, None)


def _needs_rebuild(usuario):
    """True si no hay índice cacheado para `usuario` o si el store cambió desde que se construyó."""
    c = _caches.get(usuario)
    if c is None or c.get("model") is None:
        return True
    try:
        return c.get("store_version") != _store_version()
    except Exception:
        return True  # si no podemos leer la firma, reconstruir (no servir cache stale)


def retrieve(query, top_k, usuario):
    """Devuelve top-k hechos por similitud. El índice se captura DENTRO del lock para que una
    request no lea el índice de OTRO usuario que otro hilo acaba de construir (carrera alice/bob)."""
    with _lock:
        if _needs_rebuild(usuario):
            built = _build(usuario)
            if built is None:
                # Store sin hechos vigentes para este usuario: guardar cache vacío para no servir
                # contenido retirado (p.ej. todo revocado desde la última build).
                try:
                    sv = _store_version()
                except Exception:
                    sv = None
                _caches[usuario] = {"model": None, "docs": None, "embs": None,
                                    "usuario": usuario, "store_version": sv}
                _touch(usuario)
                return []
            _caches[usuario] = built
            _touch(usuario)
        model, embs, docs = _caches[usuario]["model"], _caches[usuario]["embs"], _caches[usuario]["docs"]
    # Fuera del lock usamos la captura local (inmune a rebuilds de otros hilos).
    import numpy as np
    q = model.encode([query], normalize_embeddings=True, convert_to_numpy=True)[0]
    sims = embs @ q
    order = np.argsort(-sims, kind="stable")[:top_k]
    out = []
    for i in order:
        d = docs[i]
        out.append({"key": d["key"], "value": d["value"], "unit": d["unit"],
                    "fuente": d["fuente"], "version": d["version"], "score": float(sims[i])})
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
    s.bind(SOCK)
    # 0660: solo el grupo (hcma-audit, donde está el dashboard) puede conectar. El daemon además
    # verifica SO_PEERCRED == PEER_UID en cada conexión (doble control: permiso + par).
    try:
        os.chmod(SOCK, 0o660)
    except OSError:
        os.chmod(SOCK, 0o600)
    s.listen(16)
    return s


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
    try:
        s = _create_socket_own()
    except Exception as e:
        print(f"DENSE-SERVICE MUERE: no se pudo crear el socket: {e}", file=sys.stderr)
        sys.exit(1)
    print("dense_retrieval_service: %s (model=%s, peer_uid=%d)" % (SOCK, MODEL, PEER_UID),
          flush=True)
    try:
        while True:
            try:
                conn, _ = s.accept()
                conn.settimeout(30.0)
                uid = _peer_uid(conn)
                if uid != PEER_UID:
                    # Solo el gateway (dashboard) puede consultar; cualquier otro UID es rechazado.
                    try:
                        IPC.send_frame(conn, {"ok": False, "bloqueado": True,
                                              "detalle": f"par no autorizado (uid={uid})"})
                    except (OSError, IPC.FrameError):
                        pass
                    conn.close()
                    continue
                try:
                    frame = IPC.receive_frame(conn)
                    if not isinstance(frame, dict):
                        raise IPC.FrameError("frame no es dict")
                    facts = retrieve(frame.get("query", ""), int(frame.get("top_k", 5)),
                                     frame.get("usuario"))
                    IPC.send_frame(conn, {"ok": True, "facts": facts})
                except Exception:
                    # Error interno (store caído, etc.) => facts vacíos; el gateway degrada a sparse.
                    try:
                        IPC.send_frame(conn, {"ok": True, "facts": []})
                    except (OSError, IPC.FrameError):
                        pass
                finally:
                    conn.close()
            except socket.timeout:
                continue
            except OSError:
                continue
    finally:
        try:
            s.close()
            os.unlink(SOCK)
        except OSError:
            pass


if __name__ == "__main__":
    main()
