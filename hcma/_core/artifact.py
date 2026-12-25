#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""artifact.py — ARTIFACT contract: content-addressed + governed + tamper-evident. LEAF module.

The downloadable outputs of a skill (PDF, schematic SVG, code, markdown, ...) are NOT served from
the LLM's filesystem. They are:

  1. stored CONTENT-ADDRESSED in a trusted-plane dir (ARTIFACT_DIR/<sha256>),
  2. recorded in governed memory as `artefacto:<sha256>` (unverified record; the authority comes
     from the deliverable + lineage, not from the artifact record itself),
  3. served ONLY after validation: the file bytes re-hash to the recorded hash (tamper-evidence)
     AND the backing facts (`node_ids`) are still current (lineage intact).

The agent NEVER calls this: registration is the trusted plane's job (monitor/gateway), and
`artefacto:` is a reserved namespace (monitor_facade.RESERVADOS_AGENTE).
"""
import datetime
import hashlib
import os
import re
import stat
import tempfile

ARTIFACT_PREFIX = "artefacto:"
ARTIFACT_DIR = os.environ.get("HCMA_ARTIFACT_DIR", "/var/lib/hcma/artifacts")
# (issue #218) tope de tamaño al VALIDAR un artefacto (defensa contra un archivo gigante/symlink).
ARTIFACT_MAX_BYTES = int(os.environ.get("HCMA_ARTIFACT_MAX_BYTES", str(64 * 1024 * 1024)))

ARTIFACT_KINDS = {"pdf", "svg", "png", "code", "markdown", "tex", "json", "txt"}

EXT = {
    "pdf": "pdf", "svg": "svg", "png": "png", "code": "txt",
    "markdown": "md", "tex": "tex", "json": "json", "txt": "txt",
}

MIME = {
    "pdf": "application/pdf", "svg": "image/svg+xml", "png": "image/png",
    "code": "text/plain", "markdown": "text/markdown", "tex": "text/plain",
    "json": "application/json", "txt": "text/plain",
}
# (hallazgo #4 auditoría, riesgo prospectivo) SVG es `image/svg+xml` y puede contener `<script>`.
# Cuando el dashboard SIRVA artefactos, el SVG debe entregarse como `Content-Disposition: attachment`
# (nunca inline) + `X-Content-Type-Options: nosniff` + un CSP `sandbox` en esa respuesta; de lo
# contrario un SVG generado por una skill/LLM ejecutaría JS con la sesión del admin.


def content_hash(data):
    """SHA-256 hex of the artifact bytes (content address)."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _sanitize_filename(filename, fallback):
    """Filename seguro para Content-Disposition: solo [A-Za-z0-9._-], sin separadores, control
    ni CRLF (evita inyección de cabeceras). Devuelve `fallback` si queda vacío."""
    s = re.sub(r"[^A-Za-z0-9._-]", "_", (filename or "").strip())
    s = s.strip("._-")
    return s or fallback


SHRED_PASSES = 3  # pasadas: 0x00, 0xff, aleatoria (best-effort, ver _overwrite_file)


def _valid_artifact_hash(h):
    """True si `h` es un SHA-256 hex de 64 caracteres (content address de un artefacto)."""
    return isinstance(h, str) and len(h) == 64 and all(c in "0123456789abcdef" for c in h)


def _overwrite_file(path, passes=SHRED_PASSES, chunk=1024 * 1024):
    """Sobrescribe los bytes de `path` (pasadas 0x00/0xff/aleatoria) antes de desvincularlo.

    Mejor esfuerzo HONESTO: reduce la recuperación forense trivial (p.ej. leer bloques libres con
    `debugfs`/`strings`), pero NO garantiza borrado irrecuperable en SSD (wear-leveling/FTL),
    copy-on-write (btrfs/ZFS), journaling ni snapshots. Devuelve True si sobreescribió o si el
    archivo no existe (idempotente); False solo si no se pudo abrir para escritura."""
    try:
        size = os.path.getsize(path)
    except OSError:
        return False
    if size <= 0:
        return True
    try:
        flags = os.O_WRONLY
        if hasattr(os, "O_NOFOLLOW"):
            # (fix) NO seguir symlinks: abrir un enlace con O_WRONLY seguiría el objetivo y
            # trituraría un archivo AJENO al directorio de artefactos (p.ej. ARTIFACT_DIR/<h>
            # -> /etc/passwd). Con O_NOFOLLOW el open falla (ELOOP) y no se toca el objetivo.
            flags |= os.O_NOFOLLOW
        fd = os.open(path, flags)
    except OSError:
        return False
    try:
        for p in range(passes):
            os.lseek(fd, 0, os.SEEK_SET)
            buf = b"\x00" * chunk if p == 0 else (b"\xff" * chunk if p == 1 else None)
            restante = size
            while restante > 0:
                n = chunk if restante >= chunk else restante
                data = buf[:n] if buf is not None else os.urandom(n)
                escrito = 0
                while escrito < n:
                    escrito += os.write(fd, data[escrito:])
                restante -= n
        os.fsync(fd)
    finally:
        os.close(fd)
    return True


def remove_artifact_file(h):
    """Sobrescribe y borra el archivo en disco de un artefacto (derecho al olvido).

    El borrado gobernado debe retirar también los bytes servidos, no solo el registro/tombstone:
    se sobreescriben los bloques con pasadas (ver _overwrite_file) y recién entonces se desvincula.
    El tombstone `revocado:<sha256>` y su entrada de `facts_log` permanecen en la cadena: la content
    address (el hash) queda como registro inmutable de *qué* se borró, y solo se destruyen los bytes
    servidos (el archivo). Mejor esfuerzo: devuelve True si el archivo fue desvinculado (o ya no
    existía) y False si el hash era inválido o el desvinculado falló por un OSError distinto de
    "no existe"."""
    if not _valid_artifact_hash(h):
        return False
    path = _artifact_path(h)
    _overwrite_file(path)
    try:
        os.remove(path)
        return True
    except FileNotFoundError:
        return True
    except OSError:
        return False


def _ahora():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _artifact_path(content_hash):
    return os.path.join(ARTIFACT_DIR, content_hash)


def register_artifact(m, kind, filename, data, *, source="monitor", meta=None,
                      deliverable_ref=None, node_ids=None, session_id=None):
    """Registers an artifact (write file + governed record). Returns {ok, ...}.

    - `kind` ∈ ARTIFACT_KINDS.
    - `data`: bytes (or str, encoded utf-8).
    - `deliverable_ref`: opaque reference to the sealed deliverable that produced it.
    - `node_ids`: [{clave, version}, ...] — the governed facts backing the artifact's numbers.
    """
    kind = (kind or "").lower()
    if kind not in ARTIFACT_KINDS:
        return {"ok": False, "detalle": "tipo de artefacto desconocido: %r" % kind}
    if not isinstance(filename, str) or not filename:
        filename = "artefacto." + EXT[kind]
    # sanitizar el filename (anti inyección de cabeceras en Content-Disposition)
    filename = _sanitize_filename(filename, "artefacto." + EXT[kind])
    if not isinstance(data, bytes):
        data = str(data).encode("utf-8")

    h = content_hash(data)
    key = ARTIFACT_PREFIX + h

    # (issue #218) si el hash ya está revocado, no escribir el archivo en disco (evita reescribir
    # un hash revocado en ARTIFACT_DIR y bytes huérfanos).
    if m.is_revoked(key):
        return {"ok": False, "detalle": "artefacto revocado: %s" % h}

    path = _artifact_path(h)
    existed_before = os.path.exists(path)

    # atomic write (temp + replace, same filesystem)
    try:
        os.makedirs(ARTIFACT_DIR, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=ARTIFACT_DIR, prefix=".art_")
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
    except Exception as e:
        try:
            os.remove(tmp)
        except Exception:
            pass
        return {"ok": False, "detalle": "no se pudo escribir el artefacto: %s" % e}

    value = {
        "kind": kind,
        "filename": filename,
        "size": len(data),
        "mime": MIME[kind],
        "content_hash": h,
        "deliverable_ref": deliverable_ref,
        "node_ids": list(node_ids or []),
        "creado_en": _ahora(),
    }
    try:
        version = m.write(key, value, unit="", source=source, verified=False,
                          meta={"tipo": "artefacto", **(meta or {})},
                          session_id=session_id or "~anon")
    except Exception as e:
        # (issue #218) si el write falla y el archivo NO existía antes, limpiar el huérfano.
        if not existed_before:
            try:
                os.remove(path)
            except OSError:
                pass
        return {"ok": False, "detalle": "write rejected: %s" % e}
    return {"ok": True, "content_hash": h, "key": key, "version": version}


def validate_artifact(m, h):
    """Tamper-evidence + record + lineage check. Returns {ok, detalle, fact, data, lineage_stale}.

    - ok=False on: invalid hash, no record, REVOKED record (tombstone), missing file, content that
      does not re-hash to the hash, or a backing `node_id` that is no longer current (lineage).
    - `lineage_stale`: backing `node_ids` whose version is no longer current (FATAL: blocks delivery).
    """
    if not isinstance(h, str) or len(h) != 64 \
            or any(c not in "0123456789abcdef" for c in h):
        return {"ok": False, "detalle": "hash de contenido inválido"}

    fact = m.current_raw(ARTIFACT_PREFIX + h)
    # (hallazgo) respeta el borrado gobernado: un artefacto revocado (stale o con tombstone) no se
    # sirve. current_raw ignora revocaciones por diseño, así que se chequea explícitamente.
    if fact is None or fact.get("stale") or m.is_revoked(ARTIFACT_PREFIX + h):
        return {"ok": False, "detalle": "artefacto revocado o no vigente"}

    path = _artifact_path(h)
    try:
        # (issue #218) O_NOFOLLOW (no seguir symlinks) + S_ISREG (evitar leer un FIFO) + tope de tamaño.
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(path, flags), "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode):
                return {"ok": False, "detalle": "artefacto no es un archivo regular"}
            if st.st_size > ARTIFACT_MAX_BYTES:
                return {"ok": False, "detalle": "artefacto excede el tope de tamaño"}
            data = f.read()
    except OSError:
        return {"ok": False, "detalle": "archivo del artefacto no encontrado"}

    if content_hash(data) != h:
        return {"ok": False, "detalle": "tamper detectado: el contenido no coincide con el hash"}

    # lineage (fatal): si un hecho de respaldo ya no está vigente, el artefacto no se entrega.
    stale = []
    for ref in (fact.get("value") or {}).get("node_ids") or []:
        if not isinstance(ref, dict):
            continue
        key, ver = ref.get("clave"), ref.get("version")
        if not key:
            continue
        cur = m.current_raw(key)
        if cur is None or cur.get("version") != ver or cur.get("stale"):
            stale.append(key)
    if stale:
        return {"ok": False, "detalle": "linaje obsoleto", "lineage_stale": stale}

    return {"ok": True, "detalle": "ok", "fact": fact, "data": data, "lineage_stale": []}


def serve_artifact(m, h):
    """Returns {data, filename, mime, kind, lineage_stale} or None (not valid/tampered)."""
    r = validate_artifact(m, h)
    if not r["ok"]:
        return None
    value = r["fact"].get("value") or {}
    return {"data": r["data"], "filename": value.get("filename"), "mime": value.get("mime"),
            "kind": value.get("kind"), "content_hash": h,
            "deliverable_ref": value.get("deliverable_ref"),
            "lineage_stale": r.get("lineage_stale", [])}


def list_artifacts(m):
    """Canonical list of artifacts (for the dashboard artifact window)."""
    out = []
    for k in m.raw_keys(ARTIFACT_PREFIX):
        f = m.current_raw(k)
        # (issue #218) ocultar artefactos revocados (stale o con tombstone), igual que validate_artifact.
        if f is None or f.get("stale") or m.is_revoked(k):
            continue
        v = f.get("value") or {}
        out.append({"content_hash": k[len(ARTIFACT_PREFIX):], "kind": v.get("kind"),
                    "filename": v.get("filename"), "mime": v.get("mime"),
                    "size": v.get("size"), "deliverable_ref": v.get("deliverable_ref"),
                    "creado_en": v.get("creado_en")})
    return out
