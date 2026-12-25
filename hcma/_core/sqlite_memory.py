#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""HCMAMemory persisted in SQLite (index) with exact HCMA semantics.

Prototype: SQLite + FTS5 (durable on-disk index). A later migration can use a database
such as Postgres: recursive CTEs, partial unique indexes, JSONB, and triggers are portable.

Same interface as HCMAMemory: write/current/candidates/state/all_verified/
pending_unverified and FTS5 search.

Design (validated by Fable):
- `version` is a globally monotonic primary key (= rowid), enabling exact-version lineage.
- The authority invariant is enforced by a partial unique index (at most one `authority=1`
  per key) and CHECK (authority=1 ⇒ verified=1 AND stale=0).
- Normalized `lineage` and transitive invalidation use a cycle-safe recursive CTE
  BEFORE insertion, so the new fact does not invalidate itself.
- Triggers synchronize FTS5, indexing only current facts with authority=1.
- Durability: WAL, synchronous=FULL, BEGIN IMMEDIATE, busy_timeout, and a hash chain
  in facts_log for tamper evidence.
"""
import json, os, re, sqlite3, hashlib, hmac, time, unicodedata, sys


def _log_read_error(context, exc):
    """Log a READ/search failure so a corrupt or schema-mismatched store is visible in the
    journal instead of silently returning []/None (memory-first must not degrade silently).
    Read-only paths only; fail-open (must never raise)."""
    try:
        print("[sqlite_memory] ERROR read '%s': %r" % (context, exc), file=sys.stderr)
    except Exception:
        pass


class MemoryReadError(Exception):
    """Store READ failure (corrupt / schema-mismatched / locked).

    Fail-closed signal for the deterministic gate: a caller MUST NOT treat this as an empty result
    (`[]` / NO_HIT), which would silently confuse a broken store with "nothing relevant in memory".
    Raised only when `strict=True` is requested on `search`/`search_claimed`; the advisory retrieval
    paths keep `strict=False` and degrade to `[]` (logged) on purpose."""

# Must match prototype.TRUSTED_SOURCES; duplicated to avoid a circular import.
# `test` is not an independent authority: trust is inherited through lineage (calculator).
TRUSTED_SOURCES = {"calculator", "calculadora", "usuario", "ingeniero", "tabla"}

# Version of the hashed payload in facts_log. v1 omits lineage/session; v2 includes df/auth/meta/sid.
PAYLOAD_VER = 2

# Default quorum for multisignature deletion: the number of distinct validators (users)
# that must approve a revocation before it is executed. A proposer never counts as a validator
# of their own proposal. Configurable through `set_revocation_quorum`.
QUORUM_REVOCATION_DEFAULT = 1

# Per-fact size cap (issue #122): un solo hecho no puede exceder esto, sin importar el llamador.
# MAX_OP_BYTES del despacho tapa el op entero; los writes directos no tenían tope.
MAX_FACT_BYTES = 1 << 20  # 1 MiB

# Valid categories for justifying deletion by consensus. The reason is free text; the
# category is the ethical classification cited when rejecting a future write whose content
# is identical or similar to the revoked content.
CATEGORIES_REVOCATION = {"etica", "moral", "peligroso", "error", "pii", "otro"}

# Prefix for the validators' public-key registry (P0 A5). Each `pubkey:<user>` stores
# {username, pubkey_hex, registrada_por, ts}. A validator's identity is their public key:
# a vote is valid only if signed with the private key corresponding to the registered key.
PUBLIC_KEY_PREFIX = "pubkey:"

# Prefix for governed actions that degrade security and are awaiting quorum:
# `accion_gobernada:<hash_propuesta>` -> {tipo_accion, objetivo, propuesta_por, motivo, payload,
# quorum, votos, estado}. Once quorum is reached, the monitor executes the domain action
# (incidents/tools) and marks it `ejecutada`. It uses the same quorum as deletion.
GOVERNED_ACTION_PREFIX = "accion_gobernada:"

# (bench-only, NO en el camino de producción) umbral de similitud Jaccard sobre 4-gramas. El
# denylist de PRODUCCIÓN es deny-by-(key, valor exacto) vía _value_hash (HMAC), sin similitud.
# Estos helpers (`_shingles`, `_jaccard_similarity`, `_shingles_hash`) quedaron SOLO para los
# scripts de medición/evidencia H4/H5 en tests/ (bench_denylist_decision, h45_*); documentan la
# decisión de pasar de "similar" a "exacto". delete() y _denylist_match NO los usan.
SIMILAR_THRESHOLD = 0.75
_SHINGLE_N = 4
_SHINGLE_MAX = 2000


def _normalize_value(value):
    """Canonical form of a value for hashing and similarity: NFKC and collapsed whitespace."""
    if not isinstance(value, str):
        value = json.dumps(value, sort_keys=True, ensure_ascii=False)
    try:
        value = unicodedata.normalize("NFKC", value)
    except Exception:
        pass
    return " ".join(value.split())


_DENYLIST_KEY = None  # clave HMAC del tombstone, cacheada por proceso (fuera del store)

# (D4) default persistido en research mode: sin HCMA_DENYLIST_KEY/_FILE, la clave se auto-genera y
# se guarda acá (0600) para que el bloqueo exacto SOBREVIVA entre procesos (antes era efímera por
# proceso y un revocado se podía re-aprender tras un restart). En full mode el installer provee
# /etc/hcma/denylist.key vía HCMA_DENYLIST_KEY_FILE.
_DEFAULT_DENYLIST_KEY_FILE = os.path.expanduser("~/.config/hcma/denylist.key")


def _denylist_hmac_key():
    """Clave HMAC del tombstone, guardada FUERA del store (monitor).

    Precedencia: `HCMA_DENYLIST_KEY` (hex) → `HCMA_DENYLIST_KEY_FILE` (ruta a hex) → default
    persistido `~/.config/hcma/denylist.key` (auto-generado 0600). Se cachea: en producción debe
    ser la MISMA en todos los procesos que leen/escriben el store, o el bloqueo exacto de la
    denylist se degrada (un value_hash previo no se puede recomputar con otra clave). Fall-closed
    si la clave provista es inválida (hex malformado o <16 bytes)."""
    global _DENYLIST_KEY
    if _DENYLIST_KEY is not None:
        return _DENYLIST_KEY
    env = os.environ.get("HCMA_DENYLIST_KEY")
    path = os.environ.get("HCMA_DENYLIST_KEY_FILE") or _DEFAULT_DENYLIST_KEY_FILE
    try:
        raw = None
        if env:
            raw = env.encode("ascii")
        elif os.path.exists(path):
            with open(path, "rb") as f:
                raw = f.read().strip()
        if raw:
            key = bytes.fromhex(raw.decode("ascii"))
            if len(key) < 16:
                raise ValueError("clave menor a 16 bytes")
        else:
            key = os.urandom(32)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                try:
                    os.write(fd, key.hex().encode("ascii"))
                finally:
                    os.close(fd)
            except FileExistsError:
                # otra instancia creó la clave primero: usamos la suya (consistencia entre procesos)
                with open(path, "rb") as f:
                    raw = f.read().strip()
                key = bytes.fromhex(raw.decode("ascii"))
    except (ValueError, OSError) as e:
        raise ValueError("HCMA_DENYLIST_KEY/_FILE inválida: %s" % e)
    _DENYLIST_KEY = key
    return key


def _denylist_key_configured():
    """True si hay una clave HMAC del denylist ESTABLE (env `HCMA_DENYLIST_KEY`, archivo
    `HCMA_DENYLIST_KEY_FILE` o el default persistido `~/.config/hcma/denylist.key`)."""
    return bool(os.environ.get("HCMA_DENYLIST_KEY") or os.environ.get("HCMA_DENYLIST_KEY_FILE")
                or os.path.exists(_DEFAULT_DENYLIST_KEY_FILE))


def _store_has_tombstones(conn):
    """True si el store YA contiene tombstones de revocación (escritos por un proceso previo).

    Se usa para fail-closed al abrir: si hay tombstones pero NO hay clave HMAC disponible (ni
    env, ni archivo, ni el default persistido), el bloqueo exacto no se puede recomputar y el
    denylist se degradaría en silencio."""
    row = conn.execute(
        "SELECT 1 FROM facts WHERE authority=1 "
        "AND (key LIKE 'revocado:%' OR key LIKE 'u:%:revocado:%') LIMIT 1").fetchone()
    return row is not None


def _value_hash(value):
    """HMAC-SHA256 del valor normalizado, con la clave del monitor (fuera del store).

    Permite el bloqueo exacto por (key, value) sin exponer un hash adivinable: sin la clave, el
    tombstone no permite enumerar ni confirmar valores de baja entropía (PIN/DNI/teléfono).
    Antes era SHA-256 sin sal; los shingles (4-gramas hasheados) se guardaban aparte y también
    filtraban, por eso ya no se almacenan."""
    key = _denylist_hmac_key()
    return hmac.new(key, _normalize_value(value).encode("utf-8"), hashlib.sha256).hexdigest()


# Sentinel values indicate missing knowledge, never a fact (P1 Fable). They are rejected
# by writes (claim or verified) and human promotion.
_SENTINEL_VALUES = {
    "desconocido", "desconocida", "no sé", "no se", "no lo sé", "no lo se",
    "n/a", "na", "none", "null", "sin datos", "sin dato", "no sabe",
    # equivalentes en inglés (el gate no debe depender del idioma)
    "unknown", "i don't know", "i do not know", "no data", "not available",
}


def _is_sentinel(value):
    """Is the value a sentinel for missing knowledge? (P1.4 Fable).

    Normalize case, whitespace and surrounding punctuation; treat an empty value
    (only '?', '.', etc.) or a value in the sentinel list as a sentinel."""
    if not isinstance(value, str):
        return False
    v = " ".join(value.lower().split()).strip(".?¿!¡ ")
    return (not v) or (v in _SENTINEL_VALUES)


def _shingles(value, n=_SHINGLE_N, max_shingles=_SHINGLE_MAX):
    """Deduplicated, bounded lowercase character n-grams (4) without accents, independent of
    accent marks and language. Removing accents makes 'fórmula' ≈ 'formula'."""
    s = _strip_accents(_normalize_value(value)).lower()
    if len(s) < n:
        return [s] if s else []
    sh = sorted({s[i:i + n] for i in range(len(s) - n + 1)})
    if len(sh) > max_shingles:
        step = len(sh) / max_shingles
        sh = [sh[int(i * step)] for i in range(max_shingles)]
    return sh


def _jaccard_similarity(a, b):
    """Deterministic Jaccard similarity between two shingle lists (0..1)."""
    if not a or not b:
        return 0.0
    sa, sb = set(a), set(b)
    u = len(sa | sb)
    return len(sa & sb) / u if u else 0.0


def _message_denylist(m):
    """Rejection message citing the revoked fact's hash and why the write is ignored."""
    cat = m.get("categoria") or "otro"
    h = m.get("hash") or "?"
    reason = m.get("motivo") or "sin motivo"
    t = m.get("tipo")
    k = m.get("key")
    extra = f", similarity={m['similitud']:.2f}" if m.get("similitud") is not None else ""
    match_type = {"valor": "value"}.get(t, t)
    return (f"write blocked: knowledge revoked by consensus [{cat}] "
            f"revoked_hash={h} · ignored. reason: {reason} (match {match_type}, revoked_key={k}{extra})")


_STOP = set("""a an and at by for from in into is it of on or that the this to with two
de del la el los las un una unos unas y o en por para con al se que es son como entre
sobre su sus lo cuando donde""".split())


def _strip_accents(s):
    s = unicodedata.normalize("NFKD", str(s))
    return "".join(c for c in s if not (0x0300 <= ord(c) <= 0x036F))


def word_tokens(text):
    """Tokens de palabra UNICODE: corridas de letras (L*), dígitos (N*) y marcas (M*: Mn/Mc/Me).

    A diferencia de la clase de palabra de regex (que parte los scripts índicos en las matras Mc),
    incluye las marcas para NO partir 'घोड़ा'. `_` y `:` siguen siendo separadores. CJK queda
    como un token por corrida sin espacios (la segmentación es follow-up)."""
    out = []
    cur = []
    for c in text:
        if unicodedata.category(c)[0] in ("L", "N", "M"):
            cur.append(c)
        elif cur:
            out.append("".join(cur))
            cur = []
    if cur:
        out.append("".join(cur))
    return out


def stem_token(tok):
    """Stem liviano ES/EN de género/plural: 'perras'/'perros'/'perra'/'perro' -> 'perr'.

    FUNCIÓN ÚNICA compartida por la generación de candidatos (FTS) y el gate de recall
    (hcma_recall): si difieren, el gate acepta cosas que el FTS nunca le entrega (bug
    perra/perro). Solo poda si queda un tronco de >= 3 letras. El tronco es siempre un PREFIJO
    del token, por eso una consulta FTS de prefijo `"<tronco>"*` cubre todo lo que el gate acepta."""
    if len(tok) > 3 and tok.endswith("s"):
        tok = tok[:-1]
    if len(tok) > 3 and tok.endswith(("a", "o")):
        tok = tok[:-1]
    return tok


# ── Alcance privado / público (tilde "información pública" del chat) ─────────────────────────
# Un hecho PRIVADO vive bajo `u:<dueño>:<key>`; el prefijo lo pone el MONITOR con el usuario de la
# sesión autenticada (nunca el LLM). Un hecho PÚBLICO no lleva prefijo. El dueño va EN LA KEY (no
# solo en meta) para que "un solo verified por key" valga por dueño y el filtro de lectura sea un
# predicado sobre la key, aplicado DENTRO de la misma query (antes del LIMIT, nunca post-filtro).
PRIV_PREFIX = "u:"
_RE_DUENO = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}\Z")


import functools as _user_compat_functools


def _accept_legacy_user_keyword(function):
    """Keep accepting the historical usuario keyword at the Python boundary."""
    @_user_compat_functools.wraps(function)
    def wrapper(*args, **kwargs):
        for old, new in (("usuario", "user"), ("estado", "state"),
                         ("fuente", "source"), ("usuario_privado", "private_user"),
                         ("entidad", "entity"), ("teorema", "theorem"),
                         ("nota", "note"), ("idioma", "language"), ("prefijo", "prefix")):
            if old in kwargs:
                if new in kwargs:
                    raise TypeError(f"{function.__name__} received both {old} and {new}")
                kwargs[new] = kwargs.pop(old)
        return function(*args, **kwargs)
    return wrapper


@_accept_legacy_user_keyword
def canonical_owner_id(user):
    """Id de dueño estable y seguro para la key. Username válido => tal cual; si no (mayúsculas,
    espacios, unicode…) => '~' + sha256 (el '~' no es válido en usernames crudos: inyectivo).
    Vacío/None => ValueError (fail-closed: un privado exige dueño autenticado)."""
    u = str(user or "")
    if not u.strip():
        raise ValueError("hecho privado sin usuario autenticado")
    # Valida el username RAW (sin strip): "bob " ≠ "bob" (issue #121). Un username con espacios
    # va a ~sha256, no colapsa al namespace privado de otro dueño.
    if _RE_DUENO.match(u):
        return u
    return "~" + hashlib.sha256(u.encode("utf-8")).hexdigest()[:24]


@_accept_legacy_user_keyword
def private_key_prefix(user):
    return PRIV_PREFIX + canonical_owner_id(user) + ":"


@_accept_legacy_user_keyword
def private_key(user, key):
    return private_key_prefix(user) + key


def is_private(key):
    # (auditoría externa) casefold: `U:alice:*` no debe leerse como público. El guard de escritura
    # ya rechaza la variante con mayúsculas; acá es defensa en profundidad para lectura/scope.
    return isinstance(key, str) and key.casefold().startswith(PRIV_PREFIX)


def is_inventory_key(key):
    """True si `key` pertenece al SBOM (`inventario:*`).

    Gap 1: el agente (runtime no confiable) NO lee las claves que portan versiones de binarios
    (p.ej. `inventario:binario:firecracker`) — es ocultamiento de reconocimiento, no defensa. El
    valor real del inventario es para que el operador cruce versiones contra CVEs y actualice.
    El operador/auditoría lo lee con `current_raw` o `/api/inventory`, nunca por el scope del agente.
    """
    return isinstance(key, str) and key.casefold().startswith("inventario:")


def strip_private_prefix(key):
    """Key sin el prefijo de dueño (para mostrar y para la cobertura del gate)."""
    if is_private(key):
        partes = key.split(":", 2)
        if len(partes) == 3:
            return partes[2]
    return key


def owner_from_key(key):
    """Dueño (dueno_id) de una key privada, o None si es pública."""
    if is_private(key):
        partes = key.split(":", 2)
        if len(partes) == 3:
            return partes[1]
    return None


def deletion_route(key, author, n_users_active):
    """Política de borrado gobernado: ¿el borrado de `key` es 'direct' (sin quorum) o 'quorum'?

    - 'direct' si `author` es el DUEÑO de una key privada (self-deletion: el usuario borra SUS
      datos sin quorum).
    - 'direct' si hay un único usuario activo (no existe co-validador para alcanzar quorum).
    - 'quorum' en cualquier otro caso: un TERCERO borra (material ofensivo, orden judicial u otro
      motivo no contemplado por el productor) → exige multi-firma.

    Público (`dueno_de` = None) cae en 'quorum' (salvo mono-usuario): no hay dueño que pueda
    reclamar self-deletion."""
    dueno = owner_from_key(key)
    if dueno is not None:
        try:
            if canonical_owner_id(author) == dueno:
                return "direct"
        except ValueError:
            pass
    if n_users_active <= 1:
        return "direct"
    return "quorum"


def _is_tombstone_key(key):
    """¿`key` es la key de un tombstone de revocación? Público `revocado:<k>` o privado
    `u:<dueño>:revocado:<k>`. Se usa para no auto-bloquear los propios tombstones."""
    if not isinstance(key, str):
        return False
    if key.startswith("revocado:"):
        return True
    if key.startswith("u:"):
        partes = key.split(":", 3)
        return len(partes) >= 3 and partes[2] == "revocado"
    return False


def _is_internal_key(key):
    """¿`key` es una clave INTERNA (tombstone `revocado:` o memo `intento:`), no un hecho de usuario?

    `purge_user` la usa para NO re-tombstonear claves internas al borrar la cuenta: un `delete()`
    sobre `u:<dueño>:revocado:<k>` crearía un tombstone anidado `u:<dueño>:revocado:revocado:<k>`."""
    if _is_tombstone_key(key):
        return True
    if key.startswith("intento:"):
        return True
    if key.startswith("u:"):
        partes = key.split(":", 3)
        return len(partes) >= 3 and partes[2] == "intento"
    return False


def _tombstone_key(key):
    """Key del tombstone de `key` en el MISMO alcance: público -> `revocado:<key>`; privado ->
    `u:<dueño>:revocado:<key>`. Así el tombstone de un hecho privado NO es público (no filtra la
    existencia/valor-hash de un privado ajeno)."""
    if is_private(key):
        partes = key.split(":", 2)
        if len(partes) == 3:
            return "u:%s:revocado:%s" % (partes[1], partes[2])
    return "revocado:" + key


def _key_from_tombstone(tkey):
    """Reconstruye la key ORIGINAL desde la key del tombstone (para citar en la negativa)."""
    if tkey.startswith("revocado:"):
        return tkey[len("revocado:"):]
    if tkey.startswith("u:"):
        partes = tkey.split(":", 3)  # ['u', dueño, 'revocado', key]
        if len(partes) == 4:
            return "u:%s:%s" % (partes[1], partes[3])
    return tkey


def _intent_key(key):
    """Key del memo de intención en el MISMO alcance: público -> `intento:<key>`; privado ->
    `u:<dueño>:intento:<key>`. Guarda la ÚLTIMA intención declarada para no volver a preguntarla."""
    if is_private(key):
        partes = key.split(":", 2)
        if len(partes) == 3:
            return "u:%s:intento:%s" % (partes[1], partes[2])
    return "intento:" + key


@_accept_legacy_user_keyword
def _is_valid_entity(entity):
    """Una ENTIDAD es una key raíz (`<entidad>:*`). `u` o `u:*` NO lo son: son el namespace
    privado y permitirlas como target/entidad volcaría los privados de TODOS los usuarios."""
    return (isinstance(entity, str) and bool(entity.strip())
            and entity != "u" and not entity.startswith("u:"))


def _shingles_hash(value):
    """Shingles HASHEADOS (sha256) para el tombstone: la denylist guarda los n-gramas sin exponer
    el contenido en claro. La comparación de similitud compara hashes (misma representación)."""
    return [hashlib.sha256(s.encode("utf-8")).hexdigest() for s in _shingles(value)]


def _scope_sql(col, user):
    """Predicado SQL de visibilidad: lo público + lo privado PROPIO. Sin usuario => solo público.

    Usa substr (comparación exacta, case-sensitive) en vez de LIKE (case-insensitive en SQLite)."""
    if user is None or str(user).strip() == "":
        return "substr(%s,1,2) <> 'u:'" % col, []
    pref = private_key_prefix(user)
    return "(substr(%s,1,2) <> 'u:' OR substr(%s,1,%d) = ?)" % (col, col, len(pref)), [pref]


def _norm_slug(s):
    """Alias surface slug preserving Unicode (multilingual, P1 Fable): NFKC and casefold,
    collapse whitespace, then replace non-word characters with '_'. No hash is used: the
    surface is a readable, auditable lookup key. The old `[a-z0-9]` discarded CJK and Arabic,
    causing 'PDF 合并' and 'PDF 拆分' to collapse to 'pdf'."""
    from . import slug_canon
    c = slug_canon.canon(s)
    if not c:
        return ""
    return re.sub(r"[^\w]+", "_", c).strip("_")


def _norm_slug_legacy(s):
    """Legacy alias surface form (before multilingual support): remove accents and keep [a-z0-9].
    Used only as a read fallback for previously persisted aliases (compatibility, P1 Fable)."""
    t = _strip_accents(s).lower()
    return "_".join(re.findall(r"[a-z0-9]+", t))


def _enc(v):
    """Canonical JSON; allow_nan=False rejects NaN and Infinity instead of losing types."""
    return json.dumps(v, sort_keys=True, ensure_ascii=False, allow_nan=False)


def _dec(s):
    return json.loads(s)


# Keep historical helper names for integrations and existing imports.
dueno_id = canonical_owner_id
legacy_dueno_id = dueno_id
prefijo_privado = private_key_prefix
legacy_prefijo_privado = prefijo_privado
sin_prefijo = strip_private_prefix
legacy_sin_prefijo = sin_prefijo
dueno_de = owner_from_key
legacy_dueno_de = dueno_de
_es_tombstone_key = _is_tombstone_key
_legacy_es_tombstone_key = _es_tombstone_key
_es_internal_key = _is_internal_key
_legacy_es_internal_key = _es_internal_key
_original_key_de_tombstone = _key_from_tombstone
_legacy_original_key_de_tombstone = _original_key_de_tombstone
_entidad_valida = _is_valid_entity
_legacy_entidad_valida = _entidad_valida


class HCMAMemorySQLite:
    def __init__(self, path, seq_start=0, create_schema=True, read_only=False, anchor_path=None):
        self.path = path
        self.read_only = bool(read_only)
        # External anchor (P0 A1): publish (seq, head_hash) outside the store; use env if not supplied.
        self.anchor_path = anchor_path if anchor_path is not None else os.environ.get("HCMA_ANCLA_PATH", "")
        self._revocaciones_cache = None  # caché de _active_revocations (invalida en delete/restore)
        if read_only:
            # Read-only dashboard/audit mode opens with mode=ro, without write PRAGMAs or schema
            # creation. Any attempted write raises "readonly database".
            # (issue #218) busy_timeout evita 'database is locked' bajo WAL/ráfaga del monitor, y
            # `quote` escapa '?'/'#' en el path (la interpolación directa en la URI fallaba).
            from urllib.parse import quote
            self.conn = sqlite3.connect(f"file:{quote(path, safe='/')}?mode=ro", uri=True)
            self.conn.row_factory = sqlite3.Row
            self.conn.execute("PRAGMA busy_timeout=5000")
            return
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=FULL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.execute("PRAGMA busy_timeout=5000")
        if create_schema:
            self._create_schema()
        # (fail-closed) si el store YA tiene tombstones de revocación, NO hay clave HMAC estable
        # configurada, y esta PROCESO aún no cacheó la clave (`_DENYLIST_KEY is None` => generaría
        # una efímera nueva), los value_hash previos (escritos por OTRO proceso con otra clave
        # efímera) no se pueden recomputar => el bloqueo exacto se degrada en silencio tras un
        # restart. Dentro del MISMO proceso la clave cacheada sí verifica, así que no se dispara.
        if _DENYLIST_KEY is None and _store_has_tombstones(self.conn) and not _denylist_key_configured():
            raise ValueError(
                "store con tombstones de revocación y sin HCMA_DENYLIST_KEY/_FILE: "
                "fijá la clave HMAC del denylist (estable entre procesos) para verificar el bloqueo exacto")
        # Idempotent payload cutover marker: subsequent writes have versioned provenance payloads
        # (pv=2). verify() uses the marker to detect downgrades.
        self.mark_payload_version()
        if seq_start:
            self.conn.execute(
                "INSERT INTO hcma_meta(k,v) VALUES('seq_floor',?) "
                "ON CONFLICT(k) DO UPDATE SET v=MAX(CAST(v AS INTEGER), excluded.v)",
                (str(seq_start),))
            self.conn.commit()

    def _create_schema(self):
        c = self.conn
        c.executescript("""
        CREATE TABLE IF NOT EXISTS facts (
            version      INTEGER PRIMARY KEY,
            key          TEXT NOT NULL,
            value        TEXT NOT NULL CHECK(json_valid(value)),
            unit         TEXT NOT NULL DEFAULT '',
            verified     INTEGER NOT NULL CHECK(verified IN (0,1)),
            authority    INTEGER NOT NULL CHECK(authority IN (0,1)),
            stale        INTEGER NOT NULL DEFAULT 0 CHECK(stale IN (0,1)),
            fuente       TEXT NOT NULL DEFAULT 'base',
            meta         TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(meta)),
            derived_from TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(derived_from)),
            CHECK (authority=0 OR (verified=1 AND stale=0))
        );
        CREATE INDEX IF NOT EXISTS ix_facts_key ON facts(key, version);
        CREATE UNIQUE INDEX IF NOT EXISTS ux_auth ON facts(key) WHERE authority=1;
        -- (#185) índices para `pending_unverified` (WHERE verified=0 OR stale=1): permiten la
        -- OR-optimization del planificador (dos index-scan en vez de un full-table scan).
        CREATE INDEX IF NOT EXISTS ix_facts_stale ON facts(stale);
        CREATE INDEX IF NOT EXISTS ix_facts_verified ON facts(verified);
        -- (#185) contadores incrementales mantenidos por triggers del MONITOR (single writer).
        -- El dashboard (read-only) los LEE en O(1) para _memory_stats, sin re-escanear facts ni
        -- facts_log. Una sola fila (id=1).
        CREATE TABLE IF NOT EXISTS facts_counters (
            id          INTEGER PRIMARY KEY CHECK(id = 1),
            n_facts     INTEGER NOT NULL DEFAULT 0,
            n_authority INTEGER NOT NULL DEFAULT 0,
            n_stale     INTEGER NOT NULL DEFAULT 0,
            n_verified  INTEGER NOT NULL DEFAULT 0,
            n_log       INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS lineage (
            child_version INTEGER NOT NULL REFERENCES facts(version),
            dep_key       TEXT NOT NULL,
            dep_version   INTEGER NOT NULL,
            PRIMARY KEY (child_version, dep_key)
        );
        CREATE INDEX IF NOT EXISTS ix_lineage_dep ON lineage(dep_version);
        CREATE TABLE IF NOT EXISTS hcma_meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
        -- NONCES CONSUMIDOS: registro de un solo uso, ÚNICO y MONOTÓNICO, FUERA del estado
        -- versionable (no es un `fact`). Cierra el replay por re-inserción (P0 de Fable): aunque
        -- un blob firmado reaparezca con usada=0 bajo otra key/restore/instancia, su nonce ya
        -- está acá y se rechaza.
        CREATE TABLE IF NOT EXISTS nonces_consumidos (
            nonce      TEXT PRIMARY KEY,
            seq        INTEGER NOT NULL,
            ts         TEXT NOT NULL,
            tool_id    TEXT NOT NULL,
            hash_accion TEXT NOT NULL
        );
        -- (perf) MAX(seq)+1 en consume_authorization_atomically era un full scan O(n) sin índice.
        CREATE INDEX IF NOT EXISTS ix_nonces_consumidos_seq ON nonces_consumidos(seq);
        CREATE TABLE IF NOT EXISTS facts_log (
            seq     INTEGER PRIMARY KEY AUTOINCREMENT,
            ts      TEXT NOT NULL,
            op      TEXT NOT NULL,
            key     TEXT NOT NULL,
            version INTEGER NOT NULL,
            payload TEXT NOT NULL,
            hash    TEXT NOT NULL
        );
        CREATE VIRTUAL TABLE IF NOT EXISTS facts_fts USING fts5(
            key, texto, tokenize='unicode61 remove_diacritics 2'
        );
        CREATE VIRTUAL TABLE IF NOT EXISTS facts_fts_claimed USING fts5(
            key, texto, tokenize='unicode61 remove_diacritics 2'
        );
        -- Admin search index (right to be forgotten / SOC): covers ALL facts — authoritative,
        -- stale AND claims — because the admin must locate content to delete regardless of its
        -- authority/stale state. The recall indexes above are scoped (authority=1 / claimed), so a
        -- stale fact would be invisible to a "find everything" search. `texto` mirrors the legacy
        -- LIKE columns: key, raw value (JSON) and unit.
        CREATE VIRTUAL TABLE IF NOT EXISTS facts_fts_admin USING fts5(
            key, texto, tokenize='unicode61 remove_diacritics 2'
        );
        -- Subespacio de staging / switchboard de ingesta externa (mcp:* / consolidación offline):
        -- fuera de facts, FTS y facts_log hasta que promote_batch lo consolide en una tx atómica.
        CREATE TABLE IF NOT EXISTS staging_events (
            seq              INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id         TEXT NOT NULL UNIQUE,
            ts_enqueued      TEXT NOT NULL,
            key              TEXT NOT NULL,
            value            TEXT NOT NULL CHECK(json_valid(value)),
            unit             TEXT NOT NULL DEFAULT '',
            fuente           TEXT NOT NULL,
            epistemic_kind   TEXT NOT NULL DEFAULT 'contingent'
                             CHECK(epistemic_kind IN ('contingent', 'deducible')),
            meta             TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(meta)),
            derived_from     TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(derived_from)),
            session_id       TEXT,
            status           TEXT NOT NULL DEFAULT 'pending'
                             CHECK(status IN ('pending', 'promoted', 'rejected')),
            reject_reason    TEXT NOT NULL DEFAULT '',
            promoted_version INTEGER,
            receipt_hash     TEXT NOT NULL DEFAULT '',
            ts_resolved      TEXT NOT NULL DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS ix_staging_status_seq ON staging_events(status, seq);
        CREATE INDEX IF NOT EXISTS ix_staging_key ON staging_events(key);
        """)
        c.executescript("""
        -- I4 (append-only) como invariante de la BASE, no solo del código: facts_log jamás se
        -- actualiza ni borra. Defensa en profundidad (un atacante con escritura al .db puede DROP
        -- el trigger; el ancla externa firmada es la frontera real), pero cierra truncados/
        -- reescrituras accidentales y deja el replay de verify() como única fuente de verdad.
        CREATE TRIGGER IF NOT EXISTS facts_log_no_update BEFORE UPDATE ON facts_log BEGIN
            SELECT RAISE(ABORT, 'facts_log is append-only: UPDATE is forbidden');
        END;
        CREATE TRIGGER IF NOT EXISTS facts_log_no_delete BEFORE DELETE ON facts_log BEGIN
            SELECT RAISE(ABORT, 'facts_log is append-only: DELETE is forbidden');
        END;
        CREATE TRIGGER IF NOT EXISTS facts_fts_ai AFTER INSERT ON facts WHEN NEW.authority=1 BEGIN
            INSERT INTO facts_fts(rowid, key, texto) VALUES (
                NEW.version, NEW.key,
                NEW.key || ' ' || COALESCE(json_extract(NEW.value,'$'),'') || ' ' ||
                NEW.unit || ' ' || NEW.fuente || ' ' || COALESCE(json_extract(NEW.meta,'$.desc'),'')
            );
        END;
        CREATE TRIGGER IF NOT EXISTS facts_fts_au AFTER UPDATE OF authority ON facts
        WHEN OLD.authority=1 AND NEW.authority=0 BEGIN
            DELETE FROM facts_fts WHERE rowid = OLD.version;
        END;
        -- Índice de claims (verified=0, authority=0, stale=0): recuperables como contexto
        -- atribuido, NUNCA como determinista.
        CREATE TRIGGER IF NOT EXISTS facts_fts_claimed_ai AFTER INSERT ON facts
        WHEN NEW.verified=0 AND NEW.authority=0 AND NEW.stale=0 BEGIN
            INSERT INTO facts_fts_claimed(rowid, key, texto) VALUES (
                NEW.version, NEW.key,
                NEW.key || ' ' || COALESCE(json_extract(NEW.value,'$'),'') || ' ' ||
                NEW.unit || ' ' || NEW.fuente || ' ' || COALESCE(json_extract(NEW.meta,'$.desc'),'') || ' ' ||
                COALESCE(json_extract(NEW.meta,'$.target'),'')
            );
        END;
        CREATE TRIGGER IF NOT EXISTS facts_fts_claimed_au AFTER UPDATE OF verified, authority, stale ON facts
        WHEN (OLD.verified=0 AND OLD.authority=0 AND OLD.stale=0)
         AND (NEW.verified=1 OR NEW.authority=1 OR NEW.stale=1) BEGIN
            DELETE FROM facts_fts_claimed WHERE rowid = OLD.version;
        END;
        CREATE TRIGGER IF NOT EXISTS facts_fts_claimed_ad AFTER DELETE ON facts BEGIN
            DELETE FROM facts_fts_claimed WHERE rowid = OLD.version;
        END;
        -- Defense in depth: un hecho del chat jamás puede ser verified ni authority.
        CREATE TRIGGER IF NOT EXISTS facts_chat_claimed_bi BEFORE INSERT ON facts
        WHEN NEW.fuente LIKE 'chat:%' AND (NEW.verified=1 OR NEW.authority=1) BEGIN
            SELECT RAISE(ABORT, 'chat fact must stay claimed (verified=0, authority=0)');
        END;
        CREATE TRIGGER IF NOT EXISTS facts_chat_claimed_bu BEFORE UPDATE OF verified, authority ON facts
        WHEN NEW.fuente LIKE 'chat:%' AND (NEW.verified=1 OR NEW.authority=1) BEGIN
            SELECT RAISE(ABORT, 'chat fact cannot become verified/authority');
        END;
        -- Defense in depth (dictamen Fable respuesta-cache): una respuesta advisory del LLM
        -- (`resp:*`) jamás puede ser verified ni authority: es un replay del advisory UNVERIFIED,
        -- no un hecho canónico. Si un humano la valida, se escribe un hecho NUEVO con fuente humana.
        CREATE TRIGGER IF NOT EXISTS facts_resp_claimed_bi BEFORE INSERT ON facts
        WHEN NEW.key LIKE 'resp:%' AND (NEW.verified=1 OR NEW.authority=1) BEGIN
            SELECT RAISE(ABORT, 'resp fact must stay claimed (verified=0, authority=0)');
        END;
        CREATE TRIGGER IF NOT EXISTS facts_resp_claimed_bu BEFORE UPDATE OF verified, authority ON facts
        WHEN NEW.key LIKE 'resp:%' AND (NEW.verified=1 OR NEW.authority=1) BEGIN
            SELECT RAISE(ABORT, 'resp fact cannot become verified/authority');
        END;
        -- (`forecast:*`) señal ADVISORY de forecast: es una PREDICCIÓN, no un hecho. Jamás puede
        -- ser verified ni authority (la consume un detector/humano como señal observed).
        CREATE TRIGGER IF NOT EXISTS facts_forecast_claimed_bi BEFORE INSERT ON facts
        WHEN NEW.key LIKE 'forecast:%' AND (NEW.verified=1 OR NEW.authority=1) BEGIN
            SELECT RAISE(ABORT, 'forecast fact must stay observed (verified=0, authority=0)');
        END;
        CREATE TRIGGER IF NOT EXISTS facts_forecast_claimed_bu BEFORE UPDATE OF verified, authority ON facts
        WHEN NEW.key LIKE 'forecast:%' AND (NEW.verified=1 OR NEW.authority=1) BEGIN
            SELECT RAISE(ABORT, 'forecast fact cannot become verified/authority');
        END;
        -- Defense in depth (dictamen Fable M0): un dato ingerido de un MCP (`fuente mcp:*`) es
        -- OBSERVADO de un tercero: jamás puede ser verified ni authority. Lo unverified de un
        -- canal externo nunca se auto-promociona (la promoción es humana/mecánica, vía otro hecho).
        CREATE TRIGGER IF NOT EXISTS facts_mcp_claimed_bi BEFORE INSERT ON facts
        WHEN NEW.fuente LIKE 'mcp:%' AND (NEW.verified=1 OR NEW.authority=1) BEGIN
            SELECT RAISE(ABORT, 'mcp fact must stay observed (verified=0, authority=0)');
        END;
        CREATE TRIGGER IF NOT EXISTS facts_mcp_claimed_bu BEFORE UPDATE OF verified, authority ON facts
        WHEN NEW.fuente LIKE 'mcp:%' AND (NEW.verified=1 OR NEW.authority=1) BEGIN
            SELECT RAISE(ABORT, 'mcp fact cannot become verified/authority');
        END;
        -- Admin search index: mirror EVERY fact regardless of authority/stale/verified. Content is
        -- indexed on insert and re-indexed if key/value/unit change in place (e.g. consume_flag).
        -- Soft-delete (stale=1) and restore keep the row indexed on purpose (the admin must still
        -- find it to exercise the right to be forgotten).
        CREATE TRIGGER IF NOT EXISTS facts_fts_admin_ai AFTER INSERT ON facts BEGIN
            INSERT INTO facts_fts_admin(rowid, key, texto) VALUES (
                NEW.version, NEW.key,
                NEW.key || ' ' || NEW.value || ' ' || NEW.unit
            );
        END;
        CREATE TRIGGER IF NOT EXISTS facts_fts_admin_au AFTER UPDATE OF key, value, unit ON facts BEGIN
            DELETE FROM facts_fts_admin WHERE rowid = OLD.version;
            INSERT INTO facts_fts_admin(rowid, key, texto) VALUES (
                NEW.version, NEW.key,
                NEW.key || ' ' || NEW.value || ' ' || NEW.unit
            );
        END;
        CREATE TRIGGER IF NOT EXISTS facts_fts_admin_ad AFTER DELETE ON facts BEGIN
            DELETE FROM facts_fts_admin WHERE rowid = OLD.version;
        END;
        -- (#185) contadores incrementales para _memory_stats (O(1) en el dashboard). Mantenidos
        -- por el monitor (single writer) de forma transaccional: cualquier rollback deshace el
        -- UPDATE del contador junto con el write. facts_log es append-only (solo INSERT).
        CREATE TRIGGER IF NOT EXISTS facts_counters_ai AFTER INSERT ON facts BEGIN
            UPDATE facts_counters SET
                n_facts     = n_facts + 1,
                n_authority = n_authority + NEW.authority,
                n_stale     = n_stale + NEW.stale,
                n_verified  = n_verified + NEW.verified
            WHERE id = 1;
        END;
        CREATE TRIGGER IF NOT EXISTS facts_counters_au AFTER UPDATE OF authority, stale, verified ON facts BEGIN
            UPDATE facts_counters SET
                n_authority = n_authority - OLD.authority + NEW.authority,
                n_stale     = n_stale - OLD.stale + NEW.stale,
                n_verified  = n_verified - OLD.verified + NEW.verified
            WHERE id = 1;
        END;
        CREATE TRIGGER IF NOT EXISTS facts_counters_ad AFTER DELETE ON facts BEGIN
            UPDATE facts_counters SET
                n_facts     = n_facts - 1,
                n_authority = n_authority - OLD.authority,
                n_stale     = n_stale - OLD.stale,
                n_verified  = n_verified - OLD.verified
            WHERE id = 1;
        END;
        CREATE TRIGGER IF NOT EXISTS facts_log_counters_ai AFTER INSERT ON facts_log BEGIN
            UPDATE facts_counters SET n_log = n_log + 1 WHERE id = 1;
        END;
        """)
        # Idempotently backfill the claims index for existing databases.
        c.execute("INSERT INTO facts_fts_claimed(rowid, key, texto) "
                  "SELECT version, key, key || ' ' || COALESCE(json_extract(value,'$'),'') || ' ' || unit || ' ' || fuente || ' ' || "
                  "COALESCE(json_extract(meta,'$.desc'),'') || ' ' || COALESCE(json_extract(meta,'$.target'),'') "
                  "FROM facts WHERE verified=0 AND authority=0 AND stale=0 "
                  "AND version NOT IN (SELECT rowid FROM facts_fts_claimed)")
        # Idempotently backfill the admin search index (ALL facts, including stale and claims).
        c.execute("INSERT INTO facts_fts_admin(rowid, key, texto) "
                  "SELECT version, key, key || ' ' || value || ' ' || unit "
                  "FROM facts WHERE version NOT IN (SELECT rowid FROM facts_fts_admin)")
        # (#185) contadores incrementales: fila única + backfill UNA vez (cuando se crea recién).
        # En DBs existentes el INSERT se ignora (changes()==0) y los triggers ya mantienen los
        # contadores desde acá en adelante.
        c.execute("INSERT OR IGNORE INTO facts_counters(id) VALUES (1)")
        if c.execute("SELECT changes()").fetchone()[0] == 1:
            c.execute("""
                UPDATE facts_counters SET
                    n_facts     = (SELECT COUNT(*) FROM facts),
                    n_authority = (SELECT COUNT(*) FROM facts WHERE authority=1),
                    n_stale     = (SELECT COUNT(*) FROM facts WHERE stale=1),
                    n_verified  = (SELECT COUNT(*) FROM facts WHERE verified=1),
                    n_log       = (SELECT COUNT(*) FROM facts_log)
                WHERE id = 1
            """)
        c.commit()

    # ── helpers ────────────────────────────────────────────────────────────────
    def _fact(self, row):
        return {"key": row["key"], "value": _dec(row["value"]), "unit": row["unit"],
                "version": row["version"], "verified": bool(row["verified"]),
                "authority": bool(row["authority"]), "stale": bool(row["stale"]),
                "fuente": row["fuente"], "meta": _dec(row["meta"]),
                "derived_from": _dec(row["derived_from"])}

    def _lineage_ok(self, derived_from):
        for k, v in (derived_from or {}).items():
            f = self.current(k)
            if f is None or not f["verified"] or f["stale"] or f["version"] != v:
                return False
        return True

    def _auto_dependency(self, key, derived_from):
        """Return whether key is transitively reachable from dependencies (self-dependency or cycle)."""
        visitados = set()
        pila = list((derived_from or {}).keys())
        while pila:
            k = pila.pop()
            if k == key:
                return True
            if k in visitados:
                continue
            visitados.add(k)
            f = self.current(k)
            if f is not None:
                pila.extend((f.get("derived_from") or {}).keys())
        return False

    def _append_log(self, op, key, version, payload):
        """Append the canonical payload to the hash chain and return the resulting hash."""
        prev = self.conn.execute("SELECT v FROM hcma_meta WHERE k='last_log_hash'").fetchone()
        prev_h = prev[0] if prev else ""
        canon = json.dumps(payload, sort_keys=True, ensure_ascii=False)
        h = hashlib.sha256((prev_h + "|" + canon).encode()).hexdigest()
        self.conn.execute(
            "INSERT INTO facts_log(ts,op,key,version,payload,hash) VALUES(?,?,?,?,?,?)",
            (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), op, key, version, canon, h))
        self.conn.execute(
            "INSERT INTO hcma_meta(k,v) VALUES('last_log_hash',?) "
            "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (h,))
        return h

    def _log(self, version, key, value, unit, verified, source, derived_from=None,
             authority=None, meta=None, session_id=None):
        """Record a write with its complete payload (lineage, authority, metadata and session).

        `df` (derived_from) is hashed, so provenance is tamper-evident rather than just a view.
        `pv` identifies older events whose payloads do not cover lineage and session."""
        authority = int(verified) if authority is None else int(authority)
        return self._append_log("write", key, version, {
            "pv": PAYLOAD_VER, "v": version, "k": key, "val": value, "u": unit,
            "ver": bool(verified), "auth": bool(authority), "f": source,
            "df": derived_from or {}, "meta": meta or {}, "sid": session_id,
        })

    def _invalidate_descendants(self, key, cause_key=None, cause_version=None):
        """Transitively mark descendants of old key versions stale and record an op=stale
        event with cause and affected versions in the hash chain. The recursive CTE is cycle-safe."""
        c = self.conn
        rows = c.execute("""
            WITH RECURSIVE st(version) AS (
                SELECT version FROM facts WHERE key=? AND verified=1 AND stale=0
                UNION
                SELECT l.child_version FROM lineage l JOIN st ON l.dep_version = st.version
            )
            SELECT DISTINCT s.version FROM st s
            JOIN facts f ON f.version = s.version
            WHERE f.stale=0
              AND s.version NOT IN (SELECT version FROM facts WHERE key=? AND verified=1 AND stale=0)
        """, (key, key)).fetchall()
        affected = [r["version"] for r in rows]
        if affected:
            ph = ",".join("?" * len(affected))
            c.execute(f"UPDATE facts SET stale=1, authority=0 WHERE version IN ({ph})", affected)
            self._append_log("stale", key, -1, {
                "pv": PAYLOAD_VER, "op": "stale", "cause_key": cause_key,
                "cause_version": cause_version, "affected": affected,
            })
        return affected

    def _transitive_descendants(self, key):
        """Return the transitive closure of descendants through lineage without filtering
        verified or authority. Each row contains key, version, verified, authority and stale.
        The full chain includes claims and facts from other users that consumed the source. This
        closure supports isolated inherited deletion, affecting only descendants of the key."""
        c = self.conn
        pila = [r["version"] for r in c.execute(
            "SELECT version FROM facts WHERE key=?", (key,)).fetchall()]
        seen = set()
        while pila:
            v = pila.pop()
            if v in seen:
                continue
            seen.add(v)
            for r in c.execute("SELECT child_version FROM lineage WHERE dep_version=?", (v,)).fetchall():
                if r["child_version"] not in seen:
                    pila.append(r["child_version"])
        out = []
        for v in seen:
            r = c.execute("SELECT key, version, verified, authority, stale FROM facts WHERE version=?",
                          (v,)).fetchone()
            if r is not None:
                out.append({"key": r["key"], "version": r["version"],
                            "verified": bool(r["verified"]), "authority": bool(r["authority"]),
                            "stale": bool(r["stale"])})
        return out

    def document_tree(self, key):
        """Return the full tree of a source such as `doc:pdf:<hash>`: root and transitive
        descendants with dependencies, for previewing the scope of legal deletion."""
        desc = self._transitive_descendants(key)
        c = self.conn
        nodes = []
        edges = []
        vers = {d["version"] for d in desc}
        for d in desc:
            f = self.get_version(d["key"], d["version"])
            nodes.append(f)
            for dep_key, dep_ver in (f.get("derived_from") or {}).items():
                edges.append({"de": d["version"], "a": dep_ver, "dep_key": dep_key})
        return {"raiz": key, "nodes": nodes, "edges": edges,
                "n_descendientes": len(desc)}

    def consume_flag(self, key, field, pred=0):
        """Atomically consume a flag using append-only CAS: set value.$field to 1 only if it
        currently equals pred. Return True for exactly one successful transition; return False
        for an absent, stale or already-consumed value. BEGIN IMMEDIATE, conditional UPDATE and
        hash-chain logging occur in one transaction, preventing replay and double spending.
        pred is supplied as a string but compared to the actual JSON type; use 0 for JSON false."""
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            # json_extract returns the actual type (integer 0/1 for false/true). Compare without
            # quotes so integer 0 equals 0 rather than string '0'.
            cur = c.execute(
                "UPDATE facts SET value = json_set(value, '$.'||?, 1) "
                "WHERE key=? AND authority=1 "
                "AND json_extract(value, '$.'||?) = ?",
                (field, key, field, pred)).rowcount
            if cur != 1:
                c.execute("ROLLBACK")
                return False
            row = c.execute("SELECT version, value FROM facts WHERE key=? AND authority=1",
                            (key,)).fetchone()
            version = row[0]
            # Append the consumption to the hash chain for tamper evidence.
            prev = c.execute("SELECT v FROM hcma_meta WHERE k='last_log_hash'").fetchone()
            prev_h = prev[0] if prev else ""
            canon = json.dumps({"op": "consumir", "k": key, "campo": field, "v": version},
                               sort_keys=True, ensure_ascii=False)
            h = hashlib.sha256((prev_h + "|" + canon).encode()).hexdigest()
            c.execute("INSERT INTO facts_log(ts,op,key,version,payload,hash) VALUES(?,?,?,?,?,?)",
                      (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "consumir", key, version,
                       canon, h))
            c.execute("INSERT INTO hcma_meta(k,v) VALUES('last_log_hash',?) "
                      "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (h,))
            c.execute("COMMIT")
            return True
        except Exception:
            c.execute("ROLLBACK")
            raise

    # ── Anti-replay nonce (P0): outside versioned state ──────────────────────
    def nonce_consumed(self, nonce):
        """Pure read: return whether this nonce was consumed; uniqueness is enforced by the primary key."""
        row = self.conn.execute(
            "SELECT 1 FROM nonces_consumidos WHERE nonce=?", (nonce,)).fetchone()
        return row is not None

    def consume_nonce(self, nonce, tool_id, action_hash):
        """Consume a nonce exactly once using INSERT OR IGNORE and UNIQUE. Return False on
        replay, True on insertion. Nonce consumption is monotonic, logged in the hash chain and
        stored outside versioned state, so restore or reinsertion under another key cannot undo it."""
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            cur = c.execute(
                "INSERT OR IGNORE INTO nonces_consumidos(nonce, seq, ts, tool_id, hash_accion) "
                "VALUES(?, COALESCE((SELECT MAX(seq)+1 FROM nonces_consumidos), 1), ?, ?, ?)",
                (nonce, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), tool_id, action_hash)
            ).rowcount
            if cur != 1:
                c.execute("ROLLBACK")
                return False
            prev = c.execute("SELECT v FROM hcma_meta WHERE k='last_log_hash'").fetchone()
            prev_h = prev[0] if prev else ""
            canon = json.dumps({"op": "nonce", "nonce": nonce, "tool_id": tool_id,
                                "hash_accion": action_hash}, sort_keys=True, ensure_ascii=False)
            h = hashlib.sha256((prev_h + "|" + canon).encode()).hexdigest()
            c.execute("INSERT INTO facts_log(ts,op,key,version,payload,hash) VALUES(?,?,?,?,?,?)",
                      (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "nonce", "nonce:" + nonce,
                       -1, canon, h))
            c.execute("INSERT INTO hcma_meta(k,v) VALUES('last_log_hash',?) "
                      "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (h,))
            c.execute("COMMIT")
            return True
        except Exception:
            c.execute("ROLLBACK")
            raise

    def consume_authorization_atomically(self, key, nonce, tool_id, action_hash, session_id=None):
        """Consume a nonce atomically without mutating signed fact payloads.

        When supplied, session_id must match in the same transaction. A duplicate nonce or
        mismatched session rolls back the entire operation. The ablation path is non-atomic.
        """
        from . import ablation as AB
        if not AB.is_active(AB.CAS_ATOMICO):
            # Non-atomic read-then-write consumption leaves a double-spend window.
            row = self.conn.execute(
                "SELECT json_extract(value,'$.usada') FROM facts WHERE key=? AND authority=1",
                (key,)).fetchone()
            if row is None or row[0] not in (0, None):
                return False
            self.conn.execute(
                "UPDATE facts SET value = json_set(value,'$.usada',1) "
                "WHERE key=? AND authority=1", (key,))
            self.conn.commit()
            return True
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            # Check session binding within the transaction; nonce insertion is the CAS.
            if session_id is not None:
                cur_ses = c.execute(
                    "SELECT 1 FROM facts WHERE key=? AND authority=1 "
                    "AND json_extract(value, '$.session_id') = ?",
                    (key, session_id)).fetchone()
                if cur_ses is None:
                    c.execute("ROLLBACK")
                    return False
            # consumir el nonce (UNIQUE): el CAS real. Si ya estaba, revierte TODO.
            cur_nonce = c.execute(
                "INSERT OR IGNORE INTO nonces_consumidos(nonce, seq, ts, tool_id, hash_accion) "
                "VALUES(?, COALESCE((SELECT MAX(seq)+1 FROM nonces_consumidos), 1), ?, ?, ?)",
                (nonce, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), tool_id, action_hash)
            ).rowcount
            if cur_nonce != 1:
                c.execute("ROLLBACK")
                return False
            # 3) Append to the hash chain in the same transaction.
            prev = c.execute("SELECT v FROM hcma_meta WHERE k='last_log_hash'").fetchone()
            prev_h = prev[0] if prev else ""
            canon = json.dumps({"op": "consumir_autorizacion", "k": key, "nonce": nonce,
                                "tool_id": tool_id, "hash_accion": action_hash},
                               sort_keys=True, ensure_ascii=False)
            h = hashlib.sha256((prev_h + "|" + canon).encode()).hexdigest()
            c.execute("INSERT INTO facts_log(ts,op,key,version,payload,hash) VALUES(?,?,?,?,?,?)",
                      (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "consumir_autorizacion",
                       key, -1, canon, h))
            c.execute("INSERT INTO hcma_meta(k,v) VALUES('last_log_hash',?) "
                      "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (h,))
            c.execute("COMMIT")
            return True
        except Exception:
            c.execute("ROLLBACK")
            raise

    # ── HCMA interface (drop-in for HCMAMemory) ────────────────────────────────
    def write(self, key, value, unit="", source="base", verified=False, meta=None,
              derived_from=None, session_id=None, intent=None):
        derived_from = derived_from or {}
        meta = meta or {}
        # Per-fact size cap (issue #122): un solo hecho no puede exceder esto, sin importar el
        # llamador. MAX_OP_BYTES del despacho tapa el op entero; los writes directos no tenían tope.
        try:
            val_size = len(_enc(value))
        except (TypeError, ValueError, OverflowError):
            val_size = 0
        if val_size > MAX_FACT_BYTES:
            raise ValueError("fact value exceeds %d bytes" % MAX_FACT_BYTES)
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            # spec_ratificacion:* es de escritura EXCLUSIVA de ratify_spec (gobernanza de
            # intencion NL<->formal). Ningun otro path (escribir_hecho, escribir_calculo,
            # propuesta_write) puede acunar una ratificacion; cierra el bypass claim->promover_claim
            # (dictamen Fable 5.2 E7).
            if isinstance(key, str) and key.casefold().startswith("spec_ratificacion:"):
                raise ValueError("spec_ratificacion:* is reserved (written only via ratify_spec)")
            # Sentinel gate: missing knowledge is an absent row, not a fact. Values such as
            # "desconocido", "no sé" and "n/a" are never written, even as claims.
            if _is_sentinel(value):
                raise ValueError("sentinel value rejected (not a fact): %r" % value)
            # Denylist por revocación: sin intent es deny-by-(key,value); 'supersede' permite
            # (valor nuevo), 'relearn' rechaza (mismo contenido re-dicho). La negativa cita hash y
            # motivo del hecho revocado.
            m = self._denylist_match(key, value, intent=intent)
            if m is not None:
                raise ValueError(_message_denylist(m))
            # ── Governed writes: chat facts are claimed (0/0), never verified. ──
            # They cannot overwrite verified facts. An equal value is not rewritten; a conflict
            # becomes a separate claim with meta.conflicts_with=<verified version>. A new claim
            # marks only previous claims for the same key stale, never the verified fact.
            if source.startswith("chat:"):
                cur = self.current(key)
                if cur is not None and cur["value"] == value and cur["unit"] == unit:
                    c.execute("ROLLBACK")
                    return cur["version"]
                # Identidad del claim = (key, autor). El dedup compara contra el ÚLTIMO CLAIM VIGENTE
                # del MISMO autor (antes comparaba solo contra el verified => toda re-extracción del
                # historial creaba una fila nueva). El stale tampoco es global por key: un claim de
                # otro usuario sobre la misma key queda vigente (atribuido), no se pisa.
                author = (meta or {}).get("usuario")
                prev = c.execute(
                    "SELECT version, value, unit FROM facts WHERE key=? AND verified=0 AND authority=0 "
                    "AND stale=0 AND json_extract(meta,'$.usuario') IS ? ORDER BY version DESC LIMIT 1",
                    (key, author)).fetchone()
                if prev is not None and _dec(prev["value"]) == value and prev["unit"] == unit:
                    c.execute("ROLLBACK")
                    return prev["version"]
                c.execute(
                    "UPDATE facts SET stale=1 WHERE key=? AND verified=0 AND authority=0 AND stale=0 "
                    "AND json_extract(meta,'$.usuario') IS ?",
                    (key, author))
                meta = dict(meta or {})
                meta["tipo"] = "claimed"
                if cur is not None:
                    meta["conflicts_with"] = cur["version"]
                # Right to erasure: a claim can have lineage (for example, from an ingested PDF).
                # Preserve it so inherited deletion reaches the entire tree.
                version = c.execute("SELECT COALESCE(MAX(version),0)+1 FROM facts").fetchone()[0]
                c.execute(
                    "INSERT INTO facts(version,key,value,unit,verified,authority,stale,fuente,meta,derived_from) "
                    "VALUES(?,?,?,?,0,0,0,?,?,?)",
                    (version, key, _enc(value), unit, source, _enc(meta), _enc(derived_from)))
                for dk, dv in derived_from.items():
                    c.execute("INSERT INTO lineage(child_version,dep_key,dep_version) VALUES(?,?,?)",
                              (version, dk, dv))
                self._log(version, key, value, unit, False, source,
                          derived_from=derived_from, authority=0, meta=meta, session_id=session_id)
                c.execute("COMMIT")
                self._anchor()
                return version
            if source.startswith("mcp:"):
                # Observado (Fable M0): datos de un tercero (MCP) entran 0/0, tier 'observed'.
                # Idempotente por CONTENIDO: re-ingesta igual no crea fila; distinta versiona (la
                # 0/0 previa -> stale). Nunca pisa un verified (authority no se toca acá).
                row = c.execute(
                    "SELECT version, value, unit FROM facts WHERE key=? AND stale=0 "
                    "ORDER BY version DESC LIMIT 1", (key,)).fetchone()
                if row is not None and _dec(row["value"]) == value and row["unit"] == unit:
                    c.execute("ROLLBACK")
                    return row["version"]
                c.execute("UPDATE facts SET stale=1 WHERE key=? AND verified=0 AND authority=0 AND stale=0 "
                          "AND fuente LIKE 'mcp:%'",
                          (key,))
                meta = dict(meta or {})
                meta["tipo"] = "observed"
                version = c.execute("SELECT COALESCE(MAX(version),0)+1 FROM facts").fetchone()[0]
                c.execute(
                    "INSERT INTO facts(version,key,value,unit,verified,authority,stale,fuente,meta,derived_from) "
                    "VALUES(?,?,?,?,0,0,0,?,?,?)",
                    (version, key, _enc(value), unit, source, _enc(meta), _enc(derived_from)))
                for dk, dv in derived_from.items():
                    c.execute("INSERT INTO lineage(child_version,dep_key,dep_version) VALUES(?,?,?)",
                              (version, dk, dv))
                self._log(version, key, value, unit, False, source,
                          derived_from=derived_from, authority=0, meta=meta, session_id=session_id)
                c.execute("COMMIT")
                self._anchor()
                return version
            cur = self.current(key)
            if (cur is not None and verified and cur["value"] == value
                    and cur["unit"] == unit and cur["fuente"] == source
                    and cur["derived_from"] == derived_from):
                c.execute("ROLLBACK")
                return cur["version"]
            if source in ("calculator", "calculadora") and not derived_from:
                verified = False
            elif self._auto_dependency(key, derived_from):
                # Direct or transitive self-dependency is a lineage cycle; do not self-verify.
                verified = False
            else:
                verified = bool(verified) and source in TRUSTED_SOURCES and self._lineage_ok(derived_from)
            version = c.execute("SELECT COALESCE(MAX(version),0)+1 FROM facts").fetchone()[0]
            if verified:
                self._invalidate_descendants(key, cause_key=key, cause_version=version)
                c.execute("UPDATE facts SET authority=0 WHERE key=? AND authority=1", (key,))
            c.execute(
                "INSERT INTO facts(version,key,value,unit,verified,authority,stale,fuente,meta,derived_from) "
                "VALUES(?,?,?,?,?,?,0,?,?,?)",
                (version, key, _enc(value), unit, int(verified), int(verified), source,
                 _enc(meta), _enc(derived_from)))
            for dk, dv in derived_from.items():
                c.execute("INSERT INTO lineage(child_version,dep_key,dep_version) VALUES(?,?,?)",
                          (version, dk, dv))
            self._log(version, key, value, unit, verified, source,
                      derived_from=derived_from, authority=int(verified), meta=meta,
                      session_id=session_id)
            c.execute("COMMIT")
            self._anchor()
            return version
        except Exception:
            c.execute("ROLLBACK")
            raise

    def promote_claim(self, key, claimed_version, author, evidence=None, session_id=None,
                      intent=None):
        """Promote an unverified chat claim through a human action. Create a new version
        with source 'promocion:humano' and derived_from=[claim]; the original claim remains
        unverified as lineage evidence. meta.evidence records what was approved. There is no
        self-promotion or quorum here; quorum belongs to higher-level governance."""
        if isinstance(key, str) and key.casefold().startswith("spec_ratificacion:"):
            raise ValueError("spec_ratificacion:* cannot be promoted (reserved for ratify_spec)")
        claim = self.get_version(key, claimed_version)
        if claim is None:
            raise ValueError("claim does not exist")
        if claim["verified"] or claim["authority"] or not (claim.get("fuente") or "").startswith("chat:"):
            raise ValueError("only a claim can be promoted (verified=0, source chat:*)")
        if _is_sentinel(claim["value"]):
            raise ValueError("cannot promote a claim with a sentinel value (not a fact): %r"
                             % claim["value"])
        m = self._denylist_match(key, claim["value"], intent=intent)
        if m is not None:
            raise ValueError(_message_denylist(m))
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            cur = self.current(key)
            if cur is not None and cur["value"] == claim["value"] and cur["unit"] == claim["unit"]:
                c.execute("ROLLBACK")
                return cur["version"]
            derived_from = {key: claimed_version}
            meta = dict(claim.get("meta") or {})
            meta.update({"tipo": "promocion", "promovido_por": author,
                         "promovido_desde": claimed_version, "evidence": evidence})
            version = c.execute("SELECT COALESCE(MAX(version),0)+1 FROM facts").fetchone()[0]
            self._invalidate_descendants(key, cause_key=key, cause_version=version)
            c.execute("UPDATE facts SET authority=0 WHERE key=? AND authority=1", (key,))
            c.execute(
                "INSERT INTO facts(version,key,value,unit,verified,authority,stale,fuente,meta,derived_from) "
                "VALUES(?,?,?,?,1,1,0,?,?,?)",
                (version, key, _enc(claim["value"]), claim["unit"], "promocion:humano",
                 _enc(meta), _enc(derived_from)))
            c.execute("INSERT INTO lineage(child_version,dep_key,dep_version) VALUES(?,?,?)",
                      (version, key, claimed_version))
            self._log(version, key, claim["value"], claim["unit"], True, "promocion:humano",
                      derived_from=derived_from, authority=1, meta=meta, session_id=session_id)
            c.execute("COMMIT")
            self._anchor()
            return version
        except Exception:
            c.execute("ROLLBACK")
            raise

    @_accept_legacy_user_keyword
    def ratify_spec(self, theorem, state, note="", language="es", hash_lean="",
                    author="humano", session_id=None, firma="", pub_hex="", esquema=""):
        """Human ratification of a Lean theorem's NL<->formal intent (skill explicar_lean).

        Writes a CANONICAL fact `spec_ratificacion:<teorema>` = {estado, nota, idioma, hash_lean}
        with source 'ratificacion:humano', verified=1, authority=1. Unlike promote_claim there is NO
        claim prerequisite: the human is the sole authority on INTENT, so the attestation is born
        canonical. The dedicated source distinguishes a real ratification from a promoted claim.
        Re-ratifying the same theorem writes a new version (the old loses authority via the
        partial unique index + the UPDATE below), preserving history in the hash chain.

        `estado` in {'ratificado','ambiguo','rechazado'}. `hash_lean` binds the decision to the
        exact audited spec (sha256 of spec/lean/HCMA.lean). The value is the human-readable
        payload; meta carries the typed fields (estado/idioma/hash_lean) for querying, plus the
        signature envelope (`firma`/`pub_hex`/`esquema` + `ratificado_por`) so the committed
        snapshot (ratification_coverage --export/--check-snapshot) can RE-VERIFY the signature
        (2B). `firma`/`pub_hex`/`esquema` are empty for legacy ratifications (pre-snapshot).
        """
        if not isinstance(theorem, str) or not re.fullmatch(r"[A-Za-z0-9_']+", theorem):
            raise ValueError("ratify_spec: teorema must match [A-Za-z0-9_']+")
        if state not in ("ratificado", "ambiguo", "rechazado"):
            raise ValueError("ratify_spec: estado must be 'ratificado' | 'ambiguo' | 'rechazado'")
        if not isinstance(note, str):
            note = str(note)
        if not isinstance(language, str) or not language:
            language = "es"
        if hash_lean and (not isinstance(hash_lean, str)
                          or not re.fullmatch(r"[0-9a-fA-F]{64}", hash_lean)):
            raise ValueError("ratify_spec: hash_lean must be a 64-char hex sha256")
        value = {"estado": state, "nota": note, "idioma": language, "hash_lean": hash_lean}
        key = "spec_ratificacion:" + theorem
        meta = {"tipo": "spec_ratificacion", "estado": state, "idioma": language,
                "hash_lean": hash_lean, "ratificado_por": author,
                "firma": firma, "pub_hex": pub_hex, "esquema": esquema}
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            version = c.execute("SELECT COALESCE(MAX(version),0)+1 FROM facts").fetchone()[0]
            self._invalidate_descendants(key, cause_key=key, cause_version=version)
            c.execute("UPDATE facts SET authority=0 WHERE key=? AND authority=1", (key,))
            c.execute(
                "INSERT INTO facts(version,key,value,unit,verified,authority,stale,fuente,meta,derived_from) "
                "VALUES(?,?,?,?,1,1,0,?,?,'{}')",
                (version, key, _enc(value), "", "ratificacion:humano", _enc(meta)))
            self._log(version, key, value, "", True, "ratificacion:humano",
                      derived_from={}, authority=1, meta=meta, session_id=session_id)
            c.execute("COMMIT")
            self._anchor()
            return version
        except Exception:
            c.execute("ROLLBACK")
            raise

    def retract(self, key, reason, author="migracion:alias_v2", session_id=None):
        """Retract a current fact during migration by marking it stale and non-authoritative,
        and log op=retirar in the hash chain. This is namespace migration to an alias, not legal
        deletion or a denylist entry. Return the number of rows retracted.

        Lineage: retracting a key invalidates its transitive descendants (same as a verified
        write/promote_claim). Otherwise a derived fact would stay authority=1 with a retracted
        input, and the recall gate could answer from stale lineage — the exact failure the
        lineage exists to prevent (H7)."""
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            # Invalidar descendientes ANTES de stalear la key: el CTE parte de sus versiones
            # verified/stale=0; si se stalean primero, no encuentra el origen.
            self._invalidate_descendants(key, cause_key=key)
            n = c.execute(
                "UPDATE facts SET stale=1, authority=0 WHERE key=? AND stale=0", (key,)).rowcount
            prev = c.execute("SELECT v FROM hcma_meta WHERE k='last_log_hash'").fetchone()
            prev_h = prev[0] if prev else ""
            canon = json.dumps({"op": "retirar", "key": key, "motivo": reason,
                                "autor": author, "session_id": session_id},
                               sort_keys=True, ensure_ascii=False)
            h = hashlib.sha256((prev_h + "|" + canon).encode()).hexdigest()
            c.execute("INSERT INTO facts_log(ts,op,key,version,payload,hash) VALUES(?,?,?,?,?,?)",
                      (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "retirar", key, -1, canon, h))
            c.execute("INSERT INTO hcma_meta(k,v) VALUES('last_log_hash',?) "
                      "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (h,))
            c.execute("COMMIT")
            self._anchor()
            return n
        except Exception:
            c.execute("ROLLBACK")
            raise

    @_accept_legacy_user_keyword
    def mark_stale_source(self, source, exact=False, session_id=None):
        """Revocation cascade (Fable M3): mark stale=1 all CURRENT rows whose `fuente` starts with
        `fuente` (or is exact if exact=True). Used by revocar_server/tool of MCP to remove from
        retrieval everything ingested from a revoked channel. Kept in audit, not deleted.

        Devuelve el nº de filas retiradas."""
        c = self.conn
        esc = source.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        c.execute("BEGIN IMMEDIATE")
        try:
            # (fix) authority=0 junto con stale=1: una fila canónica (authority=1) con stale=1
            # violaría el CHECK (authority=0 OR (verified=1 AND stale=0)) => IntegrityError.
            # Igual que retract()/delete().
            if exact:
                n = c.execute("UPDATE facts SET stale=1, authority=0 WHERE fuente=? AND stale=0",
                              (source,)).rowcount
            else:
                n = c.execute("UPDATE facts SET stale=1, authority=0 WHERE fuente LIKE ? ESCAPE '\\' AND stale=0",
                              (esc + "%",)).rowcount
            c.execute("COMMIT")
            self._anchor()
            return n
        except Exception:
            c.execute("ROLLBACK")
            raise

    def migrate_chat_verified_to_claimed(self, session_id="migracion_a2"):
        """Migración A2: degrada hechos que el chat VIEJO escribió como verified a claimed.

        Select current verified user facts with non-empty meta.usuario, create an unverified
        'chat:usuario' row with meta.migrado_de=<version>, mark the old row stale and log
        op=degradar_chat. The migration is idempotent, returns the number downgraded and keeps
        the original hash-chain rows as evidence."""
        c = self.conn
        rows = c.execute(
            "SELECT version, key, value, unit, meta FROM facts "
            "WHERE fuente='usuario' AND verified=1 AND authority=1 AND stale=0 "
            "AND json_extract(meta,'$.usuario') IS NOT NULL "
            "AND json_extract(meta,'$.usuario') != ''"
        ).fetchall()
        n = 0
        for r in rows:
            key = r["key"]
            value = _dec(r["value"])
            unit = r["unit"]
            meta_old = _dec(r["meta"]) or {}
            c.execute("BEGIN IMMEDIATE")
            try:
                cur = self.current(key)
                # Migrate only if this row is still current, preventing duplicate migration.
                if cur is None or cur["version"] != r["version"]:
                    c.execute("ROLLBACK")
                    continue
                version = c.execute("SELECT COALESCE(MAX(version),0)+1 FROM facts").fetchone()[0]
                meta_new = {"usuario": meta_old.get("usuario") or "",
                            "tipo": "claimed", "migrado_de": r["version"]}
                c.execute(
                    "INSERT INTO facts(version,key,value,unit,verified,authority,stale,fuente,meta,derived_from) "
                    "VALUES(?,?,?,?,0,0,0,'chat:usuario',?,?)",
                    (version, key, _enc(value), unit, _enc(meta_new), _enc({})))
                c.execute("UPDATE facts SET stale=1, authority=0 WHERE version=?", (r["version"],))
                self._append_log("degradar_chat", key, r["version"], {
                    "pv": PAYLOAD_VER, "op": "degradar_chat",
                    "old_version": r["version"], "new_version": version,
                    "motivo": "migracion A2: el chat no auto-verifica",
                })
                c.execute("COMMIT")
                self._anchor()
                n += 1
            except Exception:
                c.execute("ROLLBACK")
                raise
        return n

    def write_cas(self, key, value, expected_version, unit="", source="base", verified=False,
                  meta=None, derived_from=None, session_id=None):
        """Write a new version only if the latest version of key equals expected_version.
        Return the new version, or None if another writer advanced it. This version CAS turns
        single-writer atomicity from a convention into a mechanism for task transitions."""
        derived_from = derived_from or {}
        meta = meta or {}
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            cur_max_key = c.execute("SELECT COALESCE(MAX(version),0) FROM facts WHERE key=?",
                                    (key,)).fetchone()[0]
            if cur_max_key != expected_version:
                c.execute("ROLLBACK")
                return None
            # The new version number is global (facts.version is globally UNIQUE), as in write().
            version = c.execute("SELECT COALESCE(MAX(version),0)+1 FROM facts").fetchone()[0]
            if verified:
                self._invalidate_descendants(key, cause_key=key, cause_version=version)
                c.execute("UPDATE facts SET authority=0 WHERE key=? AND authority=1", (key,))
            c.execute(
                "INSERT INTO facts(version,key,value,unit,verified,authority,stale,fuente,meta,derived_from) "
                "VALUES(?,?,?,?,?,?,0,?,?,?)",
                (version, key, _enc(value), unit, int(verified), int(verified), source,
                 _enc(meta), _enc(derived_from)))
            for dk, dv in derived_from.items():
                c.execute("INSERT INTO lineage(child_version,dep_key,dep_version) VALUES(?,?,?)",
                          (version, dk, dv))
            self._log(version, key, value, unit, verified, source,
                      derived_from=derived_from, authority=int(verified), meta=meta,
                      session_id=session_id)
            c.execute("COMMIT")
            return version
        except Exception:
            c.execute("ROLLBACK")
            raise

    def log_op(self, op, key="", payload=None, session_id=None):
        """Append an operation, including rejected attempts, to facts_log with a chained hash.
        This makes failed claims and cycle rejections visible in the journal even when they do
        not write a fact. Return the globally incremented sequence number."""
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            prev = c.execute("SELECT v FROM hcma_meta WHERE k='last_log_hash'").fetchone()
            prev_h = prev[0] if prev else ""
            canon = json.dumps({"op": op, "session_id": session_id, "key": key,
                                "payload": payload or {}}, sort_keys=True, ensure_ascii=False)
            h = hashlib.sha256((prev_h + "|" + canon).encode()).hexdigest()
            c.execute("INSERT INTO facts_log(ts,op,key,version,payload,hash) VALUES(?,?,?,?,?,?)",
                      (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), op, key, -1, canon, h))
            c.execute("INSERT INTO hcma_meta(k,v) VALUES('last_log_hash',?) "
                      "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (h,))
            c.execute("COMMIT")
            return c.execute("SELECT last_insert_rowid()").fetchone()[0]
        except Exception:
            c.execute("ROLLBACK")
            raise

    def current(self, key):
        row = self.conn.execute(
            "SELECT * FROM facts WHERE key=? AND authority=1 LIMIT 1", (key,)).fetchone()
        return self._fact(row) if row else None

    @_accept_legacy_user_keyword
    def _alias_row(self, surface, prefix=""):
        """Lookup de una arista alias por surface exacta: (target, tier) o None.
        `prefijo` = '' (alias público) o 'u:<dueño>:' (alias privado del dueño)."""
        key = prefix + "alias:" + surface
        f = self.current(key)
        if f is not None:
            return (f["value"], "verified")
        row = self.conn.execute(
            "SELECT value FROM facts WHERE key=? AND verified=0 AND authority=0 AND stale=0 "
            "ORDER BY version DESC LIMIT 1", (key,)).fetchone()
        if row is not None:
            return (_dec(row["value"]), "claimed")
        return None

    @_accept_legacy_user_keyword
    def alias_target(self, surface, user=None):
        """Alcance: primero el alias PRIVADO del usuario (`u:<dueño>:alias:<s>`), luego el público.
        Un alias privado de otro usuario nunca se consulta."""
        if user is not None and str(user).strip():
            pref = private_key_prefix(user)
            r = self._public_or_legacy_alias(surface, pref)
            if r is not None:
                return r
        return self._public_or_legacy_alias(surface, "")

    @_accept_legacy_user_keyword
    def private_alias(self, surface, user):
        """Alias PRIVADO SOLO del `usuario` (sin el fallback público). Para el guard de escritura
        privada: un alias PÚBLICO de otro usuario no debe bloquear un write privado (son entidades
        distintas)."""
        if user is None or not str(user).strip():
            return None
        return self._public_or_legacy_alias(surface, private_key_prefix(user))

    # Historical method name.
    alias_privado = private_alias
    legacy_alias_privado = alias_privado

    @_accept_legacy_user_keyword
    def _public_or_legacy_alias(self, surface, prefix):
        """Devuelve (target, tier) para una surface de alias tipada, o None (P0-B).

        La arista alias es un hecho `alias:<surface>` cuyo value es la ENTIDAD canónica. tier
        ∈ {'verified','claimed'} según el estado de la arista. Un salto de alias, no recursivo.
        P1 multi-idioma: intenta la surface nueva (Unicode) y luego la LEGACY (sin acentos/ASCII)
        para no romper aliases persistidos antes del fix."""
        r = self._alias_row(surface, prefix)
        if r is not None:
            return r
        legacy = _norm_slug_legacy(surface)
        if legacy and legacy != surface:
            return self._alias_row(legacy, prefix)
        return None

    @_accept_legacy_user_keyword
    def create_alias(self, surface, target, source="extractor", verified=False,
                    session_id=None, private_user=None, meta_extra=None):
        """Escribe una arista alias tipada `alias:<surface>` -> target (P0-B).

        Se usa en la INGESTA (el extractor propone surface/target) y en el backfill. La surface
        se normaliza (minúsculas, sin acentos, slug); el target es una entidad existente. Un
        target que es otra alias se aplana (no se escribe alias->alias).

        La DETECCIÓN de la relación de alias NO se hace acá (sería dependiente de idioma): la
        propone el LLM en escritura (agnóstico de idioma) y queda claimed hasta confirmación."""
        surface = _norm_slug(surface)
        if not surface or not target or not _is_valid_entity(target):
            return None
        existing = self.alias_target(target, usuario=private_user)
        while existing is not None:
            target = existing[0]
            existing = self.alias_target(target, usuario=private_user)
        key = "alias:" + surface
        if private_user is not None:
            # PRIVATE alias: inherits the owner's scope (does not reveal nor resolve other entities)
            key = private_key(private_user, key)
        meta = {"tipo": "alias", "target": target}
        meta.update(meta_extra or {})
        return self.write(key, target, source=source,
                         verified=verified, meta=meta,
                         session_id=session_id)

    def create_property(self, surface, property_name, source="extractor", verified=False,
                   session_id=None):
        """Write a multi-target `prop:<surface>` -> property edge for the language-independent
        second alias hop. A surface may point to several properties. Used during ingestion and
        identity backfill; language remains in data, not a hardcoded synonym dictionary."""
        surface = _norm_slug(surface)
        if not surface or not property_name:
            return None
        return self.write("prop:" + surface, property_name, source=source, verified=verified,
                         meta={"tipo": "prop"}, session_id=session_id)

    def prop_targets(self, surface):
        """Return the non-stale target properties of `prop:<surface>`, supporting multiple targets."""
        out = []
        for r in self.conn.execute(
                "SELECT value FROM facts WHERE key=? AND stale=0", ("prop:" + surface,)).fetchall():
            try:
                out.append(_dec(r["value"]))
            except Exception:
                pass
        return out

    @_accept_legacy_user_keyword
    def entity_properties(self, entity):
        """Return the property suffixes after `<entity>:` for current facts."""
        out = set()
        pref = entity + ":"
        for r in self.conn.execute(
                "SELECT key FROM facts WHERE substr(key,1,?)=? AND authority=1 AND stale=0",
                (len(pref), pref)).fetchall():
            out.add(r["key"][len(pref):])
        return out

    @_accept_legacy_user_keyword
    def entity_facts(self, entity, user=None):
        """Devuelve TODOS los hechos vigentes (verified, authority=1, stale=0) de una ENTIDAD
        `<entidad>:*`, ordenados por key. Cada hecho lleva `prop` (sufijo tras '<entidad>:') para
        poder ordenar por hit literal sin hardcodear idioma.

        Se usa en el salto 2 de alias (bloque de mundo cerrado, dictamen
        fable_propiedad_llm_fable.md): la PROPIEDAD es semántica y la selecciona el LLM, pero la
        evidencia inyectada es determinista (conjunto + orden)."""
        if not _is_valid_entity(entity):
            return []
        out = []
        # Alcance: la entidad pública `<entidad>:*` + la privada PROPIA `u:<dueño>:<entidad>:*`.
        # Nunca la privada de otro (el prefijo exacto se compara con substr, no con LIKE).
        prefs = [entity + ":"]
        if user is not None and str(user).strip():
            prefs.append(private_key_prefix(user) + entity + ":")
        for pref in prefs:
            for r in self.conn.execute(
                    "SELECT * FROM facts WHERE substr(key,1,?) = ? AND authority=1 AND stale=0 "
                    "ORDER BY key", (len(pref), pref)).fetchall():
                f = self._fact(r)
                f["prop"] = f["key"][len(pref):]
                out.append(f)
        out.sort(key=lambda f: strip_private_prefix(f["key"]))
        return out

    def get_version(self, key, version):
        """Pure read of a fact by exact version, without filtering verified or authority. Return
        the full fact with flags, or None. The runtime uses a version pinned by a verified
        certificate to read unverified skill implementations; there is deliberately no latest
        unverified shortcut. Internal runtime/dashboard API: do not expose to an LLM as a tool."""
        row = self.conn.execute(
            "SELECT * FROM facts WHERE key=? AND version=?", (key, version)).fetchone()
        return self._fact(row) if row else None

    def keys(self, prefix):
        """Pure read: list current authoritative keys with a prefix. This enables the runtime and
        dashboard to discover facts without knowing exact keys in advance. It excludes unverified
        candidates; internal code can inspect an exact version pinned by a verified fact through
        get_version. Internal API: do not expose to an LLM as a tool."""
        rows = self.conn.execute(
            "SELECT key FROM facts WHERE key LIKE ? ESCAPE '\\' AND authority=1 "
            "GROUP BY key ORDER BY key",
            (prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%",)
        ).fetchall()
        return [r["key"] for r in rows]

    def raw_keys(self, prefix):
        """Pure internal-audit read: list all keys with a prefix without filtering authority
        or verification. Governance needs this to list unverified proposals. Do not expose it to
        an LLM as a tool, since that would leak untrusted candidates."""
        rows = self.conn.execute(
            "SELECT DISTINCT key FROM facts WHERE key LIKE ? ESCAPE '\\' ORDER BY key",
            (prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%",)
        ).fetchall()
        return [r["key"] for r in rows]

    def current_raw(self, key):
        """Pure internal-audit read of the latest key version without filtering authority,
        verification or stale state. Used for governed internal records such as evidence and
        nonces. Do not expose it to an LLM as a tool."""
        row = self.conn.execute(
            "SELECT * FROM facts WHERE key=? ORDER BY version DESC LIMIT 1", (key,)).fetchone()
        return self._fact(row) if row else None

    def candidates(self, key):
        cur = self.current(key)
        cv = cur["version"] if cur else -1
        rows = self.conn.execute(
            "SELECT * FROM facts WHERE key=? AND version>? AND (verified=0 OR stale=1) "
            "ORDER BY version", (key, cv)).fetchall()
        return [self._fact(r) for r in rows]

    def state(self):
        rows = self.conn.execute("SELECT * FROM facts WHERE authority=1").fetchall()
        return {r["key"]: {"value": _dec(r["value"]), "unit": r["unit"], "fuente": r["fuente"]}
                for r in rows}

    def all_verified(self, keys):
        keys = list(keys)
        if not keys:
            return False
        q = ",".join("?" for _ in keys)
        n = self.conn.execute(
            f"SELECT COUNT(*) FROM facts WHERE authority=1 AND key IN ({q})", keys).fetchone()[0]
        return n == len(set(keys))

    def pending_unverified(self):
        """(perf) set-based: antes era `SELECT * FROM facts` + un `current(k)` por key (N+1).
        Ahora la versión autoritativa por key sale de UNA query agrupada y los candidatos de UNA
        query. Misma semántica: hechos unverified/stale más nuevos que la versión autoritativa
        (o todos si no hay autoritativa)."""
        cur = {r["key"]: r["v"] for r in self.conn.execute(
            "SELECT key, MAX(version) AS v FROM facts WHERE authority=1 GROUP BY key").fetchall()}
        out = {}
        for r in self.conn.execute(
                "SELECT * FROM facts WHERE verified=0 OR stale=1").fetchall():
            f = self._fact(r)
            cv = cur.get(f["key"])
            if cv is None or f["version"] > cv:
                out.setdefault(f["key"], []).append(f)
        return out

    def pending_unverified_count(self):
        """(perf #185) COUNT de claves con hechos pendientes de revisión, en SQL puro.

        Misma semántica que `len(pending_unverified())` (claves con algún hecho unverified/stale
        más nuevo que la versión autoritativa, o sin autoritativa), pero SIN `SELECT *` ni
        `json.loads` por fila: `ux_auth` garantiza a lo sumo UNA fila `authority=1` por key, así que
        el LEFT JOIN no infla el conteo. Independiente del esquema de contadores (funciona en DBs
        viejas, durante la ventana de migración)."""
        row = self.conn.execute(
            "SELECT COUNT(DISTINCT f.key) FROM facts f "
            "LEFT JOIN facts a ON a.key = f.key AND a.authority = 1 "
            "WHERE (f.verified = 0 OR f.stale = 1) "
            "  AND (a.version IS NULL OR f.version > a.version)").fetchone()
        return row[0] if row else 0

    def delete(self, key, author=None, reason=None, category="otro"):
        """Audited governed deletion: remove key from canonical state and the index, and append
        immutable author and reason to the hash chain. Write a human-sourced `revocado:<key>`
        tombstone containing the keyed content hash (HMAC, ver `_value_hash`); reject future
        equal writes with the hash and reason. History is retained as tamper-evident forensic
        evidence."""
        if category not in CATEGORIES_REVOCATION:
            category = "otro"
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            # Capture the current value before invalidation to store its HMAC in the tombstone.
            # For a claimed source such as an ingested PDF, use its latest version.
            cur = self.current(key)
            value_for_hash = cur["value"] if cur is not None else None
            if value_for_hash is None:
                r = c.execute("SELECT value FROM facts WHERE key=? AND stale=0 ORDER BY version DESC LIMIT 1",
                              (key,)).fetchone()
                value_for_hash = _dec(r["value"]) if r is not None else None
            value_hash = _value_hash(value_for_hash) if value_for_hash is not None else None
            # BORRADO POR HERENCIA: invalidar TODA la clausura transitiva (verified Y claimed),
            # incluyendo hechos de OTROS usuarios derivados del origen. Solo toca ese árbol.
            desc = self._transitive_descendants(key)
            affected = [d["version"] for d in desc if not d["stale"]]
            if affected:
                ph = ",".join("?" * len(affected))
                c.execute(f"UPDATE facts SET stale=1, authority=0 WHERE version IN ({ph})", affected)
                self._append_log("stale", key, -1, {"pv": PAYLOAD_VER, "op": "stale",
                                                     "cause_key": key, "affected": affected})
            c.execute("UPDATE facts SET stale=1, authority=0 WHERE key=? AND stale=0", (key,))
            prev = c.execute("SELECT v FROM hcma_meta WHERE k='last_log_hash'").fetchone()
            prev_h = prev[0] if prev else ""
            canon = json.dumps({"op": "delete", "key": key, "autor": author, "motivo": reason,
                                "categoria": category},
                               sort_keys=True, ensure_ascii=False)
            h = hashlib.sha256((prev_h + "|" + canon).encode()).hexdigest()
            c.execute("INSERT INTO facts_log(ts,op,key,version,payload,hash) VALUES(?,?,?,?,?,?)",
                      (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "delete", key, -1, canon, h))
            c.execute("INSERT INTO hcma_meta(k,v) VALUES('last_log_hash',?) "
                      "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (h,))
            # Add a denylist tombstone for each key in the tree, blocking rewrites by key and
            # equal/similar value while citing the revoked hash and source.
            afectados = {}
            for d in desc:
                # (fix) el key ORIGINAL se maneja abajo con su valor canónico ACTUAL (value_for_hash);
                # el loop solo completa claves DISTINTAS del key. Antes `desc` incluía las versiones
                # del propio key (supersede/conflict con derived_from) y el PRIMER descendiente pisaba
                # el hash canónico con el de la versión más vieja => el denylist bloqueaba el valor
                # equivocado y dejaba pasar el valor realmente borrado.
                if d["key"] == key:
                    continue
                if d["key"] in afectados:
                    continue
                f = self.get_version(d["key"], d["version"])
                val = f["value"] if f is not None else None
                if val is None:
                    continue
                afectados[d["key"]] = {"value_hash": _value_hash(val)}
            if key not in afectados and value_for_hash is not None:
                afectados[key] = {"value_hash": value_hash}
            for k, a in sorted(afectados.items()):
                value_rev = {"key": k, "autor": author, "motivo": reason, "categoria": category,
                             "value_hash": a["value_hash"],
                             "origen": key,
                             "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
                version = c.execute("SELECT COALESCE(MAX(version),0)+1 FROM facts").fetchone()[0]
                tk = _tombstone_key(k)
                c.execute("UPDATE facts SET authority=0 WHERE key=? AND authority=1", (tk,))
                c.execute("INSERT INTO facts(version,key,value,unit,verified,authority,stale,fuente,meta,derived_from) "
                          "VALUES(?,?,?,?,1,1,0,'usuario',?,?)",
                          (version, tk, _enc(value_rev), "",
                           _enc({"tipo": "revocacion"}), _enc({})))
                self._log(version, tk, value_rev, "", True, "usuario",
                          meta={"tipo": "revocacion"}, session_id=author)
            c.execute("COMMIT")
            self._revocaciones_cache = None  # se crearon tombstones nuevos
            self._anchor()
            # (hallazgo auditoría) derecho al olvido: borrar un artefacto retira también sus bytes
            # en disco (ARTIFACT_DIR/<hash>), no solo el registro/tombstone. Importación perezosa para
            # no acoplar sqlite_memory al módulo leaf artifact.py.
            if key.startswith("artefacto:"):
                from . import artifact as ART
                ART.remove_artifact_file(key[len("artefacto:"):])
            return True
        except Exception:
            c.execute("ROLLBACK")
            raise

    def purge_user(self, owner, delete_public=False, author=None,
                   reason="cuenta eliminada", category="pii"):
        """Borra todos los datos de un usuario al eliminar su cuenta (derecho al olvido).

        - PRIVADOS `u:<dueño>:*`: SIEMPRE se borran (no son consultables por otros usuarios).
        - PÚBLICOS con autoría `meta.usuario == owner`: SOLO si `delete_public=True` (elección del
          usuario: sus públicos pudieron ser reutilizados/derivados por otros).

        La autoría pública es la que registra el chat (`meta.usuario`, claims y respuestas); otros
        públicos (documentos/cálculo) no llevan `meta.usuario` y quedan fuera de este purgado. Cada
        key se borra con `delete()` (borrado por herencia: cascada a descendientes derivados).
        Devuelve las keys borradas. Best-effort: si una key ya fue invalidada por la cascada de
        otra, se saltea (no se re-escribe tombstone)."""
        if not isinstance(owner, str) or not owner.strip():
            raise ValueError("owner is required")
        owner_id = canonical_owner_id(owner)
        c = self.conn
        # cualquier versión NO-stale (verified O claimed) del dueño: un claim privado también es
        # dato del usuario y debe irse con la cuenta.
        priv = [r["key"] for r in c.execute(
            "SELECT DISTINCT key FROM facts WHERE key LIKE ? AND stale=0",
            ("u:" + owner_id + ":%",)).fetchall()]
        # (fix) no purgar claves INTERNAS del dueño (tombstone `revocado:` / memo `intento:`):
        # delete() sobre ellas crearía un tombstone anidado (`u:<dueño>:revocado:revocado:...`).
        priv = [k for k in priv if not _is_internal_key(k)]
        pub = []
        if delete_public:
            pub = [r["key"] for r in c.execute(
                "SELECT DISTINCT key FROM facts "
                "WHERE key NOT LIKE 'u:%' AND stale=0 "
                "AND json_extract(meta, '$.usuario') = ?", (owner,)).fetchall()]
        keys = sorted(set(priv) | set(pub))
        borradas = []
        for k in keys:
            current = c.execute(
                "SELECT 1 FROM facts WHERE key=? AND stale=0 LIMIT 1", (k,)).fetchone()
            if current is None:
                continue  # ya invalidada por la cascada de otra key
            self.delete(k, author=author or owner, reason=reason, category=category)
            borradas.append(k)
        return borradas

    def restore(self, key, author=None, reason=None):
        """Human action: mark the `revocado:<key>` denylist entry stale so the key may be
        learned again. The restore operation is immutably audited."""
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            c.execute("UPDATE facts SET stale=1, authority=0 WHERE key=? AND authority=1",
                      (_tombstone_key(key),))
            prev = c.execute("SELECT v FROM hcma_meta WHERE k='last_log_hash'").fetchone()
            prev_h = prev[0] if prev else ""
            canon = json.dumps({"op": "restore", "key": key, "autor": author, "motivo": reason},
                               sort_keys=True, ensure_ascii=False)
            h = hashlib.sha256((prev_h + "|" + canon).encode()).hexdigest()
            c.execute("INSERT INTO facts_log(ts,op,key,version,payload,hash) VALUES(?,?,?,?,?,?)",
                      (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "restore", key, -1, canon, h))
            c.execute("INSERT INTO hcma_meta(k,v) VALUES('last_log_hash',?) "
                      "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (h,))
            c.execute("COMMIT")
            self._revocaciones_cache = None  # se stalo un tombstone
            return True
        except Exception:
            c.execute("ROLLBACK")
            raise

    def is_revoked(self, key):
        """DERIVADO: ¿la key está en la denylist de revocación (en su mismo alcance)?"""
        return self.current(_tombstone_key(key)) is not None

    def _active_revocations(self):
        """List CURRENT tombstones (authority=1), public AND private, with their value decoded,
        the original key and the owner (None = public).

        (perf) cacheado: _denylist_match lo llama en CADA write; el scan + decode de todos los
        tombstones era O(R) por write. Se invalida solo en delete()/restore() (los únicos puntos
        que crean o stalan tombstones)."""
        if self._revocaciones_cache is not None:
            return self._revocaciones_cache
        rows = self.conn.execute(
            "SELECT key, value FROM facts WHERE "
            "(key LIKE 'revocado:%' OR key LIKE 'u:%:revocado:%') AND authority=1").fetchall()
        out = []
        for r in rows:
            out.append({"key": _key_from_tombstone(r["key"]),
                        "value": _dec(r["value"]),
                        "dueno": owner_from_key(r["key"])})
        self._revocaciones_cache = out
        return out

    def memoized_intent(self, key):
        """Intención memoizada para `key` ('supersede'|'relearn'), o None si no hay memo o si la
        key es 'mixta' (historial contradictorio → no auto-aplicar, preguntar)."""
        cur = self.current(_intent_key(key))
        if cur is None:
            return None
        val = cur.get("value") or {}
        if val.get("mixto"):
            return None
        return val.get("intento")

    def record_intent(self, key, intent, author=None):
        """Memoiza la intención declarada (`intent`) para `key` como hecho gobernado `intento:<key>`.
        Si contradice una intención previa, marca la key como 'mixta' (deja de auto-aplicarse). Solo
        'relearn' se auto-aplica en el denylist (conservador). Escritura directa (no vía write, para
        no reentrar en el denylist ni en este memo)."""
        if intent not in ("supersede", "relearn"):
            return
        ik = _intent_key(key)
        cur = self.current(ik)
        prev = (cur.get("value") or {}).get("intento") if cur else None
        mixto = bool(prev and prev != intent)
        val = {"intento": intent, "mixto": mixto, "autor": author,
               "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            version = c.execute("SELECT COALESCE(MAX(version),0)+1 FROM facts").fetchone()[0]
            c.execute("UPDATE facts SET authority=0 WHERE key=? AND authority=1", (ik,))
            c.execute("INSERT INTO facts(version,key,value,unit,verified,authority,stale,fuente,meta,derived_from) "
                      "VALUES(?,?,?,?,1,1,0,'usuario',?,?)",
                      (version, ik, _enc(val), "", _enc({"tipo": "intento"}), _enc({})))
            self._log(version, ik, val, "", True, "usuario",
                      meta={"tipo": "intento"}, session_id=author)
            c.execute("COMMIT")
        except Exception:
            c.execute("ROLLBACK")
            raise

    def needs_clarification(self, key, value):
        """True si el write a una key revocada es ambiguo (value distinto al revocado, sin intent
        ni memo): el humano debe declarar 'supersede' (valor nuevo) o 'relearn' (mismo contenido).
        Es la señal que la FACHADA usa para 'repreguntar'; el store sigue deny-by-(key,value)."""
        if _is_tombstone_key(key) or key.startswith("revocacion_pendiente:"):
            return False
        t = self.current(_tombstone_key(key))
        if t is None:
            return False
        v = t.get("value") or {}
        if self.memoized_intent(key) is not None:
            return False  # memo auto-aplica
        if v.get("value_hash") and v["value_hash"] == _value_hash(value):
            return False  # mismo value: bloqueo determinista, no ambiguo
        return True

    def _denylist_match(self, key, value, intent=None):
        """Devuelve None si el write es aceptable, o un dict de rechazo si re-aprende la MISMA key
        revocada. `intent` declara la intención del write: 'supersede' (valor nuevo, permitido) o
        'relearn' (mismo contenido re-dicho, rechazado). Sin intent, la regla es deny-by-(key,value):
        bloquea solo si el valor coincide EXACTO con el revocado (spec Lean `denied`).

        Alcance (dictamen Fable #3/#4): el tombstone vive bajo el MISMO dueño; NO hay comparación
        cross-key (una revocación de A no bloquea la escritura de B, ni siquiera con el mismo value)."""
        if _is_tombstone_key(key) or key.startswith("revocacion_pendiente:"):
            return None
        t = self.current(_tombstone_key(key))
        if t is None:
            # sin tombstone de la MISMA key: no hay denylist (sin comparación cross-key)
            return None
        v = t.get("value") or {}
        if intent == "supersede":
            return None  # actualización legítima declarada (nunca se bloquea)
        if intent == "relearn":
            return {"tipo": "relearn", "hash": v.get("value_hash"), "motivo": v.get("motivo"),
                    "categoria": v.get("categoria"), "key": key}
        # sin intent explícito: consultar el memo por key.
        memo = self.memoized_intent(key)
        if memo == "supersede":
            return None  # memo: esta key se actualiza
        if memo == "relearn":
            return {"tipo": "relearn", "hash": v.get("value_hash"), "motivo": v.get("motivo"),
                    "categoria": v.get("categoria"), "key": key}
        # deny-by-(key,value): mismo valor → bloquear.
        if v.get("value_hash") and v["value_hash"] == _value_hash(value):
            return {"tipo": "valor", "hash": v["value_hash"], "motivo": v.get("motivo"),
                    "categoria": v.get("categoria"), "key": key}
        # value distinto, sin intent ni memo: permitido (deny-by-(key,value), spec Lean `denied`).
        return None

    # ── Multisignature deletion (validator quorum) ───────────────────────────
    # A human proposes deletion with a reason and quorum; N distinct validators vote, excluding
    # the proposer. On quorum, delete() creates a tombstone and denylist entry. Every proposal,
    # vote, execution and quorum change is recorded in the append-only hash chain.

    def revocation_quorum(self):
        """Return the number of distinct validators required to execute deletion (at least one)."""
        row = self.conn.execute("SELECT v FROM hcma_meta WHERE k IN ('quorum_revocacion', 'revocation_quorum') ORDER BY CAST(v AS INTEGER) DESC LIMIT 1").fetchone()
        if row is None:
            return QUORUM_REVOCATION_DEFAULT
        try:
            return max(1, int(row[0]))
        except (ValueError, TypeError):
            return QUORUM_REVOCATION_DEFAULT

    def set_revocation_quorum(self, n, author=None):
        """Bootstrap the initial quorum (at least one) only if not already set.
        Subsequent changes use propose_quorum_change and vote_quorum_change under current quorum."""
        if isinstance(n, bool) or not isinstance(n, int) or n < 1:
            raise ValueError("quorum_revocacion must be an integer >= 1")
        # Check before opening the transaction to avoid a double rollback if already set.
        if self.conn.execute("SELECT 1 FROM hcma_meta WHERE k IN ('quorum_revocacion', 'revocation_quorum')").fetchone():
            raise ValueError("quorum is already set; use propose_quorum_change to change it")
        # (issue #2 auditoría) un quórum mayor que el número de validadores registrados es
        # inalcanzable y dejaría hechos imborrables. Fail-closed.
        n_val = len(self.registered_public_keys())
        if n_val > 0 and n > n_val:
            raise ValueError(f"quorum {n} exceeds the {n_val} registered validator(s)")
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            self._append_log("set_revocation_quorum", "", -1, {
                "pv": PAYLOAD_VER, "op": "set_revocation_quorum",
                "autor": author, "quorum": n,
            })
            c.execute("INSERT INTO hcma_meta(k,v) VALUES('quorum_revocacion',?) "
                      "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (str(n),))
            c.execute("UPDATE hcma_meta SET v=? WHERE k='revocation_quorum'", (str(n),))
            c.execute("COMMIT")
        except Exception:
            c.execute("ROLLBACK")
            raise
        return n

    # ── Validator public-key registry (P0 A5, real multisignature) ────────────
    # A validator's identity is their active-scheme public key; votes require the corresponding private
    # signature. The governed registry is bootstrapped by an admin and stored in the anchored hash
    # chain. Key rotation creates an audited new version; rotation quorum is a follow-up.
    def register_pubkey(self, user, pubkey_hex, author="admin", signature_hex=None,
                        ts_exp=None, endorser=None):
        """Register a validator's active-scheme public key through administrator bootstrap.
        Validate its format and persist `pubkey:<usuario>` as a governed fact. Return its version;
        registration again rotates the key through a new audited version.

        Post-bootstrap (once the revocation quorum is set), the validator registry is
        GOVERNED: rotating an existing key requires a signature from the CURRENT key of
        that user, and adding a NEW validator requires an endorsement signed by an existing
        validator. This closes the quorum bypass where a compromised caller rotated (or
        added) validator keys and then forged quorum votes. During bootstrap (quorum not yet
        set) registration is free, matching the administrator bootstrap intent."""
        from . import multisignatures as FM
        if not isinstance(user, str) or not user.strip():
            raise ValueError("usuario is required to register a public key")
        if not FM.pubkey_valid(pubkey_hex):
            raise ValueError("invalid pubkey_hex for the active signature scheme")
        user = user.strip()
        existing = self.current(PUBLIC_KEY_PREFIX + user)
        if existing is not None and (existing.get("value") or {}).get("pubkey_hex") == pubkey_hex:
            return existing["version"]  # idempotente: misma clave ya registrada
        quorum_set = self.conn.execute(
            "SELECT 1 FROM hcma_meta WHERE k IN ('quorum_revocacion', 'revocation_quorum')").fetchone() is not None
        if quorum_set:
            if not isinstance(signature_hex, str) or not signature_hex or ts_exp is None:
                raise ValueError("pubkey registration after bootstrap requires a signature from the active scheme")
            try:
                ts_exp = int(ts_exp)
            except (TypeError, ValueError):
                raise ValueError("invalid ts_exp")
            if ts_exp <= int(time.time()):
                raise ValueError("signature has expired")
            proposal_hash = FM.hash_pubkey_rotation(user, pubkey_hex, ts_exp)
            if existing is not None:
                # Rotation: the CURRENT key of this user must sign the new key.
                current_pub = (existing.get("value") or {}).get("pubkey_hex")
                if not FM.verify_vote(FM.DOMAIN_ROTATE_PUBKEY, proposal_hash, user, ts_exp,
                                      signature_hex, current_pub):
                    raise ValueError("key rotation requires a signature from the current key")
            else:
                # Addition: an existing validator must endorse the new key.
                signer = endorser or author
                signer_pub = self.public_key_for(signer)
                if signer_pub is None:
                    raise ValueError("adding a validator after bootstrap requires endorsement "
                                     "by an existing validator")
                if not FM.verify_vote(FM.DOMAIN_ROTATE_PUBKEY, proposal_hash, signer, ts_exp,
                                      signature_hex, signer_pub):
                    raise ValueError("invalid endorsement signature for new validator")
        value = {
            "username": user,
            "pubkey_hex": pubkey_hex,
            "registrada_por": author or "admin",
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        version = self.write(PUBLIC_KEY_PREFIX + user, value, unit="", source="usuario",
                            verified=True, meta={"tipo": "pubkey_validator"})
        self.log_op("pubkey.registrada", key=PUBLIC_KEY_PREFIX + user, session_id=author or "admin",
                    payload={"usuario": user, "version": version})
        return version

    def public_key_for(self, user):
        """Return the registered active-scheme public key for usuario, or None."""
        f = self.current(PUBLIC_KEY_PREFIX + (user or ""))
        if f is None:
            return None
        v = f.get("value") or {}
        return v.get("pubkey_hex")

    def registered_public_keys(self):
        """List registered validator public keys for the dashboard."""
        out = []
        for k in self.keys(PUBLIC_KEY_PREFIX):
            f = self.current(k)
            if f is None:
                continue
            v = f.get("value") or {}
            out.append({"usuario": v.get("username"), "pubkey_hex": v.get("pubkey_hex"),
                        "registrada_por": v.get("registrada_por"), "ts": v.get("ts")})
        out.sort(key=lambda x: x.get("usuario", ""))
        return out

    # ── Signed-vote verification (P0 A5) ───────────────────────────────────────
    def _hash_proposal_revocation(self, value):
        from . import multisignatures as FM
        return FM.hash_proposal_revocation(
            value.get("key"), value.get("motivo"), value.get("categoria"),
            int(value.get("quorum") or 1), value.get("propuesta_por"), value.get("ts_propuesta"))

    def _hash_proposal_change_quorum(self, value):
        from . import multisignatures as FM
        return FM.hash_proposal_change_quorum(
            int(value.get("n") or 1), value.get("propuesta_por"),
            int(value.get("quorum_actual") or 1), value.get("ts_propuesta"))

    def _verify_vote(self, domain, author, proposal_hash, signature_hex, ts_exp):
        """Fail closed: a vote is valid only if the validator has a registered public key,
        the signature is valid and bound to the proposal hash, and it has not expired. Otherwise
        raise ValueError."""
        from . import multisignatures as FM
        pub = self.public_key_for(author)
        if pub is None:
            raise ValueError(
                f"validator '{author}' has no registered public key (multisignature requires an active-scheme key)")
        if not isinstance(signature_hex, str) or not signature_hex:
            raise ValueError("vote has no signature")
        try:
            ts_exp = int(ts_exp)
        except (TypeError, ValueError):
            raise ValueError("vote has no valid expiration (ts_exp)")
        if ts_exp <= int(time.time()):
            raise ValueError("vote has expired")
        if not FM.verify_vote(domain, proposal_hash, author, ts_exp, signature_hex, pub):
            raise ValueError("invalid signature for this proposal or validator")
        return True

    def propose_quorum_change(self, n, author=None):
        """Propose a new quorum n >= 1 after bootstrap. Create
        `quorum_cambio_pendiente`; execution requires the current quorum."""
        if isinstance(n, bool) or not isinstance(n, int) or n < 1:
            raise ValueError("quorum must be an integer >= 1")
        if self.conn.execute("SELECT 1 FROM hcma_meta WHERE k IN ('quorum_revocacion', 'revocation_quorum')").fetchone() is None:
            raise ValueError("quorum is not set; use set_revocation_quorum to bootstrap")
        if self.current_raw("quorum_cambio_pendiente") is not None:
            raise ValueError("a quorum change is already pending")
        author = author or "humano"
        # (issue #2 auditoría) el nuevo quórum no puede exceder los validadores registrados.
        n_val = len(self.registered_public_keys())
        if n_val > 0 and n > n_val:
            raise ValueError(f"new quorum {n} exceeds the {n_val} registered validator(s)")
        quorum_actual = self.revocation_quorum()
        ts_proposal = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        value = {"tipo": "cambio_quorum", "n": n, "propuesta_por": author,
                 "quorum_actual": quorum_actual, "votos": {}, "estado": "pendiente",
                 "ts_propuesta": ts_proposal}
        value["hash_propuesta"] = self._hash_proposal_change_quorum(value)
        version = self.write("quorum_cambio_pendiente", value, unit="", source="usuario",
                             verified=False, meta={"tipo": "cambio_quorum"})
        self.log_op("quorum_cambio.propuesta", key="quorum", session_id=author,
                    payload={"n": n, "quorum_actual": quorum_actual, "version": version})
        return {"n": n, "quorum_actual": quorum_actual, "propuesta_por": author,
                "n_votos": 0, "estado": "pendiente"}

    def vote_quorum_change(self, author=None, signature_hex=None, ts_exp=None):
        """A validator other than the proposer approves the change with an active-scheme
        signature. Apply the new quorum after reaching the current quorum; self-votes are
        disallowed. The vote append is CAS on the pending fact's version (no lost update)."""
        author = author or "humano"
        for _ in range(4):
            pend = self.current_raw("quorum_cambio_pendiente")
            if pend is None:
                raise ValueError("no quorum change is pending")
            value = dict(pend.get("value") or {})
            proposal_by = value.get("propuesta_por")
            quorum_actual = int(value.get("quorum_actual") or 1)
            n = int(value.get("n"))
            if proposal_by == author:
                raise ValueError("the proposer cannot vote on their own proposal")
            hash_proposal = value.get("hash_propuesta") or self._hash_proposal_change_quorum(value)
            self._verify_vote("voto_cambio_quorum", author, hash_proposal, signature_hex, ts_exp)
            votes = dict(value.get("votos") or {})
            if author in votes:
                raise ValueError("this user has already voted")
            votes[author] = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            "firma": signature_hex, "ts_exp": int(ts_exp),
                            "hash_propuesta": hash_proposal}
            new_value = dict(value)
            new_value["votos"] = votes
            alcanza = len(votes) >= quorum_actual
            if alcanza:
                new_value["estado"] = "aprobada"
                new_value["ts_aprobada"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            version = self.write_cas("quorum_cambio_pendiente", new_value, pend["version"],
                                     unit="", source="usuario", verified=False,
                                     meta={"tipo": "cambio_quorum"})
            if version is None:
                continue
            self.log_op("quorum_cambio.voto", key="quorum", session_id=author,
                        payload={"n": n, "n_votos": len(votes), "quorum_actual": quorum_actual,
                                 "alcanza_quorum": alcanza})
            if alcanza:
                c = self.conn
                c.execute("BEGIN IMMEDIATE")
                try:
                    self._append_log("set_revocation_quorum", "", -1, {
                        "pv": PAYLOAD_VER, "op": "set_revocation_quorum",
                        "autor": author, "quorum": n,
                    })
                    c.execute("INSERT INTO hcma_meta(k,v) VALUES('quorum_revocacion',?) "
                              "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (str(n),))
                    c.execute("UPDATE hcma_meta SET v=? WHERE k='revocation_quorum'", (str(n),))
                    c.execute("COMMIT")
                except Exception:
                    c.execute("ROLLBACK")
                    raise
                self.log_op("quorum_cambio.ejecutado", key="quorum", session_id=author,
                            payload={"n": n, "votos": votes})
                return {"ejecutado": True, "n": n, "n_votos": len(votes),
                        "quorum_actual": quorum_actual}
            return {"ejecutado": False, "n": n, "n_votos": len(votes),
                    "quorum_actual": quorum_actual}
        raise ValueError("concurrent votes: could not apply vote after retries")

    def _pending_revocation(self, key):
        return self.current_raw("revocacion_pendiente:" + key)

    def propose_revocation(self, key, author=None, reason=None, category="otro"):
        """Propose deletion of key with a reason and category, creating an unverified
        `revocacion_pendiente:<key>` bookkeeping fact.

        The proposal is ALWAYS bound to the governed `revocation_quorum()`; a caller cannot
        override it (issue #111): a lower quorum would let a single actor execute deletion
        with fewer votes than the governed multisig requires."""
        if not isinstance(key, str) or not key:
            raise ValueError("key is required")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("reason for deletion is required")
        if category not in CATEGORIES_REVOCATION:
            category = "otro"
        author = author or "humano"
        q = self.revocation_quorum()
        if self.is_revoked(key):
            raise ValueError("key is already revoked")
        if self._pending_revocation(key) is not None:
            raise ValueError("a revocation is already pending for this key")
        ts_proposal = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        value = {
            "tipo": "revocacion_pendiente",
            "key": key,
            "propuesta_por": author,
            "motivo": reason.strip(),
            "categoria": category,
            "quorum": q,
            "votos": {},
            "estado": "pendiente",
            "ts_propuesta": ts_proposal,
        }
        value["hash_propuesta"] = self._hash_proposal_revocation(value)
        version = self.write("revocacion_pendiente:" + key, value, unit="", source="usuario",
                             verified=False, meta={"tipo": "revocacion_pendiente"})
        self.log_op("revocacion.propuesta", key=key, session_id=author,
                    payload={"quorum": q, "version": version})
        return {"key": key, "quorum": q, "propuesta_por": author,
                "n_votos": 0, "estado": "pendiente", "version": version}

    def vote_revocation(self, key, author=None, signature_hex=None, ts_exp=None):
        """A validator other than the proposer approves deletion with a signed active-scheme
        vote. On quorum, execute delete() to create the tombstone and denylist. Recovery is
        idempotent: if quorum was reached but deletion did not run, execute it again.

        The vote append is a compare-and-swap on the pending fact's version (write_cas): if two
        validators vote concurrently, the loser re-reads and re-applies (no lost update)."""
        if not isinstance(key, str) or not key:
            raise ValueError("key is required")
        author = author or "humano"
        # Bounded retry: re-read the pending fact each iteration so a concurrent vote is not lost.
        for _ in range(4):
            pend = self._pending_revocation(key)
            if pend is None:
                raise ValueError("no revocation is pending for this key")
            value = dict(pend.get("value") or {})
            proposal_by = value.get("propuesta_por")
            quorum = int(value.get("quorum") or 1)
            reason = value.get("motivo", "")
            category = value.get("categoria", "otro")
            if category not in CATEGORIES_REVOCATION:
                category = "otro"
            if proposal_by == author:
                raise ValueError("the proposer cannot vote on their own proposal")
            hash_proposal = value.get("hash_propuesta") or self._hash_proposal_revocation(value)
            self._verify_vote("voto_revocacion", author, hash_proposal, signature_hex, ts_exp)
            if self.is_revoked(key):
                return {"key": key, "ejecutada": True, "ya_revocada": True,
                        "n_votos": len(value.get("votos") or {}), "quorum": quorum,
                        "estado": "ejecutada"}
            votes = dict(value.get("votos") or {})
            if author in votes:
                # Already voted: if quorum was reached but not executed, retry deletion.
                if len(votes) >= quorum:
                    self.delete(key, author=proposal_by, reason=reason, category=category)
                    self.log_op("revocacion.ejecutada", key=key, session_id=author,
                                payload={"quorum": quorum, "votos": votes, "reintento": True})
                    return {"key": key, "ejecutada": True, "n_votos": len(votes),
                            "quorum": quorum, "estado": "ejecutada"}
                raise ValueError("this user has already voted")
            votes[author] = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            "firma": signature_hex, "ts_exp": int(ts_exp),
                            "hash_propuesta": hash_proposal}
            new_value = dict(value)
            new_value["votos"] = votes
            alcanza = len(votes) >= quorum
            if alcanza:
                new_value["estado"] = "aprobada"
                new_value["ts_aprobada"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            version = self.write_cas("revocacion_pendiente:" + key, new_value, pend["version"],
                                     unit="", source="usuario", verified=False,
                                     meta={"tipo": "revocacion_pendiente"})
            if version is None:
                continue  # another validator voted concurrently: re-read and re-apply
            self.log_op("revocacion.voto", key=key, session_id=author,
                        payload={"version": version, "n_votos": len(votes), "quorum": quorum,
                                 "alcanza_quorum": alcanza})
            if alcanza:
                self.delete(key, author=proposal_by, reason=reason, category=category)
                self.log_op("revocacion.ejecutada", key=key, session_id=author,
                            payload={"quorum": quorum, "votos": votes})
                return {"key": key, "ejecutada": True, "n_votos": len(votes),
                        "quorum": quorum, "estado": "ejecutada"}
            return {"key": key, "ejecutada": False, "n_votos": len(votes),
                    "quorum": quorum, "estado": "pendiente"}
        raise ValueError("concurrent votes: could not apply vote after retries")

    def pending_revocations(self):
        """List proposed and approved revocations that have not yet executed for the dashboard."""
        out = []
        for k in self.raw_keys("revocacion_pendiente:"):
            f = self.current_raw(k)
            if f is None:
                continue
            v = f.get("value") or {}
            if v.get("estado") == "ejecutada":
                continue
            # Already executed (tombstone/denylist exists): no attention is pending.
            if v.get("key") and self.is_revoked(v.get("key")):
                continue
            out.append({
                "key": v.get("key"),
                "propuesta_por": v.get("propuesta_por"),
                "motivo": v.get("motivo"),
                "categoria": v.get("categoria"),
                "quorum": v.get("quorum"),
                "hash_propuesta": v.get("hash_propuesta"),
                "votos": v.get("votos") or {},
                "n_votos": len(v.get("votos") or {}),
                "estado": v.get("estado"),
                "ts_propuesta": v.get("ts_propuesta"),
            })
        out.sort(key=lambda x: x.get("ts_propuesta") or "")
        return out

    # ── Governed actions (quorum for actions degrading security) ──────────────
    # Reuse multisignature deletion machinery to propose a domain action such as incident
    # rehabilitation or tool approval. The monitor executes it on quorum; memory stores bookkeeping.
    def _hash_proposal_action_governed(self, value):
        from . import multisignatures as FM
        return FM.hash_proposal_action_governed(
            value.get("tipo_accion"), value.get("objetivo", value.get("objective")), value.get("motivo"),
            int(value.get("quorum") or 1), value.get("propuesta_por"),
            value.get("ts_propuesta"), value.get("payload"))

    def propose_governed_action(self, action_type, objective, author=None, reason=None,
                                  payload=None):
        """STEP 1: propose executing a GOVERNED ACTION on `objective`. Creates the internal fact
        `accion_gobernada:<hash>` (unverified, bookkeeping). Does NOT execute the domain: waits for
        N distinct validators (the proposer does not count). Returns {hash_propuesta, quorum, ...}.

        The proposal is ALWAYS bound to the governed `revocation_quorum()`; a caller cannot
        override it (issue #111)."""
        if not isinstance(action_type, str) or not action_type:
            raise ValueError("tipo_accion is required")
        if not isinstance(objective, str) or not objective:
            raise ValueError("objetivo is required")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("reason for executing the action is required")
        author = author or "humano"
        q = self.revocation_quorum()
        ts_proposal = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        value = {
            "tipo": "accion_gobernada",
            "tipo_accion": action_type,
            "objetivo": objective,
            "propuesta_por": author,
            "motivo": reason.strip(),
            "payload": payload or {},
            "quorum": q,
            "votos": {},
            "estado": "pendiente",
            "ts_propuesta": ts_proposal,
        }
        value["hash_propuesta"] = self._hash_proposal_action_governed(value)
        version = self.write(GOVERNED_ACTION_PREFIX + value["hash_propuesta"], value, unit="",
                            source="usuario", verified=False,
                            meta={"tipo": "accion_gobernada"})
        self.log_op("accion_gobernada.propuesta", key=objective, session_id=author,
                    payload={"tipo_accion": action_type, "quorum": q, "version": version})
        return {"hash_propuesta": value["hash_propuesta"], "quorum": q,
                "propuesta_por": author, "n_votos": 0, "estado": "pendiente",
                "tipo_accion": action_type, "objetivo": objective}

    def _action_governed(self, proposal_hash):
        return self.current_raw(GOVERNED_ACTION_PREFIX + proposal_hash)

    def vote_governed_action(self, proposal_hash, author=None, signature_hex=None, ts_exp=None):
        """A validator other than the proposer approves with a signed active-scheme vote. On quorum, mark the action `aprobada` and return `ejecutable=True`; the monitor executes it and marks it complete. Idempotent when recovering an approved but unexecuted action.

        The vote append is a compare-and-swap on the pending fact's version (write_cas): if two
        validators vote concurrently, the loser re-reads and re-applies (no lost update)."""
        if not isinstance(proposal_hash, str) or not proposal_hash:
            raise ValueError("hash_propuesta is required")
        author = author or "humano"
        for _ in range(4):
            pend = self._action_governed(proposal_hash)
            if pend is None:
                raise ValueError("no governed action with that hash is pending")
            value = dict(pend.get("value") or {})
            proposal_by = value.get("propuesta_por")
            quorum = int(value.get("quorum") or 1)
            type_action = value.get("tipo_accion")
            objective = value.get("objetivo", value.get("objective"))
            payload = value.get("payload") or {}
            state = value.get("estado")
            if proposal_by == author:
                raise ValueError("the proposer cannot vote on their own proposal")
            if state == "ejecutada":
                return {"hash_propuesta": proposal_hash, "ejecutable": False, "ya_ejecutada": True,
                        "tipo_accion": type_action, "objetivo": objective, "quorum": quorum}
            hash_calc = value.get("hash_propuesta") or self._hash_proposal_action_governed(value)
            self._verify_vote("voto_accion_gobernada", author, hash_calc, signature_hex, ts_exp)
            votes = dict(value.get("votos") or {})
            if author in votes:
                if len(votes) >= quorum:
                    # Quorum reached but action not executed: recover.
                    return {"hash_propuesta": proposal_hash, "ejecutable": True,
                            "n_votos": len(votes), "quorum": quorum, "estado": state,
                            "tipo_accion": type_action, "objetivo": objective, "payload": payload,
                            "propuesta_por": proposal_by, "reintento": True}
                raise ValueError("this user has already voted")
            votes[author] = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            "firma": signature_hex, "ts_exp": int(ts_exp),
                            "hash_propuesta": hash_calc}
            new_value = dict(value)
            new_value["votos"] = votes
            alcanza = len(votes) >= quorum
            if alcanza:
                new_value["estado"] = "aprobada"
                new_value["ts_aprobada"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            version = self.write_cas(GOVERNED_ACTION_PREFIX + proposal_hash, new_value,
                                     pend["version"], unit="", source="usuario", verified=False,
                                     meta={"tipo": "accion_gobernada"})
            if version is None:
                continue  # another validator voted concurrently: re-read and re-apply
            self.log_op("accion_gobernada.voto", key=objective, session_id=author,
                        payload={"tipo_accion": type_action, "n_votos": len(votes),
                                 "quorum": quorum, "alcanza_quorum": alcanza})
            return {"hash_propuesta": proposal_hash, "ejecutable": alcanza,
                    "n_votos": len(votes), "quorum": quorum, "estado": new_value["estado"],
                    "tipo_accion": type_action, "objetivo": objective, "payload": payload,
                    "propuesta_por": proposal_by}
        raise ValueError("concurrent votes: could not apply vote after retries")

    def mark_governed_action_executed(self, proposal_hash, author=None, result=None):
        """After executing the domain action, the monitor marks it `aprobada` -> `ejecutada` and records the transition in the hash chain."""
        pend = self._action_governed(proposal_hash)
        if pend is None:
            return False
        value = dict(pend.get("value") or {})
        new_value = dict(value)
        new_value["estado"] = "ejecutada"
        new_value["resultado"] = result or {}
        new_value["ejecutada_por"] = author or "monitor"
        new_value["ts_ejecutada"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.write_cas(GOVERNED_ACTION_PREFIX + proposal_hash, new_value, pend["version"],
                       unit="", source="monitor", verified=False,
                       meta={"tipo": "accion_gobernada"})
        self.log_op("accion_gobernada.ejecutada", key=value.get("objetivo", ""),
                    session_id=author or "monitor",
                    payload={"tipo_accion": value.get("tipo_accion"), "objetivo": value.get("objetivo")})
        return True

    def pending_governed_actions(self):
        """List pending and approved governed actions that have not yet executed for the dashboard."""
        out = []
        for k in self.raw_keys(GOVERNED_ACTION_PREFIX):
            f = self.current_raw(k)
            if f is None:
                continue
            v = f.get("value") or {}
            if v.get("estado") == "ejecutada":
                continue
            out.append({
                "hash_propuesta": v.get("hash_propuesta"),
                "tipo_accion": v.get("tipo_accion"),
                "objective": v.get("objetivo", v.get("objective")),
                "propuesta_por": v.get("propuesta_por"),
                "motivo": v.get("motivo"),
                "quorum": v.get("quorum"),
                "votos": v.get("votos") or {},
                "n_votos": len(v.get("votos") or {}),
                "estado": v.get("estado"),
                "ts_propuesta": v.get("ts_propuesta"),
            })
        out.sort(key=lambda x: x.get("ts_propuesta") or "")
        return out

    # ── Search (FTS5 index) ───────────────────────────────────────────────────
    def _fts_query(self, query):
        """Candidatos FTS: cada término por su TRONCO como prefijo (`"perr"*` matchea perra,
        perro, perras…). Invariante: candidatos ⊇ lo que acepta el gate (mismo stem_token)."""
        terms = [t for t in word_tokens(_strip_accents(query).lower()) if t not in _STOP]
        partes = []
        for t in terms:
            for x in (f'"{t}"', f'"{stem_token(t)}"*'):
                if x not in partes:
                    partes.append(x)
        return " OR ".join(partes)

    @_accept_legacy_user_keyword
    def search(self, query, top_k=5, min_score=None, user=None, strict=False):
        """FTS over current facts. Scope: public + private of `usuario` (without user => only
        public). The filter goes in the SAME query, before the LIMIT.

        `strict=True` => a READ failure raises `MemoryReadError` (fail-closed for the gate);
        `strict=False` (default) => the failure is logged and `[]` is returned (advisory paths)."""
        q = self._fts_query(query)
        if not q:
            return []
        sc, sp = _scope_sql("f.key", user)
        try:
            rows = self.conn.execute(
                "SELECT f.key, f.value, f.unit, f.fuente, f.version, bm25(facts_fts) AS r "
                "FROM facts_fts JOIN facts f ON f.version = facts_fts.rowid "
                "WHERE facts_fts MATCH ? AND f.authority=1 AND f.key NOT LIKE 'resp:%' "
                "AND f.key NOT LIKE 'chunk:%' "
                "AND f.key NOT LIKE 'revocado:%' AND f.key NOT LIKE 'u:%:revocado:%' "
                "AND f.key NOT LIKE 'revocacion_pendiente:%' "
                "AND f.key NOT LIKE 'skill:%' AND f.key NOT LIKE 'test:%' "
                "AND f.key NOT LIKE 'skill_test:%' AND f.key NOT LIKE 'skill_uso:%' "
                "AND f.key NOT LIKE 'inventario:%' "
                "AND " + sc + " ORDER BY r LIMIT ?",
                [q] + sp + [top_k]).fetchall()
        except Exception as e:
            _log_read_error("search", e)
            if strict:
                raise MemoryReadError("search failed on the store (corrupt/schema/lock)") from e
            return []
        # FTS5 bm25() returns negative scores (more negative is better), whose magnitude grows
        # with corpus size. Do not apply an absolute default threshold: it would discard valid
        # matches as memory grows. Sort ascending, return top_k and let the LLM assess relevance.
        out = []
        for r in rows:
            score = None if r["r"] is None else round(float(r["r"]), 4)
            if min_score is not None and (score is None or score < min_score):
                continue
            out.append({"key": r["key"], "value": _dec(r["value"]), "unit": r["unit"],
                        "fuente": r["fuente"], "version": r["version"], "score": score})
        return out

    @_accept_legacy_user_keyword
    def all_current_scoped(self, user=None):
        """Todos los hechos vigentes (authority=1, stale=0) visibles a `usuario` (público + privado
        propio), excluyendo namespaces internos. Para construir índices de recuperación semántica
        respetando el scope EN la query (nunca post-filtro)."""
        sc, sp = _scope_sql("key", user)
        rows = self.conn.execute(
            "SELECT key, value, unit, fuente, version FROM facts "
            "WHERE authority=1 AND stale=0 "
            "AND key NOT LIKE 'resp:%' AND key NOT LIKE 'chunk:%' "
            "AND key NOT LIKE 'revocado:%' AND key NOT LIKE 'u:%:revocado:%' "
            "AND key NOT LIKE 'revocacion_pendiente:%' "
            "AND key NOT LIKE 'skill:%' AND key NOT LIKE 'test:%' "
            "AND key NOT LIKE 'skill_test:%' AND key NOT LIKE 'skill_uso:%' "
            "AND key NOT LIKE 'inventario:%' "
            "AND " + sc + " ORDER BY key", sp).fetchall()
        return [{"key": r["key"], "value": _dec(r["value"]), "unit": r["unit"],
                 "fuente": r["fuente"], "version": r["version"]} for r in rows]

    @_accept_legacy_user_keyword
    def search_claimed(self, query, top_k=5, user=None, strict=False):
        """Same as `search` but over the CLAIMS index (verified=0, authority=0, stale=0).

        Devuelve hechos con `tier='claimed'` (no verificados). El recall los usa como contexto
        ATRIBUIDO ('me dijiste que…'), nunca como respuesta determinista ni como input de
        calculator/skills (eso exige verified). `strict=True` => raise MemoryReadError on read
        failure (fail-closed)."""
        q = self._fts_query(query)
        if not q:
            return []
        sc, sp = _scope_sql("f.key", user)
        try:
            rows = self.conn.execute(
                "SELECT f.key, f.value, f.unit, f.fuente, f.version, f.meta, bm25(facts_fts_claimed) AS r "
                "FROM facts_fts_claimed JOIN facts f ON f.version = facts_fts_claimed.rowid "
                "WHERE facts_fts_claimed MATCH ? AND f.verified=0 AND f.authority=0 AND f.stale=0 "
                "AND f.fuente LIKE 'chat:%' "
                "AND f.key NOT LIKE 'revocacion_pendiente:%' AND " + sc + " ORDER BY r LIMIT ?",
                [q] + sp + [top_k]).fetchall()
        except Exception as e:
            _log_read_error("search_claimed", e)
            if strict:
                raise MemoryReadError("search_claimed failed on the store (corrupt/schema/lock)") from e
            return []
        out = []
        for r in rows:
            score = None if r["r"] is None else round(float(r["r"]), 4)
            out.append({"key": r["key"], "value": _dec(r["value"]), "unit": r["unit"],
                        "fuente": r["fuente"], "version": r["version"], "score": score,
                        "tier": "claimed", "meta": _dec(r["meta"])})
        return out

    def search_admin(self, query, limit=200):
        """Admin search (right to be forgotten / SOC): FTS over ALL facts — authoritative,
        stale AND claims — with no scope filter and no exclusion of resp:/chunk:/skill:. The
        searchable fields mirror the legacy LIKE (key, raw value JSON, unit). Ordered by
        version DESC so the auditor sees the most recent version first."""
        q = self._fts_query(query)
        if not q:
            return []
        cols = ("f.key,f.value,f.unit,f.version,f.verified,f.authority,f.stale,"
                "f.fuente,f.meta,f.derived_from")
        try:
            rows = self.conn.execute(
                "SELECT " + cols + " FROM facts_fts_admin JOIN facts f "
                "ON f.version = facts_fts_admin.rowid "
                "WHERE facts_fts_admin MATCH ? ORDER BY f.version DESC LIMIT ?",
                (q, limit)).fetchall()
        except Exception as e:
            _log_read_error("search_admin", e)
            return []
        return [{"key": r["key"], "value": _dec(r["value"]), "unit": r["unit"],
                 "version": r["version"], "verified": bool(r["verified"]),
                 "authority": bool(r["authority"]), "stale": bool(r["stale"]),
                 "fuente": r["fuente"], "meta": _dec(r["meta"]),
                 "derived_from": _dec(r["derived_from"])} for r in rows]

    def search_chunks(self, query, top_k=5):
        """Search unverified cortex `chunk:*` records from mapped books or long documents using FTS. Return the relevant passage, never the whole document. The FTS index uses the raw JSON text."""
        q = self._fts_query(query)
        if not q:
            return []
        try:
            rows = self.conn.execute(
                "SELECT f.key, f.value, f.meta, f.fuente, f.version, bm25(facts_fts_claimed) AS r "
                "FROM facts_fts_claimed JOIN facts f ON f.version = facts_fts_claimed.rowid "
                "WHERE facts_fts_claimed MATCH ? AND substr(f.key, 1, 6) = 'chunk:' AND f.stale=0 "
                "ORDER BY r LIMIT ?",
                (q, top_k)).fetchall()
        except Exception as e:
            _log_read_error("search_chunks", e)
            return []
        out = []
        for r in rows:
            score = None if r["r"] is None else round(float(r["r"]), 4)
            out.append({"key": r["key"], "value": _dec(r["value"]), "meta": _dec(r["meta"]),
                        "fuente": r["fuente"], "version": r["version"], "score": score})
        return out

    def find_chunk_by_position(self, page=None, paragraph=None, doc_sha=None):
        """Look up an exact passage by page and paragraph, not semantic search. Optional doc_sha restricts the lookup to one document using the first 16 characters of the root hash."""
        conds = ["substr(key, 1, 6) = 'chunk:'", "stale=0"]
        args = []
        if page is not None:
            conds.append("json_extract(meta, '$.page') = ?")
            args.append(page)
        if paragraph is not None:
            conds.append("json_extract(meta, '$.para') = ?")
            args.append(paragraph)
        if doc_sha:
            conds.append("key LIKE ?")
            args.append("chunk:" + doc_sha + ":%")
        sql = ("SELECT key, value, meta, fuente, version FROM facts WHERE " +
               " AND ".join(conds) + " ORDER BY version DESC LIMIT 1")
        row = self.conn.execute(sql, args).fetchone()
        if row is None:
            return None
        return {"key": row["key"], "value": _dec(row["value"]), "meta": _dec(row["meta"]),
                "fuente": row["fuente"], "version": row["version"]}

    def find_chunk_by_reference(self, ref, doc_sha=None):
        """Look up the exact passage for a reference such as 'Juan 3:16', not semantic search. Optional doc_sha restricts the lookup to one document."""
        conds = ["substr(key, 1, 6) = 'chunk:'", "stale=0", "json_extract(meta, '$.ref') = ?"]
        args = [ref]
        if doc_sha:
            conds.append("key LIKE ?")
            args.append("chunk:" + doc_sha + ":%")
        sql = ("SELECT key, value, meta, fuente, version FROM facts WHERE " +
               " AND ".join(conds) + " ORDER BY version DESC LIMIT 1")
        row = self.conn.execute(sql, args).fetchone()
        if row is None:
            return None
        return {"key": row["key"], "value": _dec(row["value"]), "meta": _dec(row["meta"]),
                "fuente": row["fuente"], "version": row["version"]}

    def find_chunk_by_chapter_verse(self, cap_vers, doc_sha=None):
        """Look up a chunk by chapter:verse while ignoring the book. Match the exact suffix '... 3:16' or '3:16', not a substring, so '23:16' cannot match '3:16'."""
        conds = ["substr(key, 1, 6) = 'chunk:'", "stale=0", "json_extract(meta, '$.ref') IS NOT NULL"]
        args = []
        if doc_sha:
            conds.append("key LIKE ?")
            args.append("chunk:" + doc_sha + ":%")
        rows = self.conn.execute(
            "SELECT key, value, meta, fuente, version FROM facts WHERE " +
            " AND ".join(conds) + " ORDER BY version DESC", args).fetchall()
        for r in rows:
            meta = _dec(r["meta"])
            ref = str(meta.get("ref") or "")
            if ref == cap_vers or ref.endswith(" " + cap_vers):
                return {"key": r["key"], "value": _dec(r["value"]), "meta": meta,
                        "fuente": r["fuente"], "version": r["version"]}
        return None

    # ── Migration from the in-memory version ─────────────────────────────────
    def migrate_from_ram(self, ram):
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            for key, facts in ram.facts.items():
                for f in facts:
                    c.execute(
                        "INSERT INTO facts(version,key,value,unit,verified,authority,stale,fuente,meta,derived_from) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?)",
                        (f["version"], f["key"], _enc(f["value"]), f["unit"],
                         int(f["verified"]), int(f["authority"]), int(f["stale"]),
                         f["fuente"], _enc(f.get("meta", {})), _enc(f.get("derived_from", {}))))
                    for dk, dv in (f.get("derived_from") or {}).items():
                        c.execute("INSERT INTO lineage(child_version,dep_key,dep_version) VALUES(?,?,?)",
                                  (f["version"], dk, dv))
            c.execute("DELETE FROM facts_fts")
            c.execute("INSERT INTO facts_fts(rowid,key,texto) "
                      "SELECT version, key, key || ' ' || COALESCE(json_extract(value,'$'),'') || ' ' || unit || ' ' || fuente "
                      "FROM facts WHERE authority=1")
            c.execute("DELETE FROM facts_fts_admin")
            c.execute("INSERT INTO facts_fts_admin(rowid,key,texto) "
                      "SELECT version, key, key || ' ' || value || ' ' || unit FROM facts")
            c.execute("COMMIT")
        except Exception:
            c.execute("ROLLBACK")
            raise

    # ── Chain integrity (payload marker + verify) ─────────────────────────────
    def mark_payload_version(self):
        """Emit a payload-version cutover marker once in the hash chain (op=payload_ver, pv=N). After the marker, writes must use the versioned payload; verify() detects downgrades. Idempotent via hcma_meta."""
        if self.conn.execute("SELECT 1 FROM hcma_meta WHERE k='payload_ver_marked'").fetchone():
            return
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            self._append_log("payload_ver", "", -1, {"pv": PAYLOAD_VER, "op": "payload_ver"})
            c.execute("INSERT INTO hcma_meta(k,v) VALUES('payload_ver_marked',?) "
                      "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (str(PAYLOAD_VER),))
            c.execute("COMMIT")
        except Exception:
            c.execute("ROLLBACK")
            raise

    def _drop_appendonly_triggers(self):
        """Simula un atacante con escritura que elimina la defensa append-only (los triggers de
        facts_log) para poder reescribir la historia. Solo para tests/auditoría: la frontera real
        contra la reescritura es el ancla externa firmada, no estos triggers (defensa en profundidad).
        """
        self.conn.executescript(
            "DROP TRIGGER IF EXISTS facts_log_no_update;"
            "DROP TRIGGER IF EXISTS facts_log_no_delete;")

    def verify(self, full=True):
        """Pure read: replay the hash chain and reconcile facts_log with facts. Diagnose broken links, an out-of-sync last_log_hash, payload downgrade, missing write events or facts, and divergent payloads. Return a diagnostic dictionary.

        `full=True` (default) re-verifica la cadena COMPLETA: detecta manipulación del PREFIJO (un
        enlace roto en cualquier punto), no solo de la cola. `full=False` (incremental) confía el
        prefijo congelado por la FIRMA del ancla y re-verifica SOLO la cola (rendimiento); NO
        cubre un prefijo adulterado si el atacante rehace hechos+payload de forma coherente. El
        incremental es SOLO para el chequeo por-operación del monitor; el público y /api/integrity
        usan el default full=True."""
        problemas = []
        c = self.conn
        # Consistent WAL snapshot: without a transaction, reads across facts_log, hcma_meta
        # and facts could straddle a concurrent write and falsely report a broken chain or
        # missing facts/events.
        c.execute("BEGIN")
        # Ancla externa: se resuelve UNA vez (sirve para el checkpoint firmado del replay incremental
        # y para el chequeo de integridad/ancla al final).
        anchor = self._anchor_status()
        # 1) Replay the hash chain (incremental: desde el checkpoint firmado si es confiable).
        checkpoint_seq = None
        checkpoint_head = ""
        if (not full and anchor and not anchor.get("error")
                and anchor.get("firma_valida") and not anchor.get("firma_desvinculada")
                and anchor.get("firma_seq") is not None):
            checkpoint_seq = int(anchor["firma_seq"])
            checkpoint_head = anchor["firma_head"]
        if checkpoint_seq is not None:
            # Confiar el prefijo SOLO si el head del store en el seq firmado coincide con el ancla.
            row = c.execute("SELECT hash FROM facts_log WHERE seq=?", (checkpoint_seq,)).fetchone()
            if row is not None and row["hash"] == checkpoint_head:
                prev_h = checkpoint_head
                seq_total = checkpoint_seq
                rows = c.execute("SELECT seq, payload, hash FROM facts_log WHERE seq > ? ORDER BY seq",
                                 (checkpoint_seq,)).fetchall()
            else:
                checkpoint_seq = None  # prefijo divergido del ancla: replay completo
        if checkpoint_seq is None:
            prev_h = ""
            seq_total = 0
            rows = c.execute("SELECT seq, payload, hash FROM facts_log ORDER BY seq").fetchall()
        head = checkpoint_head
        rota = False
        for r in rows:
            seq_total += 1
            h = hashlib.sha256((prev_h + "|" + r["payload"]).encode()).hexdigest()
            if not rota and h != r["hash"]:
                problemas.append({"tipo": "cadena_rota", "seq": r["seq"]})
                rota = True
            prev_h = r["hash"]
            head = r["hash"]
        meta = c.execute("SELECT v FROM hcma_meta WHERE k='last_log_hash'").fetchone()
        if meta is None or meta[0] != head:
            problemas.append({"tipo": "last_log_hash_desincronizado",
                              "esperado": head, "actual": meta[0] if meta else None})
        # 2) Detect payload downgrade after the cutover marker.
        mark = c.execute("SELECT MIN(seq) FROM facts_log WHERE op='payload_ver'").fetchone()[0]
        if mark:
            for r in c.execute("SELECT seq, payload FROM facts_log WHERE op='write' AND seq>?",
                               (mark,)).fetchall():
                try:
                    pl = json.loads(r["payload"])
                except Exception:
                    problemas.append({"tipo": "payload_invalido", "seq": r["seq"]})
                    continue
                if pl.get("pv") != PAYLOAD_VER:
                    problemas.append({"tipo": "downgrade_payload", "seq": r["seq"],
                                      "pv": pl.get("pv")})
        # 3) reconciliar facts ↔ eventos write (set-based: una sola carga de cada lado, no N+1)
        write_events = {}
        for r in c.execute("SELECT seq, version, payload FROM facts_log "
                           "WHERE op='write' AND version>0").fetchall():
            write_events[r["version"]] = (r["seq"], r["payload"])
        fact_versions = set()
        for r in c.execute("SELECT version, key, value, fuente, verified, meta FROM facts").fetchall():
            fact_versions.add(r["version"])
            ev = write_events.get(r["version"])
            if ev is None:
                problemas.append({"tipo": "fact_sin_evento", "version": r["version"],
                                  "key": r["key"]})
                continue
            try:
                pl = json.loads(ev[1])
            except Exception:
                problemas.append({"tipo": "payload_invalido", "version": r["version"]})
                continue
            try:
                val_dec = _dec(r["value"])
                meta_dec = _dec(r["meta"])
            except Exception:
                problemas.append({"tipo": "fact_value_invalido", "version": r["version"]})
                continue
            # Reconciliamos los campos INMUTABLES contra el write-event. authority y stale mutan
            # (supersede/invalidate) sin evento propio => NO se reconcilian (darían falsos positivos).
            # Los campos nuevos (f/ver/meta) solo existen en payload v2 (pv==PAYLOAD_VER); en eventos
            # legacy pv<2 no se comparan (no estaban en el payload).
            divergente = (pl.get("k") != r["key"] or
                          json.dumps(pl.get("val"), sort_keys=True, ensure_ascii=False) !=
                          json.dumps(val_dec, sort_keys=True, ensure_ascii=False))
            if pl.get("pv") == PAYLOAD_VER:
                divergente = (divergente or
                              pl.get("f") != r["fuente"] or
                              bool(pl.get("ver")) != bool(r["verified"]) or
                              json.dumps(pl.get("meta") or {}, sort_keys=True, ensure_ascii=False) !=
                              json.dumps(meta_dec, sort_keys=True, ensure_ascii=False))
            if divergente:
                problemas.append({"tipo": "fact_payload_divergente",
                                  "version": r["version"], "key": r["key"]})
        for version, (seq, _payload) in write_events.items():
            if version not in fact_versions:
                problemas.append({"tipo": "evento_sin_fact", "seq": seq, "version": version})
        # 4) (finding 11 + A2 + H-002) reconcile nonces_consumidos against the append-only chain
        # BOTH WAYS and by METADATA:
        #   - event without row  => someone deleted the row to re-enable a replay (tampering).
        #   - row without event  => someone inserted a spurious nonce (would deny a legit auth).
        #   - tool_id/hash_accion divergen => someone rewrote the nonce metadata in place (H-002):
        #     pérdida de integridad/trazabilidad del consumo aunque por sí solo no re-abra el gate.
        nonces_in_chain = {}
        for r in c.execute("SELECT payload FROM facts_log WHERE op IN ('consumir_autorizacion','nonce')").fetchall():
            try:
                pl = json.loads(r["payload"])
            except Exception:
                continue
            nonce = pl.get("nonce")
            if nonce:
                # última ocurrencia gana (un nonce debería aparecer una sola vez; duplicados ya
                # se detectan por el otro sentido como huerfano/sin_registro).
                nonces_in_chain[nonce] = (pl.get("tool_id"), pl.get("hash_accion"))
        nonce_rows = {r["nonce"]: (r["tool_id"], r["hash_accion"])
                      for r in c.execute("SELECT nonce, tool_id, hash_accion FROM nonces_consumidos").fetchall()}
        for nonce in nonces_in_chain:
            if nonce not in nonce_rows:
                problemas.append({"tipo": "nonce_sin_registro", "nonce": nonce})
        for nonce, (tool_id, action_hash) in nonce_rows.items():
            if nonce not in nonces_in_chain:
                problemas.append({"tipo": "nonce_huerfano", "nonce": nonce})
            else:
                c_tool, c_hash = nonces_in_chain[nonce]
                if c_tool != tool_id or c_hash != action_hash:
                    problemas.append({"tipo": "nonce_meta_divergente", "nonce": nonce,
                                      "tool_id_registro": tool_id, "tool_id_cadena": c_tool,
                                      "hash_accion_registro": action_hash, "hash_accion_cadena": c_hash})
        # 5) I10 (claim identity): a lo sumo UN claim activo (stale=0) por identidad (key, autor)
        # en chat:*. La identidad de un claim es (key, meta.usuario); write() stalea el claim previo
        # del MISMO autor antes de insertar el nuevo (dedup por identidad), así que dos claims
        # activos de la misma identidad indican un piso/tamper (alguien re-activó un claim staleado
        # o esquivó el dedup). Cross-author NO es duplicado: cada autor tiene su identidad y su
        # propio claim activo sobre la misma key.
        for r in c.execute(
            "SELECT key, json_extract(meta,'$.usuario') AS autor, COUNT(*) AS n_activos "
            "FROM facts WHERE stale=0 AND verified=0 AND authority=0 AND fuente LIKE 'chat:%' "
            "GROUP BY key, json_extract(meta,'$.usuario') HAVING COUNT(*) > 1").fetchall():
            problemas.append({"tipo": "claim_duplicado", "key": r["key"],
                              "autor": r["autor"], "n_activos": r["n_activos"]})
        # 6) I9 (scope/IFC): toda key privada debe ser `u:<dueño_válido>:<key>`. El dueño va EN la
        # key y _scope_sql particiona por el prefijo `u:<dueno_id(usuario)>:`; un dueño que no es
        # salida de dueno_id (raw con mayúsculas/espacios/unicode, o malformado/vacío) nunca matchea
        # a su usuario => fuga de scope: el hecho queda mal atribuido / invisible al dueño real.
        for r in c.execute("SELECT key FROM facts WHERE substr(key,1,2)='u:'").fetchall():
            k = r["key"]
            partes = k.split(":", 2)
            dueno = partes[1] if len(partes) >= 2 else None
            valido = (len(partes) == 3 and dueno
                      and (bool(_RE_DUENO.match(dueno)) or bool(re.fullmatch(r"~[0-9a-f]{24}", dueno))))
            if not valido:
                problemas.append({"tipo": "scope_clave_invalida", "key": k, "dueño": dueno})
        # 7) I1 (authority, mutable): el fact canónico (authority=1) debe ser el MÁXIMO entre
        # verified=1 y stale=0 de su key. Un demote del canónico (authority=0) SIN supersede lo
        # oculta de current() y deja el "max verified&stale=0" sin authority=1. El CHECK ya exige
        # authority=1 => verified=1 ∧ stale=0, y ux_auth exige ≤1 authority por key; esto cubre el
        # caso restante (el canónico quedó demoted). NO se reconcilia authority contra el write-event
        # porque el supersede lo demotea legítimamente sin evento propio.
        for r in c.execute(
            "SELECT f.key, f.version FROM facts f "
            "JOIN (SELECT key, MAX(version) AS mv FROM facts "
            "      WHERE verified=1 AND stale=0 GROUP BY key) m "
            "  ON f.key=m.key AND f.version=m.mv "
            "WHERE f.authority != 1").fetchall():
            problemas.append({"tipo": "canonico_sin_autoridad", "key": r["key"],
                              "version": r["version"]})
        if anchor:
            # (hallazgo 18) cualquier ancla inválida/inaccesible/inconsistente => FAIL. verify() NO
            # debe devolver ok=True con un ancla corrupta o desvinculada del store.
            if anchor.get("error"):
                problemas.append({"tipo": "ancla_inaccesible", "detalle": anchor.get("error")})
            if anchor.get("integra") is False:
                problemas.append({"tipo": "ancla_manipulada",
                                  "detalle": "la cadena del ancla no coincide con su .head"})
            if anchor.get("truncada"):
                problemas.append({"tipo": "ancla_truncada",
                                  "ancla_seq": anchor.get("ancla_seq"),
                                  "store_seq": anchor.get("store_seq")})
            if anchor.get("desvinculada"):
                problemas.append({"tipo": "ancla_desvinculada",
                                  "ancla_seq": anchor.get("ancla_seq"),
                                  "ancla_head": anchor.get("ancla_head"),
                                  "store_head_at_anchor": anchor.get("store_head_at_anchor")})
            # H1: con clave pública configurada, la firma del head es OBLIGATORIA. Un ancla sin
            # firmar (o con firma inválida/ausente) no demuestra integridad: fallar cerrado.
            if anchor.get("firma_esperada") and not anchor.get("firma_presente"):
                problemas.append({"tipo": "ancla_firma_ausente",
                                  "detalle": "public key configured but head signature missing"})
            if anchor.get("firma_presente") and not anchor.get("firma_valida"):
                problemas.append({"tipo": "ancla_firma_invalida",
                                  "detalle": anchor.get("firma_error")})
            if anchor.get("firma_desvinculada"):
                problemas.append({"tipo": "ancla_firma_desvinculada",
                                  "firma_seq": anchor.get("firma_seq"),
                                  "firma_head": anchor.get("firma_head")})
        try:
            c.execute("ROLLBACK")
        except Exception:
            pass
        # Garantía de tamper-evidence (auditoría: verify() sin ancla NO debe presentarse como
        # tamper-evident; una reescritura coherente + recomputo pasa). Tres niveles crecientes:
        #   consistencia_interna — sin ancla (o ancla ilegible/rota/desvinculada): solo coherencia
        #       interna; un escritor del store puede recomputar toda la cadena sin ser detectado.
        #   ancla_sin_firma     — ancla externa presente, íntegra y vinculada, pero sin firmar:
        #       detecta un escritor del store (truncado/divergencia), NO un escritor store+ancla.
        #   ancla_firmada       — head firmado (clave offline) presente, válido y vinculado:
        #       detecta incluso un escritor store+ancla (no puede forjar la firma).
        garantia = "consistencia_interna"
        if (anchor is not None and not anchor.get("error")
                and anchor.get("integra") is not False
                and not anchor.get("desvinculada")
                and not anchor.get("truncada")):
            if (anchor.get("firma_presente") and anchor.get("firma_valida")
                    and not anchor.get("firma_desvinculada")):
                # La firma es un checkpoint PERIÓDICO: cubre SOLO hasta firma_seq. Si hay cola sin
                # firmar (seq_total > firma_seq), 'ancla_firmada' se degrada a 'ancla_sin_firma': la
                # cola NO está protegida por la firma (un escritor store+ancla puede reescribirla y
                # recomputar sin ser detectado por la firma, solo por el ancla sin firmar).
                signature_seq = anchor.get("firma_seq")
                if signature_seq is not None and seq_total > int(signature_seq):
                    garantia = "ancla_sin_firma"
                else:
                    garantia = "ancla_firmada"
            else:
                garantia = "ancla_sin_firma"
        tamper_evident = garantia != "consistencia_interna"
        # `tamper_evident` describe la CAPACIDAD de esta verificación (hay ancla externa, por lo
        # que una manipulación sería detectada), NO el resultado: puede ser True con ok=False (el
        # store está roto Y la verificación lo detectó). `ok` es la integridad; `tamper_evident`
        # es la capacidad de evidencia.
        return {"ok": len(problemas) == 0, "problemas": problemas,
                "seq_total": seq_total, "head_hash": head, "ancla": anchor,
                "tamper_evident": tamper_evident, "garantia": garantia,
                "firma_seq": (anchor or {}).get("firma_seq"),
                "cola_sin_firmar": bool(
                    (anchor or {}).get("firma_seq") is not None
                    and seq_total > int((anchor or {}).get("firma_seq")))}

    def state_as_of(self, seq):
        """Reconstruye el estado canónico al log-seq `seq` (transaction time, append-only).

        Replay de los eventos `write` (última versión por key gana), `delete` y `retirar` (retiran la
        key). Devuelve {key: {key, value, version, ts, verified, authority}} de los hechos vigentes en
        ese punto. Read-only, O(seq), tamper-evident (replaya el log hash-chained, no el estado
        actual): reescribir la historia exigiría romper la cadena de hash (detectado por verify()).

        La invalidación por lineage (`op=stale` multi-versión, `_invalidate_descendants`) queda FUERA
        de este as-of simple: afecta versiones por lineage, no una key única. Para el caso principal
        (versionado/supersede + delete/retract) el replay es exacto.
        """
        state = {}
        retired = set()
        for r in self.conn.execute(
            "SELECT seq, op, key, version, ts, payload FROM facts_log "
            "WHERE seq<=? ORDER BY seq", (seq,)):
            op = r["op"]
            if op == "write" and r["version"] > 0:
                try:
                    pl = json.loads(r["payload"])
                except Exception:
                    continue
                state[r["key"]] = {
                    "key": r["key"], "value": pl.get("val"), "version": r["version"],
                    "ts": r["ts"], "verified": bool(pl.get("ver")),
                    "authority": bool(pl.get("auth")),
                }
                retired.discard(r["key"])
            elif op in ("delete", "retirar"):
                retired.add(r["key"])
        return {k: v for k, v in state.items() if k not in retired}

    # ── switchboard de ingesta externa + consolidación por lotes (promote_batch) ──
    _STAGING_ALLOWED_CONTINGENT_PREFIXES = ("mcp:", "ext:", "ingest:", "doc:")
    _STAGING_AGENT_CHANNELS = frozenset({"agente", "vsock", "agent", "agent_ops"})
    _STAGING_GOVERNANCE_CHANNELS = frozenset({"gobernanza", "governance", "governance_ops"})
    _STAGING_PROTECTED_KEY_PREFIXES = (
        "incidente:", "herramienta:", "tool:", "tarea:", "sesion:",
        "pubkey:", "accion_gobernada:", "autorizacion:", "necesidad:",
        "revocacion_pendiente:", "revocado:", "intento:", "resp:",
        "quorum_cambio_pendiente", "spec_ratificacion:", "chat:",
        "forecast:", "inventario:", "entregable:", "verificacion:",
        "manifiesto:", "obligacion:",
    )

    def _staging_row_to_dict(self, r):
        return {
            "seq": r["seq"],
            "event_id": r["event_id"],
            "ts_enqueued": r["ts_enqueued"],
            "key": r["key"],
            "value": _dec(r["value"]),
            "unit": r["unit"],
            "fuente": r["fuente"],
            "epistemic_kind": r["epistemic_kind"],
            "meta": _dec(r["meta"]),
            "derived_from": _dec(r["derived_from"]),
            "session_id": r["session_id"],
            "status": r["status"],
            "reject_reason": r["reject_reason"],
            "promoted_version": r["promoted_version"],
            "receipt_hash": r["receipt_hash"],
            "ts_resolved": r["ts_resolved"],
        }

    def enqueue_staging(self, key, value, unit="", source="mcp:external", *,
                        epistemic_kind="contingent", meta=None, derived_from=None,
                        session_id=None, event_id=None):
        """Encola un evento no verificado en `staging_events` (visibilidad cero en `resolve()`).

        Primera iteración: exclusivo para `mcp:*` / ingesta externa y consolidación offline.
        Rechaza explícitamente `chat:*` (permanece en el subespacio `claimed` atribuido para no
        introducir amnesia conversacional entre turnos). No toca `facts`, FTS, `facts_log` ni
        `_anchor()`.
        """
        if not isinstance(key, str) or not key.strip():
            raise ValueError("staging key must be a non-empty string")
        if not isinstance(unit, str):
            raise ValueError("staging unit must be a string")
        if not isinstance(source, str) or not source.strip():
            raise ValueError("staging source must be a non-empty string")
        src_norm = source.strip().casefold()
        if src_norm.startswith("chat:"):
            raise ValueError(
                "chat:* stays in attributed claimed subspace (excluded from offline staging)"
            )
        if epistemic_kind not in ("contingent", "deducible"):
            raise ValueError("epistemic_kind must be 'contingent' or 'deducible'")
        if epistemic_kind == "contingent" and not src_norm.startswith(
            self._STAGING_ALLOWED_CONTINGENT_PREFIXES
        ):
            raise ValueError(
                "contingent staging requires external/MCP source prefix (%s), got %r"
                % ("/".join(self._STAGING_ALLOWED_CONTINGENT_PREFIXES), source)
            )
        if derived_from is not None and not isinstance(derived_from, dict):
            raise ValueError("derived_from must be a dict")
        if meta is not None and not isinstance(meta, dict):
            raise ValueError("meta must be a dict")

        val_enc = _enc(value)
        meta_enc = _enc(meta or {})
        df_enc = _enc(derived_from or {})
        if (len(val_enc.encode("utf-8")) + len(meta_enc.encode("utf-8"))
                + len(key.encode("utf-8"))) > MAX_FACT_BYTES:
            raise ValueError("staging event exceeds MAX_FACT_BYTES")

        if event_id is not None:
            if not isinstance(event_id, str) or not event_id.strip():
                raise ValueError("event_id must be a non-empty string")
            eid = event_id.strip()
        else:
            eid = None

        ts_now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            if eid is None:
                nxt = c.execute("SELECT COALESCE(MAX(seq),0)+1 FROM staging_events").fetchone()[0]
                eid = f"stg-{nxt}"
            c.execute(
                "INSERT INTO staging_events("
                "event_id,ts_enqueued,key,value,unit,fuente,epistemic_kind,"
                "meta,derived_from,session_id,status"
                ") VALUES(?,?,?,?,?,?,?,?,?,?,'pending')",
                (eid, ts_now, key, val_enc, unit, source.strip(), epistemic_kind,
                 meta_enc, df_enc, session_id),
            )
            c.execute("COMMIT")
            return eid
        except Exception:
            c.execute("ROLLBACK")
            raise

    def get_staging_event(self, event_id):
        """Devuelve el evento de staging `event_id` decodificado, o `None` si no existe."""
        r = self.conn.execute(
            "SELECT * FROM staging_events WHERE event_id=?", (event_id,)
        ).fetchone()
        return self._staging_row_to_dict(r) if r is not None else None

    def list_staging(self, status="pending", limit=100):
        """Lista eventos de staging filtrados por `status` (`None` = todos), en orden FIFO (`seq`)."""
        lim = max(1, int(limit))
        if status is None:
            rows = self.conn.execute(
                "SELECT * FROM staging_events ORDER BY seq ASC LIMIT ?", (lim,)
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM staging_events WHERE status=? ORDER BY seq ASC LIMIT ?",
                (status, lim),
            ).fetchall()
        return [self._staging_row_to_dict(r) for r in rows]

    def make_promote_batch_proposal(self, batch_ids, *, author="humano",
                                    reason="consolidacion offline de lote de ingesta"):
        """Crea una propuesta gobernada `accion_gobernada:<hash>` vinculada exactamente a `batch_ids`."""
        norm_ids = sorted({str(x).strip() for x in (batch_ids or []) if str(x).strip()})
        if not norm_ids:
            raise ValueError("batch_ids must not be empty")
        digest = hashlib.sha256(
            json.dumps(norm_ids, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ).hexdigest()[:16]
        return self.propose_governed_action(
            "promote_batch",
            f"staging_batch:{digest}",
            author=author,
            reason=reason,
            payload={"batch_ids": norm_ids},
        )

    def _staging_key_protected_reason(self, key):
        from .agent_policy import (
            _esqueleto,
            _norm_key_guard,
            _remove_invisibles,
            key_hygiene_violation,
        )
        inner = strip_private_prefix(key)
        skel = _esqueleto(_remove_invisibles(_norm_key_guard(inner)))
        if skel.startswith(self._STAGING_PROTECTED_KEY_PREFIXES):
            return "reserved_governance_namespace"
        hyg = key_hygiene_violation(key)
        if hyg is not None:
            return f"key_hygiene:{hyg}"
        return None

    def _validate_and_consume_batch_quorum_in_tx(self, quorum_receipt, requested_ids, author):
        """Verifica en-transacción un `quorum_receipt` (`accion_gobernada:<hash>`) y lo consume (CAS)."""
        if isinstance(quorum_receipt, dict):
            proposal_hash = quorum_receipt.get("hash_propuesta")
        elif isinstance(quorum_receipt, str):
            proposal_hash = quorum_receipt.strip()
        else:
            proposal_hash = None
        if not proposal_hash:
            raise PermissionError("invalid quorum_receipt format (expected proposal_hash)")

        pend = self._action_governed(proposal_hash)
        if pend is None:
            raise PermissionError("quorum_receipt does not reference an existing governed action")
        val = dict(pend.get("value") or {})
        if val.get("tipo_accion") != "promote_batch":
            raise PermissionError("quorum_receipt action_type mismatch (expected 'promote_batch')")
        state = val.get("estado")
        if state == "ejecutada":
            raise PermissionError("quorum_receipt already consumed (replay denied)")
        if state != "aprobada":
            raise PermissionError(f"quorum_receipt is not approved (estado={state!r})")

        quorum = int(val.get("quorum") or 1)
        votes = dict(val.get("votos") or {})
        if len(votes) < quorum:
            raise PermissionError("quorum_receipt has insufficient validator votes")

        expected_hash = self._hash_proposal_action_governed(val)
        if val.get("hash_propuesta") != expected_hash:
            raise PermissionError("quorum_receipt proposal hash integrity mismatch")

        approved_ids = sorted(
            str(x).strip() for x in ((val.get("payload") or {}).get("batch_ids") or [])
        )
        req_sorted = sorted(str(x).strip() for x in requested_ids)
        if approved_ids != req_sorted:
            raise PermissionError("quorum_receipt batch_ids mismatch (bound to a different batch)")

        # Consumir el recibo dentro de la MISMA transacción BEGIN IMMEDIATE (anti-replay atómico).
        c = self.conn
        gov_key = GOVERNED_ACTION_PREFIX + proposal_hash
        cur_max_key = c.execute(
            "SELECT COALESCE(MAX(version),0) FROM facts WHERE key=?", (gov_key,)
        ).fetchone()[0]
        if cur_max_key != pend["version"]:
            raise PermissionError("concurrent modification on governed action receipt")

        new_val = dict(val)
        new_val["estado"] = "ejecutada"
        new_val["ejecutada_por"] = author or "monitor"
        new_val["ts_ejecutada"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        ver_gov = c.execute("SELECT COALESCE(MAX(version),0)+1 FROM facts").fetchone()[0]
        meta_gov = {"tipo": "accion_gobernada"}
        c.execute(
            "INSERT INTO facts(version,key,value,unit,verified,authority,stale,fuente,meta,derived_from) "
            "VALUES(?,?,?,?,0,0,0,?,?,'{}')",
            (ver_gov, gov_key, _enc(new_val), "", "monitor", _enc(meta_gov)),
        )
        self._log(ver_gov, gov_key, new_val, "", False, "monitor",
                  derived_from={}, authority=0, meta=meta_gov, session_id=author or "monitor")
        self._append_log("accion_gobernada.ejecutada", val.get("objetivo", ""), 0, {
            "pv": PAYLOAD_VER,
            "op": "accion_gobernada.ejecutada",
            "sid": author or "monitor",
            "data": {"tipo_accion": "promote_batch", "objetivo": val.get("objetivo", "")},
        })
        return proposal_hash

    def promote_batch(self, batch_ids, *, actor_channel="gobernanza", quorum_receipt=None,
                      verifier=None, author="operador", session_id=None,
                      on_intra_batch_conflict="reject_both"):
        """Consolida atómicamente un lote de `staging_events` a `facts` (`verified=1, authority=1`).

        Garantías:
          - Frontera de canal (`AGENT_OPS` / `vsock` / `agente` -> `PermissionError` inmediato).
          - Hechos `contingent` (`mcp:*` / externos) exigen `quorum_receipt` aprobado y vinculado a
            `batch_ids` (`I11`); hechos `deducible` exigen `verifier(ev, mem)` determinista.
          - Una sola transacción `BEGIN IMMEDIATE ... COMMIT` sobre `staging_events`, `facts`,
            `lineage` y `facts_log`, con un único `_anchor()` fuera del lock tras `COMMIT`.
          - Orden topológico intra-lote (`ev_1 -> ev_2`), detección de ciclos y manejo determinista
            de colisiones de `key` intra-lote (`reject_both` por defecto anti-ambigüedad `H3`, o
            `supersede_fifo` con `_invalidate_descendants` + baja de `authority`).
          - Re-chequeo TOCTOU dentro del lock: higiene/namespaces reservados, `_is_sentinel` (`I12`)
            y `_denylist_match` (`I13`, invalidando caché en RAM para ver `T-Delete` concurrentes).
        """
        import heapq

        if not isinstance(actor_channel, str):
            raise PermissionError("actor_channel must be an explicit governance channel string")
        ch_norm = actor_channel.strip().lower()
        if ch_norm in self._STAGING_AGENT_CHANNELS or ch_norm not in self._STAGING_GOVERNANCE_CHANNELS:
            raise PermissionError(
                f"promote_batch is denied for channel {actor_channel!r} (GOVERNANCE_OPS only)"
            )
        if on_intra_batch_conflict not in ("reject_both", "supersede_fifo"):
            raise ValueError("on_intra_batch_conflict must be 'reject_both' or 'supersede_fifo'")
        if not isinstance(batch_ids, (list, tuple)) or not batch_ids:
            raise ValueError("batch_ids must be a non-empty list of event_ids")

        req_ids = []
        seen_req = set()
        for raw_id in batch_ids:
            if not isinstance(raw_id, str) or not raw_id.strip():
                raise ValueError("each batch_id must be a non-empty string")
            s_id = raw_id.strip()
            if s_id not in seen_req:
                seen_req.add(s_id)
                req_ids.append(s_id)

        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        committed = []
        rejected = []
        skipped = []
        log_advanced = False
        try:
            # Invalidar caché en RAM de revocaciones para observar cualquier T-Delete cometido
            # entre enqueue_staging y este BEGIN IMMEDIATE (incluso desde otra conexión SQLite).
            self._revocaciones_cache = None
            ts_now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

            def _mark_rejected(ev_id, key_name, reason):
                c.execute(
                    "UPDATE staging_events SET status='rejected', reject_reason=?, ts_resolved=? "
                    "WHERE event_id=?",
                    (reason, ts_now, ev_id),
                )
                rejected.append({"event_id": ev_id, "key": key_name, "reason": reason})

            # 1) Si se entregó un quorum_receipt, validarlo y consumirlo atómicamente contra req_ids.
            consumed_receipt_id = None
            if quorum_receipt is not None:
                consumed_receipt_id = self._validate_and_consume_batch_quorum_in_tx(
                    quorum_receipt, req_ids, author
                )
                log_advanced = True

            # 2) Cargar eventos pendientes del lote en orden de seq.
            pending_rows = []
            for eid in req_ids:
                row = c.execute(
                    "SELECT * FROM staging_events WHERE event_id=?", (eid,)
                ).fetchone()
                if row is None or row["status"] != "pending":
                    skipped.append(eid)
                else:
                    pending_rows.append(row)
            pending_rows.sort(key=lambda r: (r["seq"], r["event_id"]))

            if not pending_rows:
                head_row = c.execute("SELECT v FROM hcma_meta WHERE k='last_log_hash'").fetchone()
                head_hash = head_row[0] if head_row else ""
                c.execute("COMMIT")
                if log_advanced:
                    self._anchor()
                return {
                    "promoted": [],
                    "rejected": [],
                    "skipped": skipped,
                    "receipt_hash": head_hash,
                }

            # 3) Colisiones intra-lote de la misma key.
            by_key_rows = {}
            for r in pending_rows:
                by_key_rows.setdefault(r["key"], []).append(r)

            surviving_rows = []
            fifo_prev_for_id = {}
            for k_name, grp in by_key_rows.items():
                if len(grp) == 1:
                    surviving_rows.append(grp[0])
                    continue
                if on_intra_batch_conflict == "reject_both":
                    distinct_vals = {(r["value"], r["unit"]) for r in grp}
                    if len(distinct_vals) > 1:
                        for r in grp:
                            _mark_rejected(r["event_id"], k_name, "intra_batch_key_conflict")
                    else:
                        surviving_rows.append(grp[0])
                        for r in grp[1:]:
                            _mark_rejected(r["event_id"], k_name, "intra_batch_duplicate")
                else:  # supersede_fifo: encadenar en orden seq para preservar ux_auth + H7
                    for idx_g, r in enumerate(grp):
                        surviving_rows.append(r)
                        if idx_g > 0:
                            fifo_prev_for_id[r["event_id"]] = grp[idx_g - 1]["event_id"]

            # 4) Orden topológico intra-lote (ev_1 -> ev_2, incluso si batch_ids vino invertido).
            by_id = {r["event_id"]: r for r in surviving_rows}
            last_id_for_key = {}
            for r in surviving_rows:
                last_id_for_key[r["key"]] = r["event_id"]

            indeg = {eid: 0 for eid in by_id}
            adj = {eid: [] for eid in by_id}

            def _add_edge(u_id, v_id):
                if u_id != v_id and v_id not in adj[u_id]:
                    adj[u_id].append(v_id)
                    indeg[v_id] += 1

            self_cycle_ids = set()
            for eid, r in by_id.items():
                if eid in fifo_prev_for_id and fifo_prev_for_id[eid] in by_id:
                    _add_edge(fifo_prev_for_id[eid], eid)
                df_raw = _dec(r["derived_from"])
                for dep_k, dep_ref in (df_raw or {}).items():
                    if dep_k == r["key"] and dep_ref in (eid, "@batch", "@staging", None, 0):
                        self_cycle_ids.add(eid)
                    elif isinstance(dep_ref, str) and dep_ref in by_id:
                        _add_edge(dep_ref, eid)
                    elif dep_ref in ("@batch", "@staging", None, 0) and dep_k in last_id_for_key:
                        target_parent = last_id_for_key[dep_k]
                        if target_parent != eid:
                            _add_edge(target_parent, eid)

            for sc_id in sorted(self_cycle_ids):
                r_sc = by_id.pop(sc_id)
                _mark_rejected(sc_id, r_sc["key"], "intra_batch_lineage_cycle")
                for nxt_id in adj.pop(sc_id, []):
                    if nxt_id in indeg:
                        indeg[nxt_id] -= 1
                indeg.pop(sc_id, None)
                for lst in adj.values():
                    if sc_id in lst:
                        lst.remove(sc_id)

            heap = [
                (by_id[eid]["seq"], eid)
                for eid, deg in indeg.items()
                if deg == 0
            ]
            heapq.heapify(heap)
            ordered_rows = []
            while heap:
                _seq_u, u_id = heapq.heappop(heap)
                ordered_rows.append(by_id[u_id])
                for v_id in adj[u_id]:
                    indeg[v_id] -= 1
                    if indeg[v_id] == 0:
                        heapq.heappush(heap, (by_id[v_id]["seq"], v_id))

            if len(ordered_rows) < len(by_id):
                ordered_ids = {r["event_id"] for r in ordered_rows}
                for eid, r in sorted(by_id.items(), key=lambda kv: kv[1]["seq"]):
                    if eid not in ordered_ids:
                        _mark_rejected(eid, r["key"], "intra_batch_lineage_cycle")

            # 5) Verificación y promoción secuencial dentro del mismo snapshot transaccional.
            promoted_id_to_ver = {}
            promoted_key_to_ver = {}
            rejected_ids = {item["event_id"] for item in rejected}

            for r in ordered_rows:
                eid = r["event_id"]
                k_name = r["key"]
                val = _dec(r["value"])
                unit = r["unit"]
                src = r["fuente"]
                ep_kind = r["epistemic_kind"]
                meta_in = dict(_dec(r["meta"]) or {})
                df_in = dict(_dec(r["derived_from"]) or {})

                prot_reason = self._staging_key_protected_reason(k_name)
                if prot_reason is not None:
                    _mark_rejected(eid, k_name, prot_reason)
                    rejected_ids.add(eid)
                    continue

                if _is_sentinel(val):
                    _mark_rejected(eid, k_name, "sentinel_value")
                    rejected_ids.add(eid)
                    continue

                deny = self._denylist_match(k_name, val, intent=None)
                if deny is not None:
                    _mark_rejected(eid, k_name, "denylist_revoked")
                    rejected_ids.add(eid)
                    continue

                # Resolver referencias de linaje intra-lote (o a staging ya promovido previamente).
                resolved_df = {}
                bad_parent_reason = None
                for dep_k, dep_ref in df_in.items():
                    if isinstance(dep_ref, str) and dep_ref in promoted_id_to_ver:
                        p_key, p_ver = promoted_id_to_ver[dep_ref]
                        if p_key != dep_k:
                            bad_parent_reason = "parent_key_mismatch"
                            break
                        resolved_df[dep_k] = p_ver
                    elif isinstance(dep_ref, str) and dep_ref in rejected_ids:
                        bad_parent_reason = "rejected_parent_in_batch"
                        break
                    elif dep_ref in ("@batch", "@staging", None, 0):
                        if dep_k in promoted_key_to_ver:
                            resolved_df[dep_k] = promoted_key_to_ver[dep_k]
                        else:
                            cur_dep = self.current(dep_k)
                            if cur_dep is not None and cur_dep["verified"] and not cur_dep["stale"]:
                                resolved_df[dep_k] = cur_dep["version"]
                            else:
                                bad_parent_reason = "missing_parent_for_key"
                                break
                    elif isinstance(dep_ref, int) and not isinstance(dep_ref, bool) and dep_ref > 0:
                        resolved_df[dep_k] = dep_ref
                    elif isinstance(dep_ref, str):
                        prev_stg = c.execute(
                            "SELECT key, status, promoted_version FROM staging_events WHERE event_id=?",
                            (dep_ref,),
                        ).fetchone()
                        if (prev_stg is not None and prev_stg["status"] == "promoted"
                                and prev_stg["key"] == dep_k and prev_stg["promoted_version"]):
                            resolved_df[dep_k] = int(prev_stg["promoted_version"])
                        else:
                            bad_parent_reason = "unresolved_staging_parent"
                            break
                    else:
                        bad_parent_reason = "invalid_lineage_ref"
                        break

                if bad_parent_reason is not None:
                    _mark_rejected(eid, k_name, bad_parent_reason)
                    rejected_ids.add(eid)
                    continue

                if self._auto_dependency(k_name, resolved_df) or not self._lineage_ok(resolved_df):
                    _mark_rejected(eid, k_name, "invalid_or_unverified_lineage")
                    rejected_ids.add(eid)
                    continue

                # Regla epistémica I11: contingente exige quorum_receipt; deducible exige verifier.
                ev_view = self._staging_row_to_dict(r)
                ev_view["resolved_derived_from"] = dict(resolved_df)
                if ep_kind == "contingent":
                    if consumed_receipt_id is None:
                        _mark_rejected(eid, k_name, "missing_quorum_receipt")
                        rejected_ids.add(eid)
                        continue
                    if verifier is not None:
                        v_res = verifier(ev_view, self)
                        v_ok, v_why = v_res if isinstance(v_res, tuple) else (bool(v_res), "verifier_failed")
                        if not v_ok:
                            _mark_rejected(eid, k_name, v_why or "verifier_failed")
                            rejected_ids.add(eid)
                            continue
                    promoted_source = "promocion:humano"
                else:  # deducible
                    if verifier is None:
                        _mark_rejected(eid, k_name, "missing_deterministic_verifier")
                        rejected_ids.add(eid)
                        continue
                    v_res = verifier(ev_view, self)
                    v_ok, v_why = v_res if isinstance(v_res, tuple) else (bool(v_res), "verifier_failed")
                    if not v_ok:
                        _mark_rejected(eid, k_name, v_why or "verifier_failed")
                        rejected_ids.add(eid)
                        continue
                    promoted_source = src if (src in TRUSTED_SOURCES and (src not in ("calculator", "calculadora") or resolved_df)) else "tabla"

                # Upsert canónico en facts + lineage + facts_log (I1, I2, I3, I4, H7).
                cur = self.current(k_name)
                if (cur is not None and cur["value"] == val and cur["unit"] == unit
                        and cur["derived_from"] == resolved_df):
                    version = cur["version"]
                else:
                    version = c.execute("SELECT COALESCE(MAX(version),0)+1 FROM facts").fetchone()[0]
                    self._invalidate_descendants(k_name, cause_key=k_name, cause_version=version)
                    c.execute("UPDATE facts SET authority=0 WHERE key=? AND authority=1", (k_name,))
                    meta_out = dict(meta_in)
                    meta_out.update({
                        "tipo": "promocion_lote",
                        "staging_id": eid,
                        "origen_fuente": src,
                        "epistemic_kind": ep_kind,
                        "promovido_por": author,
                    })
                    if consumed_receipt_id is not None:
                        meta_out["quorum_receipt"] = consumed_receipt_id
                    c.execute(
                        "INSERT INTO facts("
                        "version,key,value,unit,verified,authority,stale,fuente,meta,derived_from"
                        ") VALUES(?,?,?,?,1,1,0,?,?,?)",
                        (version, k_name, _enc(val), unit, promoted_source,
                         _enc(meta_out), _enc(resolved_df)),
                    )
                    for dk, dv in resolved_df.items():
                        c.execute(
                            "INSERT INTO lineage(child_version,dep_key,dep_version) VALUES(?,?,?)",
                            (version, dk, dv),
                        )
                    self._log(version, k_name, val, unit, True, promoted_source,
                              derived_from=resolved_df, authority=1, meta=meta_out,
                              session_id=session_id or r["session_id"])
                    log_advanced = True

                promoted_id_to_ver[eid] = (k_name, version)
                promoted_key_to_ver[k_name] = version
                committed.append({"event_id": eid, "key": k_name, "version": version})

            head_row = c.execute("SELECT v FROM hcma_meta WHERE k='last_log_hash'").fetchone()
            head_hash = head_row[0] if head_row else ""
            for item in committed:
                c.execute(
                    "UPDATE staging_events SET status='promoted', promoted_version=?, "
                    "receipt_hash=?, ts_resolved=? WHERE event_id=?",
                    (item["version"], head_hash, ts_now, item["event_id"]),
                )

            c.execute("COMMIT")
        except Exception:
            c.execute("ROLLBACK")
            raise

        if log_advanced:
            self._anchor()
        return {
            "promoted": committed,
            "rejected": rejected,
            "skipped": skipped,
            "receipt_hash": head_hash,
        }

    # ── ancla externa (P0 A1) ──────────────────────────────────────────────────
    def _anchor(self):
        """Publish (seq, head_hash) to the external anchor if configured. Best effort: report an unwritable anchor to stderr without breaking the main operation."""
        if not self.anchor_path:
            return False
        try:
            from .public_anchor import PublicAnchor
            seq = self.conn.execute("SELECT COALESCE(MAX(seq),0) FROM facts_log").fetchone()[0]
            head = self.conn.execute("SELECT v FROM hcma_meta WHERE k='last_log_hash'").fetchone()
            head = head[0] if head else ""
            PublicAnchor(self.anchor_path).anchor(seq, head)
            return True
        except Exception as e:
            import sys
            print(f"⚠️ external anchor was not written ({self.anchor_path}): {e}", file=sys.stderr)
            return False

    def _anchor_status(self):
        """Return the external anchor status relative to the store, or None if no anchor is configured."""
        if not self.anchor_path:
            return None
        try:
            from .public_anchor import PublicAnchor
            a = PublicAnchor(self.anchor_path)
            _inputs, integra = a.read()
            last = a.latest()
            seq_max = self.conn.execute("SELECT COALESCE(MAX(seq),0) FROM facts_log").fetchone()[0]
            head = self.conn.execute("SELECT v FROM hcma_meta WHERE k='last_log_hash'").fetchone()
            head = head[0] if head else ""
            anchor_seq = last.get("seq") if last else None
            anchor_head = last.get("head_hash") if last else None
            # H-003: vincular la cadena local a la referencia externa. Si el store alcanza (o
            # supera) el seq anclado, el hash del store EN ESE seq debe coincidir con el ancla.
            # Si no coincide, la historia previa fue recomputada/divergida aunque la cola se haya
            # re-extendido por encima del ancla (una truncación + re-escritura es indetectable por
            # el solo chequeo `truncada`, que solo mira seq_max < ancla_seq).
            store_head_at_anchor = None
            if anchor_seq is not None:
                row = self.conn.execute(
                    "SELECT hash FROM facts_log WHERE seq=?", (int(anchor_seq),)).fetchone()
                store_head_at_anchor = row[0] if row else None
            desvinculada = bool(anchor_head is not None and store_head_at_anchor is not None
                                and store_head_at_anchor != anchor_head)
            # H1 (firma del ancla): si una clave pública está configurada, la firma del head se
            # EXIGE. Congela el checkpoint (seq, head_hash) del store; un escritor del store+ancla
            # no puede forjarla sin la privada offline. Si el store diverge en el seq firmado
            # (historia recomputada), queda `firma_desvinculada`.
            signature = a.signed_head()
            signature_seq = signature.get("seq")
            signature_head = signature.get("head_hash")
            detached_signature = False
            if signature.get("esperado") and signature.get("presente") and signature.get("valida"):
                if signature_seq is not None:
                    row = self.conn.execute(
                        "SELECT hash FROM facts_log WHERE seq=?", (int(signature_seq),)).fetchone()
                    store_head_at_signature = row[0] if row else None
                    detached_signature = bool(store_head_at_signature is None
                                              or store_head_at_signature != signature_head)
            return {"integra": integra, "ancla_seq": anchor_seq, "ancla_head": anchor_head,
                    "store_seq": seq_max, "store_head": head,
                    "store_head_at_anchor": store_head_at_anchor,
                    "truncada": bool(last and seq_max < int(last.get("seq", 0))),
                    "desvinculada": desvinculada,
                    "firma_esperada": signature.get("esperado"),
                    "firma_presente": signature.get("presente"),
                    "firma_valida": signature.get("valida"),
                    "firma_seq": signature_seq,
                    "firma_head": signature_head,
                    "firma_error": signature.get("error"),
                    "firma_desvinculada": detached_signature}
        except Exception as e:
            return {"error": str(e)}

    def close(self):
        if getattr(self, "read_only", False):
            # Read-only dashboard/audit mode neither anchors nor checkpoints. Closing without
            # touching the store avoids a MAX(seq) query and failed checkpoint on each read.
            self.conn.close()
            return
        self._anchor()
        try:
            self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except Exception:
            pass
        self.conn.close()
