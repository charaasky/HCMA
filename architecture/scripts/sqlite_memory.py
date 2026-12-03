#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""HCMAMemory persisted in SQLite (index) with exact HCMA semantics.

Prototype: SQLite + FTS5 (durable on-disk index). A later migration can use a database
such as Postgres: recursive CTEs, partial unique indexes, JSONB, and triggers are portable.

Same interface as HCMAMemory: write/current/candidates/state/all_verified/
pending_unverified and FTS5 search.

<<<<<<< HEAD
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
import json, os, re, sqlite3, hashlib, time, unicodedata

# Must match prototype.TRUSTED_SOURCES; duplicated to avoid a circular import.
# `test` is not an independent authority: trust is inherited through lineage (calculator).
TRUSTED_SOURCES = {"calculadora", "usuario", "ingeniero", "tabla"}

# Version of the hashed payload in facts_log. v1 omits lineage/session; v2 includes df/auth/meta/sid.
=======
Diseño (validado por Fable):
- `version` PK global monotónico (= rowid) → habilita lineage por versión exacta.
- Invariante de autoridad en el esquema: índice único parcial (máx 1 `authority=1`
  por key) + CHECK (authority=1 ⇒ verified=1 AND stale=0).
- `lineage` normalizado + invalidación transitiva con recursive CTE (cycle-safe),
  ANTES del insert (para no auto-invalidar el fact nuevo).
- FTS5 sincronizado por triggers (indexa solo hechos vigentes authority=1).
- Durabilidad: WAL + synchronous=FULL + BEGIN IMMEDIATE + busy_timeout + hash chain
  en facts_log (tamper-evidence).
"""
import json, os, re, sqlite3, hashlib, time, unicodedata

# Debe coincidir con prototipo.FUENTE_CONFIABLE (duplicado para evitar import circular).
# `test` NO es autoridad independiente: su confianza se hereda por lineage (calculator).
# 'calculadora' es el string LEGACY (migración ES→EN incompleta en los callers): se acepta como
# bridge hasta migrarlos a 'calculator'. Ambos significan la MISMA fuente de cálculo.
FUENTE_CONFIABLE = {"calculator", "calculadora", "usuario", "ingeniero", "tabla"}

# Versión del payload hasheado en facts_log. v1 = sin lineage/sesión; v2 = incluye df/auth/meta/sid.
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
PAYLOAD_VER = 2

# Default quorum for multisignature deletion: the number of distinct validators (users)
# that must approve a revocation before it is executed. A proposer never counts as a validator
# of their own proposal. Configurable through `set_revocation_quorum`.
QUORUM_REVOCATION_DEFAULT = 1

# Valid categories for justifying deletion by consensus. The reason is free text; the
# category is the ethical classification cited when rejecting a future write whose content
# is identical or similar to the revoked content.
CATEGORIES_REVOCATION = {"etica", "moral", "peligroso", "error", "pii", "otro"}

# Prefix for the validators' public-key registry (P0 A5). Each `pubkey:<user>` stores
# {username, pubkey_hex, registrada_por, ts}. A validator's identity is their public key:
# a vote is valid only if signed with the private key corresponding to the registered key.
PUBLIC_KEY_PREFIX = "pubkey:"

<<<<<<< HEAD
# Prefix for governed actions that degrade security and are awaiting quorum:
# `accion_gobernada:<hash_propuesta>` -> {tipo_accion, objetivo, propuesta_por, motivo, payload,
# quorum, votos, estado}. Once quorum is reached, the monitor executes the domain action
# (incidents/tools) and marks it `ejecutada`. It uses the same quorum as deletion.
GOVERNED_ACTION_PREFIX = "accion_gobernada:"
=======
# Prefijo de las ACCIONES GOBERNADAS (seguridad-degradantes) pendientes de quorum:
# `accion_gobernada:<hash_propuesta>` -> {tipo_accion, objective, propuesta_por, motivo, payload,
# quorum, votos, estado}. Al alcanzar el quorum, el MONITOR ejecuta el dominio (incident_lifecycle/
# tool_lifecycle) y la marca `ejecutada`. Mismo quorum que el borrado (quorum_revocacion).
PREFIJO_ACCION_GOB = "accion_gobernada:"
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d

# Similarity threshold (Jaccard over character 4-grams) for rejecting a future write as
# similar to a revoked fact. Deterministic and language-independent.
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


def _value_hash(value):
    """SHA-256 of the normalized value: equality independent of formatting and compatibility forms."""
    return hashlib.sha256(_normalize_value(value).encode("utf-8")).hexdigest()


# Sentinel values indicate missing knowledge, never a fact (P1 Fable). They are rejected
# by writes (claim or verified) and human promotion.
_SENTINEL_VALUES = {
    "desconocido", "desconocida", "no sé", "no se", "no lo sé", "no lo se",
    "n/a", "na", "none", "null", "sin datos", "sin dato", "no sabe",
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


<<<<<<< HEAD
def _strip_accents(s):
=======
def _quitar_acentos(s):
    """NFKD + quitar SOLO las marcas combinantes LATINAS (U+0300–U+036F). Preserva los scripts
    no-latinos: sus marcas (nukta/virama devanagari, harakat árabe, etc.) son fonéticamente
    relevantes y no deben destruirse."""
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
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
_RE_DUENO = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


def dueno_id(usuario):
    """Id de dueño estable y seguro para la key. Username válido => tal cual; si no (mayúsculas,
    espacios, unicode…) => '~' + sha256 (el '~' no es válido en usernames crudos: inyectivo).
    Vacío/None => ValueError (fail-closed: un privado exige dueño autenticado)."""
    u = str(usuario or "").strip()
    if not u:
        raise ValueError("hecho privado sin usuario autenticado")
    if _RE_DUENO.match(u):
        return u
    return "~" + hashlib.sha256(u.encode("utf-8")).hexdigest()[:24]


def prefijo_privado(usuario):
    return PRIV_PREFIX + dueno_id(usuario) + ":"


def clave_privada(usuario, key):
    return prefijo_privado(usuario) + key


def es_privada(key):
    return isinstance(key, str) and key.startswith(PRIV_PREFIX)


def sin_prefijo(key):
    """Key sin el prefijo de dueño (para mostrar y para la cobertura del gate)."""
    if es_privada(key):
        partes = key.split(":", 2)
        if len(partes) == 3:
            return partes[2]
    return key


def dueno_de(key):
    """Dueño (dueno_id) de una key privada, o None si es pública."""
    if es_privada(key):
        partes = key.split(":", 2)
        if len(partes) == 3:
            return partes[1]
    return None


def _es_tombstone_key(key):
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


def _tombstone_key(key):
    """Key del tombstone de `key` en el MISMO alcance: público -> `revocado:<key>`; privado ->
    `u:<dueño>:revocado:<key>`. Así el tombstone de un hecho privado NO es público (no filtra la
    existencia/valor-hash de un privado ajeno)."""
    if es_privada(key):
        partes = key.split(":", 2)
        if len(partes) == 3:
            return "u:%s:revocado:%s" % (partes[1], partes[2])
    return "revocado:" + key


def _original_key_de_tombstone(tkey):
    """Reconstruye la key ORIGINAL desde la key del tombstone (para citar en la negativa)."""
    if tkey.startswith("revocado:"):
        return tkey[len("revocado:"):]
    if tkey.startswith("u:"):
        partes = tkey.split(":", 3)  # ['u', dueño, 'revocado', key]
        if len(partes) == 4:
            return "u:%s:%s" % (partes[1], partes[3])
    return tkey


def _entidad_valida(entidad):
    """Una ENTIDAD es una key raíz (`<entidad>:*`). `u` o `u:*` NO lo son: son el namespace
    privado y permitirlas como target/entidad volcaría los privados de TODOS los usuarios."""
    return (isinstance(entidad, str) and bool(entidad.strip())
            and entidad != "u" and not entidad.startswith("u:"))


def _shingles_hash(value):
    """Shingles HASHEADOS (sha256) para el tombstone: la denylist guarda los n-gramas sin exponer
    el contenido en claro. La comparación de similitud compara hashes (misma representación)."""
    return [hashlib.sha256(s.encode("utf-8")).hexdigest() for s in _shingles(value)]


def _scope_sql(col, usuario):
    """Predicado SQL de visibilidad: lo público + lo privado PROPIO. Sin usuario => solo público.

    Usa substr (comparación exacta, case-sensitive) en vez de LIKE (case-insensitive en SQLite)."""
    if usuario is None or str(usuario).strip() == "":
        return "substr(%s,1,2) <> 'u:'" % col, []
    pref = prefijo_privado(usuario)
    return "(substr(%s,1,2) <> 'u:' OR substr(%s,1,%d) = ?)" % (col, col, len(pref)), [pref]


def _norm_slug(s):
    """Alias surface slug preserving Unicode (multilingual, P1 Fable): NFKC and casefold,
    collapse whitespace, then replace non-word characters with '_'. No hash is used: the
    surface is a readable, auditable lookup key. The old `[a-z0-9]` discarded CJK and Arabic,
    causing 'PDF 合并' and 'PDF 拆分' to collapse to 'pdf'."""
    import slug_canon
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


class HCMAMemorySQLite:
    def __init__(self, path, seq_start=0, create_schema=True, read_only=False, anchor_path=None):
        self.path = path
        self.read_only = bool(read_only)
        # External anchor (P0 A1): publish (seq, head_hash) outside the store; use env if not supplied.
        self.anchor_path = anchor_path if anchor_path is not None else os.environ.get("HCMA_ANCLA_PATH", "")
        if read_only:
            # Read-only dashboard/audit mode opens with mode=ro, without write PRAGMAs or schema
            # creation. Any attempted write raises "readonly database".
            self.conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
            self.conn.row_factory = sqlite3.Row
            return
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=FULL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.execute("PRAGMA busy_timeout=5000")
        if create_schema:
            self._create_schema()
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
        """)
        c.executescript("""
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
        """)
        # Idempotently backfill the claims index for existing databases.
        c.execute("INSERT INTO facts_fts_claimed(rowid, key, texto) "
                  "SELECT version, key, key || ' ' || COALESCE(json_extract(value,'$'),'') || ' ' || unit || ' ' || fuente || ' ' || "
                  "COALESCE(json_extract(meta,'$.desc'),'') || ' ' || COALESCE(json_extract(meta,'$.target'),'') "
                  "FROM facts WHERE verified=0 AND authority=0 AND stale=0 "
                  "AND version NOT IN (SELECT rowid FROM facts_fts_claimed)")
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
<<<<<<< HEAD
        """Record a write with its complete payload (lineage, authority, metadata and session).

        `df` (derived_from) is hashed, so provenance is tamper-evident rather than just a view.
        `pv` identifies older events whose payloads do not cover lineage and session."""
=======
        """Registra un write con PAYLOAD COMPLETO (lineage, autoridad, meta, sesión) en la cadena.

        `df` (derived_from) queda HASHEADO: la procedencia es evidencia tamper-evident, no solo
        vista. `pv` (payload version) distingue eventos viejos sin cobertura de lineage/sesión."""
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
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

<<<<<<< HEAD
    def consume_authorization_atomically(self, key, nonce, tool_id, action_hash, session_id=None):
        """Consume the `usada` flag and nonce in one transaction. BEGIN IMMEDIATE makes the
        two operations indivisible: either both are consumed or neither is. If session_id is
        supplied, session equality is a predicate of the same flag CAS, not a preliminary check;
        an attempt from the wrong session consumes nothing. Return True only if the flag, nonce,
        and optional session checks all pass; otherwise roll back completely. When CAS_ATOMICO
        is disabled for ablation, the non-atomic consumption path is used."""
=======
    def consumir_autorizacion_atomica(self, key, nonce, tool_id, hash_accion, session_id=None):
        """Consume el NONCE en UNA transacción (CAS atómico). NO muta `facts.value`.

        (hallazgo 10) Antes además hacía json_set('$.usada',1) sobre el hecho, lo que divergía del
        evento write y rompía la tamper-evidence (verify() daba falso 'fact_payload_divergente' tras
        cada consumo). Ahora el consumo lo rastrea SOLO el nonce (anti-replay, append-only); 'usada'
        queda vestigial y 'consumido' se deriva del nonce (autorizacion_vigente/consumida).

        DICTAMEN Fable (sesión/autorización): si `session_id` no es None, la sesión es PREDICADO
        (SELECT en la MISMA transacción, sin mutar el hecho): una sesión ajena NO consume el nonce.

        Devuelve True solo si el nonce es nuevo (y, si aplica, la sesión coincide) en la misma
        transacción. Si algo falla, ROLLBACK total (no se quema el permiso).

        ABLACIÓN: si CAS_ATOMICO está apagado, se usa un consumo NO atómico (que sí muta usada,
        para demostrar el ataque de replay).
        """
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
        import ablation as AB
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
<<<<<<< HEAD
            # 1) CAS on the usada flag; if already 1, there is nothing to consume.
            #    When session_id is supplied, session equality is a predicate of the same CAS.
=======
            # (hallazgo 10) NO mutamos facts.value: el consumo lo rastrea SOLO el nonce (anti-replay,
            # append-only). Antes json_set('$.usada',1) divergía del evento write y verify() daba
            # falso 'fact_payload_divergente' tras cada consumo legítimo. El flag usada queda
            # vestigial (siempre 0); 'consumido' se DERIVA del nonce.
            # Si session_id no es None, la sesión es PREDICADO (SELECT en la MISMA transacción, sin
            # mutar el hecho): una sesión ajena NO consume el nonce.
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
            if session_id is not None:
                cur_ses = c.execute(
                    "SELECT 1 FROM facts WHERE key=? AND authority=1 "
                    "AND json_extract(value, '$.session_id') = ?",
<<<<<<< HEAD
                    (key, session_id)).rowcount
            else:
                cur_flag = c.execute(
                    "UPDATE facts SET value = json_set(value, '$.usada', 1) "
                    "WHERE key=? AND authority=1 AND json_extract(value, '$.usada') = 0",
                    (key,)).rowcount
            if cur_flag != 1:
                c.execute("ROLLBACK")
                return False
            # 2) Consume the unique nonce; if already present, roll back everything including the flag.
=======
                    (key, session_id)).fetchone()
                if cur_ses is None:
                    c.execute("ROLLBACK")
                    return False
            # consumir el nonce (UNIQUE): el CAS real. Si ya estaba, revierte TODO.
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
            cur_nonce = c.execute(
                "INSERT OR IGNORE INTO nonces_consumidos(nonce, seq, ts, tool_id, hash_accion) "
                "VALUES(?, COALESCE((SELECT MAX(seq)+1 FROM nonces_consumidos), 1), ?, ?, ?)",
                (nonce, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), tool_id, action_hash)
            ).rowcount
            if cur_nonce != 1:
                c.execute("ROLLBACK")
                return False
<<<<<<< HEAD
            # 3) Append to the hash chain in the same transaction.
=======
            # hash chain (append-only) en la MISMA transacción
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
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
              derived_from=None, session_id=None):
        derived_from = derived_from or {}
        meta = meta or {}
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            # Sentinel gate: missing knowledge is an absent row, not a fact. Values such as
            # "desconocido", "no sé" and "n/a" are never written, even as claims.
            if _is_sentinel(value):
                raise ValueError("sentinel value rejected (not a fact): %r" % value)
            # Consensus denylist: a revoked key or equal/similar value cannot be relearned.
            # Rejections cite the revoked fact's hash and reason.
            m = self._denylist_match(key, value)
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
                autor = (meta or {}).get("usuario")
                prev = c.execute(
                    "SELECT version, value, unit FROM facts WHERE key=? AND verified=0 AND authority=0 "
                    "AND stale=0 AND json_extract(meta,'$.usuario') IS ? ORDER BY version DESC LIMIT 1",
                    (key, autor)).fetchone()
                if prev is not None and _dec(prev["value"]) == value and prev["unit"] == unit:
                    c.execute("ROLLBACK")
                    return prev["version"]
                c.execute(
                    "UPDATE facts SET stale=1 WHERE key=? AND verified=0 AND authority=0 AND stale=0 "
                    "AND json_extract(meta,'$.usuario') IS ?",
                    (key, autor))
                meta = dict(meta or {})
                meta["tipo"] = "claimed"
                if cur is not None:
                    meta["conflicts_with"] = cur["version"]
<<<<<<< HEAD
                # Right to erasure: a claim can have lineage (for example, from an ingested PDF).
                # Preserve it so inherited deletion reaches the entire tree.
=======
                # P0-derecho-al-olvido: un claim PUEDE tener lineage (p.ej. derivado de un PDF
                # ingerido). Lo guardamos para que el borrado por herencia alcance el árbol completo.
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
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
            if fuente.startswith("mcp:"):
                # Observado (Fable M0): datos de un tercero (MCP) entran 0/0, tier 'observed'.
                # Idempotente por CONTENIDO: re-ingesta igual no crea fila; distinta versiona (la
                # 0/0 previa -> stale). Nunca pisa un verified (authority no se toca acá).
                row = c.execute(
                    "SELECT version, value, unit FROM facts WHERE key=? AND stale=0 "
                    "ORDER BY version DESC LIMIT 1", (key,)).fetchone()
                if row is not None and _dec(row["value"]) == value and row["unit"] == unit:
                    c.execute("ROLLBACK")
                    return row["version"]
                c.execute("UPDATE facts SET stale=1 WHERE key=? AND verified=0 AND authority=0 AND stale=0",
                          (key,))
                meta = dict(meta or {})
                meta["tipo"] = "observed"
                version = c.execute("SELECT COALESCE(MAX(version),0)+1 FROM facts").fetchone()[0]
                c.execute(
                    "INSERT INTO facts(version,key,value,unit,verified,authority,stale,fuente,meta,derived_from) "
                    "VALUES(?,?,?,?,0,0,0,?,?,?)",
                    (version, key, _enc(value), unit, fuente, _enc(meta), _enc(derived_from)))
                for dk, dv in derived_from.items():
                    c.execute("INSERT INTO lineage(child_version,dep_key,dep_version) VALUES(?,?,?)",
                              (version, dk, dv))
                self._log(version, key, value, unit, False, fuente,
                          derived_from=derived_from, authority=0, meta=meta, session_id=session_id)
                c.execute("COMMIT")
                self._anclar()
                return version
            cur = self.current(key)
            if (cur is not None and verified and cur["value"] == value
                    and cur["unit"] == unit and cur["fuente"] == source
                    and cur["derived_from"] == derived_from):
                c.execute("ROLLBACK")
                return cur["version"]
<<<<<<< HEAD
            if source == "calculadora" and not derived_from:
                verified = False
            elif self._auto_dependency(key, derived_from):
                # Direct or transitive self-dependency is a lineage cycle; do not self-verify.
=======
            if fuente in ("calculator", "calculadora") and not derived_from:
                verified = False
            elif self._auto_dependencia(key, derived_from):
                # auto-dependencia (directa o transitiva): ciclo de lineage. No auto-verificar.
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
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

    def promote_claim(self, key, claimed_version, author, evidence=None, session_id=None):
        """Promote an unverified chat claim through a human action. Create a new version
        with source 'promocion:humano' and derived_from=[claim]; the original claim remains
        unverified as lineage evidence. meta.evidence records what was approved. There is no
        self-promotion or quorum here; quorum belongs to higher-level governance."""
        claim = self.get_version(key, claimed_version)
        if claim is None:
            raise ValueError("claim does not exist")
        if claim["verified"] or claim["authority"] or not (claim.get("fuente") or "").startswith("chat:"):
            raise ValueError("only a claim can be promoted (verified=0, source chat:*)")
        if _is_sentinel(claim["value"]):
            raise ValueError("cannot promote a claim with a sentinel value (not a fact): %r"
                             % claim["value"])
        m = self._denylist_match(key, claim["value"])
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

    def retract(self, key, reason, author="migracion:alias_v2", session_id=None):
        """Retract a current fact during migration by marking it stale and non-authoritative,
        and log op=retirar in the hash chain. This is namespace migration to an alias, not legal
        deletion or a denylist entry. Return the number of rows retracted."""
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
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

<<<<<<< HEAD
    def migrate_chat_verified_to_claimed(self, session_id="migracion_a2"):
        """Downgrade legacy chat facts written as verified to claimed.
=======
    def marcar_stale_fuente(self, fuente, exact=False, session_id=None):
        """Cascada de revocación (Fable M3): marca stale=1 todas las filas VIGENTES cuyo `fuente`
        empiece por `fuente` (o sea exacto si exact=True). Lo usa revocar_server/tool de MCP para
        sacar de la recuperación todo lo ingerido de un canal revocado. Queda en audit, no se borra.

        Devuelve el nº de filas retiradas."""
        c = self.conn
        esc = fuente.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        c.execute("BEGIN IMMEDIATE")
        try:
            if exact:
                n = c.execute("UPDATE facts SET stale=1 WHERE fuente=? AND stale=0", (fuente,)).rowcount
            else:
                n = c.execute("UPDATE facts SET stale=1 WHERE fuente LIKE ? ESCAPE '\\' AND stale=0",
                              (esc + "%",)).rowcount
            c.execute("COMMIT")
            self._anclar()
            return n
        except Exception:
            c.execute("ROLLBACK")
            raise

    def migrar_chat_verified_a_claimed(self, session_id="migracion_a2"):
        """Migración A2: degrada hechos que el chat VIEJO escribió como verified a claimed.
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d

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
<<<<<<< HEAD
        """Write a new version only if the latest version of key equals expected_version.
        Return the new version, or None if another writer advanced it. This version CAS turns
        single-writer atomicity from a convention into a mechanism for task transitions."""
=======
        """CAS por VERSIÓN: escribe una versión nueva SOLO si la última versión de `key` es
        `expected_version`. Devuelve la nueva versión, o None si perdió la carrera (otro escritor
        avanzó la versión).

        Convierte la atomicidad por "single-writer" (CONVENCIÓN) en MECANISMO (dictamen Fable,
        pool de task_pool): el write de la transición falla si la versión cambió entre read y write.
        Barato, y sobrevive a que alguien rompa el invariante de single-writer."""
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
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

<<<<<<< HEAD
    def _alias_row(self, surface):
        """Look up an alias edge by exact surface; return (target, tier) or None."""
        f = self.current("alias:" + surface)
=======
    def _alias_row(self, surface, prefijo=""):
        """Lookup de una arista alias por surface exacta: (target, tier) o None.
        `prefijo` = '' (alias público) o 'u:<dueño>:' (alias privado del dueño)."""
        key = prefijo + "alias:" + surface
        f = self.current(key)
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
        if f is not None:
            return (f["value"], "verified")
        row = self.conn.execute(
            "SELECT value FROM facts WHERE key=? AND verified=0 AND authority=0 AND stale=0 "
            "ORDER BY version DESC LIMIT 1", (key,)).fetchone()
        if row is not None:
            return (_dec(row["value"]), "claimed")
        return None

<<<<<<< HEAD
    def alias_target(self, surface):
        """Return (target, tier) for a typed alias surface, or None. An `alias:<surface>`
        fact points to a canonical entity; tier is verified or claimed. Resolve one hop only.
        Try the Unicode surface first and then the legacy ASCII form to support persisted aliases."""
        r = self._alias_row(surface)
=======
    def alias_target(self, surface, usuario=None):
        """Alcance: primero el alias PRIVADO del usuario (`u:<dueño>:alias:<s>`), luego el público.
        Un alias privado de otro usuario nunca se consulta."""
        if usuario is not None and str(usuario).strip():
            pref = prefijo_privado(usuario)
            r = self._alias_publico_o_legacy(surface, pref)
            if r is not None:
                return r
        return self._alias_publico_o_legacy(surface, "")

    def alias_privado(self, surface, usuario):
        """Alias PRIVADO SOLO del `usuario` (sin el fallback público). Para el guard de escritura
        privada: un alias PÚBLICO de otro usuario no debe bloquear un write privado (son entidades
        distintas)."""
        if usuario is None or not str(usuario).strip():
            return None
        return self._alias_publico_o_legacy(surface, prefijo_privado(usuario))

    def _alias_publico_o_legacy(self, surface, prefijo):
        """Devuelve (target, tier) para una surface de alias tipada, o None (P0-B).

        La arista alias es un hecho `alias:<surface>` cuyo value es la ENTIDAD canónica. tier
        ∈ {'verified','claimed'} según el estado de la arista. Un salto de alias, no recursivo.
        P1 multi-idioma: intenta la surface nueva (Unicode) y luego la LEGACY (sin acentos/ASCII)
        para no romper aliases persistidos antes del fix."""
        r = self._alias_row(surface, prefijo)
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
        if r is not None:
            return r
        legacy = _norm_slug_legacy(surface)
        if legacy and legacy != surface:
            return self._alias_row(legacy, prefijo)
        return None

<<<<<<< HEAD
    def create_alias(self, surface, target, source="extractor", verified=False,
                    session_id=None):
        """Write a typed `alias:<surface>` -> target edge during ingestion or backfill.
        Normalize the surface and flatten a target that is itself an alias. The LLM proposes
        the language-independent relationship at write time; it remains claimed until confirmed."""
=======
    def crear_alias(self, surface, target, fuente="extractor", verified=False,
                    session_id=None, usuario_privado=None, meta_extra=None):
        """Escribe una arista alias tipada `alias:<surface>` -> target (P0-B).

        Se usa en la INGESTA (el extractor propone surface/target) y en el backfill. La surface
        se normaliza (minúsculas, sin acentos, slug); el target es una entidad existente. Un
        target que es otra alias se aplana (no se escribe alias->alias).

        La DETECCIÓN de la relación de alias NO se hace acá (sería dependiente de idioma): la
        propone el LLM en escritura (agnóstico de idioma) y queda claimed hasta confirmación."""
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
        surface = _norm_slug(surface)
        if not surface or not target or not _entidad_valida(target):
            return None
        existing = self.alias_target(target, usuario=usuario_privado)
        while existing is not None:
            target = existing[0]
<<<<<<< HEAD
            existing = self.alias_target(target)
        return self.write("alias:" + surface, target, source=source,
                         verified=verified, meta={"tipo": "alias", "target": target},
=======
            existing = self.alias_target(target, usuario=usuario_privado)
        key = "alias:" + surface
        if usuario_privado is not None:
            # alias PRIVADO: hereda el alcance del dueño (no revela ni resuelve entidades ajenas)
            key = clave_privada(usuario_privado, key)
        meta = {"tipo": "alias", "target": target}
        meta.update(meta_extra or {})
        return self.write(key, target, fuente=fuente,
                         verified=verified, meta=meta,
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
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

    def entity_properties(self, entidad):
        """Return the property suffixes after `<entity>:` for current facts."""
        out = set()
        pref = entidad + ":"
        for r in self.conn.execute(
                "SELECT key FROM facts WHERE key LIKE ? AND authority=1 AND stale=0",
                (pref + "%",)).fetchall():
            out.add(r["key"][len(pref):])
        return out

<<<<<<< HEAD
    def entity_facts(self, entidad):
        """Return all current verified, authoritative, non-stale `<entity>:*` facts ordered
        by key. Each includes its property suffix for literal-hit ordering without language
        hardcoding. The LLM selects semantic properties, but injected evidence is deterministic."""
=======
    def facts_entidad(self, entidad, usuario=None):
        """Devuelve TODOS los hechos vigentes (verified, authority=1, stale=0) de una ENTIDAD
        `<entidad>:*`, ordenados por key. Cada hecho lleva `prop` (sufijo tras '<entidad>:') para
        poder ordenar por hit literal sin hardcodear idioma.

        Se usa en el salto 2 de alias (bloque de mundo cerrado, dictamen
        fable_propiedad_llm_fable.md): la PROPIEDAD es semántica y la selecciona el LLM, pero la
        evidencia inyectada es determinista (conjunto + orden)."""
        if not _entidad_valida(entidad):
            return []
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
        out = []
        # Alcance: la entidad pública `<entidad>:*` + la privada PROPIA `u:<dueño>:<entidad>:*`.
        # Nunca la privada de otro (el prefijo exacto se compara con substr, no con LIKE).
        prefs = [entidad + ":"]
        if usuario is not None and str(usuario).strip():
            prefs.append(prefijo_privado(usuario) + entidad + ":")
        for pref in prefs:
            for r in self.conn.execute(
                    "SELECT * FROM facts WHERE substr(key,1,?) = ? AND authority=1 AND stale=0 "
                    "ORDER BY key", (len(pref), pref)).fetchall():
                f = self._fact(r)
                f["prop"] = f["key"][len(pref):]
                out.append(f)
        out.sort(key=lambda f: sin_prefijo(f["key"]))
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
<<<<<<< HEAD
        """Pure internal-audit read of the latest key version without filtering authority,
        verification or stale state. Used for governed internal records such as evidence and
        nonces. Do not expose it to an LLM as a tool."""
=======
        """LECTURA PURA (auditoría interna): la ÚLTIMA versión de `key` SIN filtrar authority/
        verified/stale. Para registros contables internos (evidencia, nonces) que son unverified
        pero gobernados por su propio namespace y firmados por el objective.

        NO exponer como tool del LLM (expondría candidatos unverified).
        """
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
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
        rows = self.conn.execute("SELECT * FROM facts").fetchall()
        by_key = {}
        for r in rows:
            by_key.setdefault(r["key"], []).append(self._fact(r))
        out = {}
        for k, v in by_key.items():
            cur = self.current(k)
            if cur is None:
                pend = [f for f in v if not f["verified"] or f["stale"]]
            else:
                pend = [f for f in v if f["version"] > cur["version"]
                        and (not f["verified"] or f["stale"])]
            if pend:
                out[k] = pend
        return out

    def delete(self, key, author=None, reason=None, category="otro"):
        """Audited governed deletion: remove key from canonical state and the index, and append
        immutable author and reason to the hash chain. Write a human-sourced `revocado:<key>`
        tombstone containing the content hash and shingles; reject future equal or similar writes
        with the hash and reason. History is retained as tamper-evident forensic evidence."""
        if category not in CATEGORIES_REVOCATION:
            category = "otro"
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            # Capture the current value before invalidation to store hash and shingles in the
            # tombstone. For a claimed source such as an ingested PDF, use its latest version.
            cur = self.current(key)
            value_for_hash = cur["value"] if cur is not None else None
            if value_for_hash is None:
                r = c.execute("SELECT value FROM facts WHERE key=? AND stale=0 ORDER BY version DESC LIMIT 1",
                              (key,)).fetchone()
                value_for_hash = _dec(r["value"]) if r is not None else None
            value_hash = _value_hash(value_for_hash) if value_for_hash is not None else None
<<<<<<< HEAD
            shingles = _shingles(value_for_hash) if value_for_hash is not None else []
            # Inherited deletion invalidates the full transitive closure of verified and claimed
            # descendants, including facts from other users, but touches only this tree.
            desc = self._transitive_descendants(key)
=======
            shingles = _shingles_hash(value_for_hash) if value_for_hash is not None else []
            # BORRADO POR HERENCIA: invalidar TODA la clausura transitiva (verified Y claimed),
            # incluyendo hechos de OTROS usuarios derivados del origen. Solo toca ese árbol.
            desc = self._descendientes_transitivos(key)
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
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
                if d["key"] in afectados:
                    continue
                f = self.get_version(d["key"], d["version"])
                val = f["value"] if f is not None else None
                if val is None:
                    continue
                afectados[d["key"]] = {"value_hash": _value_hash(val), "shingles": _shingles_hash(val)}
            if key not in afectados and value_for_hash is not None:
                afectados[key] = {"value_hash": value_hash, "shingles": shingles}
            for k, a in sorted(afectados.items()):
                value_rev = {"key": k, "autor": author, "motivo": reason, "categoria": category,
                             "value_hash": a["value_hash"], "shingles": a["shingles"],
                             "origen": key,
                             "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
                version = c.execute("SELECT COALESCE(MAX(version),0)+1 FROM facts").fetchone()[0]
                tk = _tombstone_key(k)
                c.execute("UPDATE facts SET authority=0 WHERE key=? AND authority=1", (tk,))
                c.execute("INSERT INTO facts(version,key,value,unit,verified,authority,stale,fuente,meta,derived_from) "
                          "VALUES(?,?,?,?,1,1,0,'usuario',?,?)",
<<<<<<< HEAD
                          (version, "revocado:" + k, _enc(value_rev), "",
                           _enc({"tipo": "revocacion"}), _enc({})))
                self._log(version, "revocado:" + k, value_rev, "", True, "usuario",
                          meta={"tipo": "revocacion"}, session_id=author)
=======
                          (version, tk, _enc(valor_rev), "",
                           _enc({"tipo": "revocacion"}), _enc({})))
                self._log(version, tk, valor_rev, "", True, "usuario",
                          meta={"tipo": "revocacion"}, session_id=autor)
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
            c.execute("COMMIT")
            self._anchor()
            return True
        except Exception:
            c.execute("ROLLBACK")
            raise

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
            return True
        except Exception:
            c.execute("ROLLBACK")
            raise

<<<<<<< HEAD
    def is_revoked(self, key):
        """Return whether the key is in the revocation denylist."""
        return self.current("revocado:" + key) is not None

    def _active_revocations(self):
        """List current authoritative `revocado:*` tombstones with decoded values."""
=======
    def esta_revocada(self, key):
        """DERIVADO: ¿la key está en la denylist de revocación (en su mismo alcance)?"""
        return self.current(_tombstone_key(key)) is not None

    def _revocaciones_activas(self):
        """Lista los tombstones VIGENTES (authority=1), públicos Y privados, con su value
        decodificado, la key original y el dueño (None = público)."""
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
        rows = self.conn.execute(
            "SELECT key, value FROM facts WHERE "
            "(key LIKE 'revocado:%' OR key LIKE 'u:%:revocado:%') AND authority=1").fetchall()
        out = []
        for r in rows:
            out.append({"key": _original_key_de_tombstone(r["key"]),
                        "value": _dec(r["value"]),
                        "dueno": dueno_de(r["key"])})
        return out

    def _denylist_match(self, key, value):
<<<<<<< HEAD
        """Return None if the write is allowed, or a rejection dictionary when its key,
        exact value, or similar value matches the revocation denylist. The rejection includes the
        revoked hash, reason, category and match type for auditability."""
        # 1) Exact key (historical behavior).
        if not key.startswith("revocado:"):
            t = self.current("revocado:" + key)
            if t is not None:
                v = t.get("value") or {}
                return {"tipo": "key", "hash": v.get("value_hash"), "motivo": v.get("motivo"),
                        "categoria": v.get("categoria"), "key": key}
        # 2) Exact or similar value against all current tombstones, independent of key.
        vh = _value_hash(value)
        sh_new = _shingles(value)
        for r in self._active_revocations():
            rv = r.get("value") or {}
            if rv.get("value_hash") and rv["value_hash"] == vh:
                return {"tipo": "valor", "hash": rv["value_hash"], "motivo": rv.get("motivo"),
                        "categoria": rv.get("categoria"),
                        "key": r["key"][len("revocado:"):]}
            sim = _jaccard_similarity(sh_new, rv.get("shingles") or [])
            if sim >= SIMILAR_THRESHOLD:
=======
        """Devuelve None si el write es aceptable, o un dict de rechazo si choca contra la
        denylist de revocación (por key exacta, por valor EXACTO o por valor SIMILAR).

        El dict de rechazo cita el hash del hecho revocado, el motivo, la categoría y el tipo
        de match (key|valor|similar), para que la negativa sea accionable y auditable.

        Alcance (dictamen Fable #3/#4): el tombstone de un privado vive bajo el MISMO dueño, y la
        comparación por VALOR solo se hace contra tombstones del MISMO dueño (o públicos). Así una
        revocación de A no es un oráculo ni bloquea la escritura de B."""
        if _es_tombstone_key(key) or key.startswith("revocacion_pendiente:"):
            return None
        # 1) key exacta (mismo alcance)
        t = self.current(_tombstone_key(key))
        if t is not None:
            v = t.get("value") or {}
            return {"tipo": "key", "hash": v.get("value_hash"), "motivo": v.get("motivo"),
                    "categoria": v.get("categoria"), "key": key}
        # 2) valor EXACTO o SIMILAR, SOLO contra tombstones del MISMO dueño (privado) o públicos.
        vh = _value_hash(value)
        sh_new = _shingles_hash(value)
        dueno = dueno_de(key)
        for r in self._revocaciones_activas():
            if r.get("dueno") != dueno:
                continue
            rv = r.get("value") or {}
            if rv.get("value_hash") and rv["value_hash"] == vh:
                return {"tipo": "valor", "hash": rv["value_hash"], "motivo": rv.get("motivo"),
                        "categoria": rv.get("categoria"), "key": r.get("key")}
            sim = _jaccard_similitud(sh_new, rv.get("shingles") or [])
            if sim >= SIMILAR_UMBRAL:
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
                return {"tipo": "similar", "hash": rv.get("value_hash"), "motivo": rv.get("motivo"),
                        "categoria": rv.get("categoria"),
                        "key": r.get("key"), "similitud": sim}
        return None

    # ── Multisignature deletion (validator quorum) ───────────────────────────
    # A human proposes deletion with a reason and quorum; N distinct validators vote, excluding
    # the proposer. On quorum, delete() creates a tombstone and denylist entry. Every proposal,
    # vote, execution and quorum change is recorded in the append-only hash chain.

    def revocation_quorum(self):
        """Return the number of distinct validators required to execute deletion (at least one)."""
        row = self.conn.execute("SELECT v FROM hcma_meta WHERE k='quorum_revocacion'").fetchone()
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
        if self.conn.execute("SELECT 1 FROM hcma_meta WHERE k='quorum_revocacion'").fetchone():
            raise ValueError("quorum is already set; use propose_quorum_change to change it")
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            self._append_log("set_quorum_revocacion", "", -1, {
                "pv": PAYLOAD_VER, "op": "set_quorum_revocacion",
                "autor": author, "quorum": n,
            })
            c.execute("INSERT INTO hcma_meta(k,v) VALUES('quorum_revocacion',?) "
                      "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (str(n),))
            c.execute("COMMIT")
        except Exception:
            c.execute("ROLLBACK")
            raise
        return n

    # ── Validator public-key registry (P0 A5, real multisignature) ────────────
    # A validator's identity is their Ed25519 public key; votes require the corresponding private
    # signature. The governed registry is bootstrapped by an admin and stored in the anchored hash
    # chain. Key rotation creates an audited new version; rotation quorum is a follow-up.
    def register_pubkey(self, user, pubkey_hex, author="admin"):
        """Register a validator's Ed25519 public key through administrator bootstrap.
        Validate its format and persist `pubkey:<usuario>` as a governed fact. Return its version;
        registration again rotates the key through a new audited version."""
        import multisignatures as FM
        if not isinstance(user, str) or not user.strip():
            raise ValueError("usuario is required to register a public key")
        if not FM.pubkey_valid(pubkey_hex):
            raise ValueError("invalid pubkey_hex (must be a 64-character hexadecimal Ed25519 public key)")
        user = user.strip()
        existing = self.current(PUBLIC_KEY_PREFIX + user)
        if existing is not None and (existing.get("value") or {}).get("pubkey_hex") == pubkey_hex:
            return existing["version"]  # idempotente: misma clave ya registrada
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
        """Return the registered Ed25519 public key for usuario, or None."""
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
        import multisignatures as FM
        return FM.hash_proposal_revocation(
            value.get("key"), value.get("motivo"), value.get("categoria"),
            int(value.get("quorum") or 1), value.get("propuesta_por"), value.get("ts_propuesta"))

    def _hash_proposal_change_quorum(self, value):
        import multisignatures as FM
        return FM.hash_proposal_change_quorum(
            int(value.get("n") or 1), value.get("propuesta_por"),
            int(value.get("quorum_actual") or 1), value.get("ts_propuesta"))

    def _verify_vote(self, domain, author, proposal_hash, signature_hex, ts_exp):
        """Fail closed: a vote is valid only if the validator has a registered public key,
        the signature is valid and bound to the proposal hash, and it has not expired. Otherwise
        raise ValueError."""
        import multisignatures as FM
        pub = self.public_key_for(author)
        if pub is None:
            raise ValueError(
                f"validator '{author}' has no registered public key (multisignature requires Ed25519)")
        if not isinstance(signature_hex, str) or not signature_hex:
            raise ValueError("vote has no Ed25519 signature")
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
        if self.conn.execute("SELECT 1 FROM hcma_meta WHERE k='quorum_revocacion'").fetchone() is None:
            raise ValueError("quorum is not set; use set_revocation_quorum to bootstrap")
        if self.current_raw("quorum_cambio_pendiente") is not None:
            raise ValueError("a quorum change is already pending")
        author = author or "humano"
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
        """A validator other than the proposer approves the change with an Ed25519
        signature. Apply the new quorum after reaching the current quorum; self-votes are disallowed."""
        author = author or "humano"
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
        self.write("quorum_cambio_pendiente", new_value, unit="", source="usuario",
                   verified=False, meta={"tipo": "cambio_quorum"})
        self.log_op("quorum_cambio.voto", key="quorum", session_id=author,
                    payload={"n": n, "n_votos": len(votes), "quorum_actual": quorum_actual,
                             "alcanza_quorum": alcanza})
        if alcanza:
            c = self.conn
            c.execute("BEGIN IMMEDIATE")
            try:
                self._append_log("set_quorum_revocacion", "", -1, {
                    "pv": PAYLOAD_VER, "op": "set_quorum_revocacion",
                    "autor": author, "quorum": n,
                })
                c.execute("INSERT INTO hcma_meta(k,v) VALUES('quorum_revocacion',?) "
                          "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (str(n),))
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

    def _pending_revocation(self, key):
        return self.current_raw("revocacion_pendiente:" + key)

    def propose_revocation(self, key, author=None, reason=None, quorum=None, category="otro"):
        """Propose deletion of key with a reason and category, creating an unverified
        `revocacion_pendiente:<key>` bookkeeping fact."""
        if not isinstance(key, str) or not key:
            raise ValueError("key is required")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("reason for deletion is required")
        if category not in CATEGORIES_REVOCATION:
            category = "otro"
        author = author or "humano"
        q = self.revocation_quorum() if quorum is None else quorum
        if isinstance(q, bool) or not isinstance(q, int) or q < 1:
            raise ValueError("quorum must be an integer >= 1")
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
        """A validator other than the proposer approves deletion with a signed Ed25519
        vote. On quorum, execute delete() to create the tombstone and denylist. Recovery is
        idempotent: if quorum was reached but deletion did not run, execute it again."""
        if not isinstance(key, str) or not key:
            raise ValueError("key is required")
        author = author or "humano"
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
        version = self.write("revocacion_pendiente:" + key, new_value, unit="", source="usuario",
                             verified=False, meta={"tipo": "revocacion_pendiente"})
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
        import multisignatures as FM
<<<<<<< HEAD
        return FM.hash_proposal_action_governed(
            value.get("tipo_accion"), value.get("objetivo"), value.get("motivo"),
            int(value.get("quorum") or 1), value.get("propuesta_por"),
            value.get("ts_propuesta"))

    def propose_governed_action(self, action_type, objective, author=None, reason=None,
                                  payload=None, quorum=None):
        """Propose a governed action on an objective and create unverified `accion_gobernada:<hash>` bookkeeping. Do not execute yet: wait for distinct validators; the proposer does not count. Return proposal hash and quorum."""
        if not isinstance(action_type, str) or not action_type:
            raise ValueError("tipo_accion is required")
        if not isinstance(objective, str) or not objective:
            raise ValueError("objetivo is required")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("reason for executing the action is required")
        author = author or "humano"
        q = self.revocation_quorum() if quorum is None else quorum
=======
        return FM.hash_propuesta_accion_gobernada(
            valor.get("tipo_accion"), valor.get("objective"), valor.get("motivo"),
            int(valor.get("quorum") or 1), valor.get("propuesta_por"),
            valor.get("ts_propuesta"))

    def proponer_accion_gobernada(self, tipo_accion, objective, autor=None, motivo=None,
                                  payload=None, quorum=None):
        """PASO 1: propone ejecutar una ACCIÓN GOBERNADA sobre `objective`. Crea el hecho interno
        `accion_gobernada:<hash>` (unverified, bookkeeping). NO ejecuta el dominio: espera N
        validadores distintos (el proponente no cuenta). Devuelve {hash_propuesta, quorum, ...}."""
        if not isinstance(tipo_accion, str) or not tipo_accion:
            raise ValueError("tipo_accion requerido")
        if not isinstance(objective, str) or not objective:
            raise ValueError("objective requerido")
        if not isinstance(motivo, str) or not motivo.strip():
            raise ValueError("motivo requerido (por qué se ejecuta la acción)")
        autor = autor or "humano"
        q = self.quorum_revocacion() if quorum is None else quorum
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
        if isinstance(q, bool) or not isinstance(q, int) or q < 1:
            raise ValueError("quorum must be an integer >= 1")
        ts_proposal = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        value = {
            "tipo": "accion_gobernada",
<<<<<<< HEAD
            "tipo_accion": action_type,
            "objetivo": objective,
            "propuesta_por": author,
            "motivo": reason.strip(),
=======
            "tipo_accion": tipo_accion,
            "objective": objective,
            "propuesta_por": autor,
            "motivo": motivo.strip(),
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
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
<<<<<<< HEAD
        self.log_op("accion_gobernada.propuesta", key=objective, session_id=author,
                    payload={"tipo_accion": action_type, "quorum": q, "version": version})
        return {"hash_propuesta": value["hash_propuesta"], "quorum": q,
                "propuesta_por": author, "n_votos": 0, "estado": "pendiente",
                "tipo_accion": action_type, "objetivo": objective}
=======
        self.log_op("accion_gobernada.propuesta", key=objective, session_id=autor,
                    payload={"tipo_accion": tipo_accion, "quorum": q, "version": version})
        return {"hash_propuesta": valor["hash_propuesta"], "quorum": q,
                "propuesta_por": autor, "n_votos": 0, "estado": "pendiente",
                "tipo_accion": tipo_accion, "objective": objective}
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d

    def _action_governed(self, proposal_hash):
        return self.current_raw(GOVERNED_ACTION_PREFIX + proposal_hash)

    def vote_governed_action(self, proposal_hash, author=None, signature_hex=None, ts_exp=None):
        """A validator other than the proposer approves with a signed Ed25519 vote. On quorum, mark the action `aprobada` and return `ejecutable=True`; the monitor executes it and marks it complete. Idempotent when recovering an approved but unexecuted action."""
        if not isinstance(proposal_hash, str) or not proposal_hash:
            raise ValueError("hash_propuesta is required")
        author = author or "humano"
        pend = self._action_governed(proposal_hash)
        if pend is None:
<<<<<<< HEAD
            raise ValueError("no governed action with that hash is pending")
        value = dict(pend.get("value") or {})
        proposal_by = value.get("propuesta_por")
        quorum = int(value.get("quorum") or 1)
        type_action = value.get("tipo_accion")
        objective = value.get("objetivo")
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
=======
            raise ValueError("no hay acción gobernada pendiente con ese hash")
        valor = dict(pend.get("value") or {})
        propuesta_por = valor.get("propuesta_por")
        quorum = int(valor.get("quorum") or 1)
        tipo_accion = valor.get("tipo_accion")
        objective = valor.get("objective")
        payload = valor.get("payload") or {}
        estado = valor.get("estado")
        if propuesta_por == autor:
            raise ValueError("el proponente no puede votar su propia propuesta")
        if estado == "ejecutada":
            return {"hash_propuesta": hash_propuesta, "ejecutable": False, "ya_ejecutada": True,
                    "tipo_accion": tipo_accion, "objective": objective, "quorum": quorum}
        hash_calc = valor.get("hash_propuesta") or self._hash_propuesta_accion_gobernada(valor)
        self._verificar_voto("voto_accion_gobernada", autor, hash_calc, firma_hex, ts_exp)
        votos = dict(valor.get("votos") or {})
        if autor in votos:
            if len(votos) >= quorum:
                # quorum ya alcanzado pero sin ejecutar (recuperación)
                return {"hash_propuesta": hash_propuesta, "ejecutable": True,
                        "n_votos": len(votos), "quorum": quorum, "estado": estado,
                        "tipo_accion": tipo_accion, "objective": objective, "payload": payload,
                        "propuesta_por": propuesta_por, "reintento": True}
            raise ValueError("este usuario ya votó")
        votos[autor] = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        "firma": firma_hex, "ts_exp": int(ts_exp),
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
                        "hash_propuesta": hash_calc}
        new_value = dict(value)
        new_value["votos"] = votes
        alcanza = len(votes) >= quorum
        if alcanza:
            new_value["estado"] = "aprobada"
            new_value["ts_aprobada"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.write(GOVERNED_ACTION_PREFIX + proposal_hash, new_value, unit="", source="usuario",
                   verified=False, meta={"tipo": "accion_gobernada"})
<<<<<<< HEAD
        self.log_op("accion_gobernada.voto", key=objective, session_id=author,
                    payload={"tipo_accion": type_action, "n_votos": len(votes),
                             "quorum": quorum, "alcanza_quorum": alcanza})
        return {"hash_propuesta": proposal_hash, "ejecutable": alcanza,
                "n_votos": len(votes), "quorum": quorum, "estado": new_value["estado"],
                "tipo_accion": type_action, "objetivo": objective, "payload": payload,
                "propuesta_por": proposal_by}
=======
        self.log_op("accion_gobernada.voto", key=objective, session_id=autor,
                    payload={"tipo_accion": tipo_accion, "n_votos": len(votos),
                             "quorum": quorum, "alcanza_quorum": alcanza})
        return {"hash_propuesta": hash_propuesta, "ejecutable": alcanza,
                "n_votos": len(votos), "quorum": quorum, "estado": nuevo["estado"],
                "tipo_accion": tipo_accion, "objective": objective, "payload": payload,
                "propuesta_por": propuesta_por}
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d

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
<<<<<<< HEAD
        self.log_op("accion_gobernada.ejecutada", key=value.get("objetivo", ""),
                    session_id=author or "monitor",
                    payload={"tipo_accion": value.get("tipo_accion"), "objetivo": value.get("objetivo")})
=======
        self.log_op("accion_gobernada.ejecutada", key=valor.get("objective", ""),
                    session_id=autor or "monitor",
                    payload={"tipo_accion": valor.get("tipo_accion"), "objective": valor.get("objective")})
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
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
                "objective": v.get("objective"),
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
<<<<<<< HEAD
        terms = [t for t in re.findall(r"[a-z0-9]+", _strip_accents(query).lower())
                 if t not in _STOP]
        return " OR ".join(f'"{t}"' for t in terms) if terms else ""

    def search(self, query, top_k=5, min_score=None):
=======
        """Candidatos FTS: cada término por su TRONCO como prefijo (`"perr"*` matchea perra,
        perro, perras…). Invariante: candidatos ⊇ lo que acepta el gate (mismo stem_token)."""
        terms = [t for t in word_tokens(_quitar_acentos(query).lower()) if t not in _STOP]
        partes = []
        for t in terms:
            for x in (f'"{t}"', f'"{stem_token(t)}"*'):
                if x not in partes:
                    partes.append(x)
        return " OR ".join(partes)

    def buscar(self, query, top_k=5, min_score=None, usuario=None):
        """FTS sobre hechos vigentes. Alcance: público + privados de `usuario` (sin usuario => solo
        público). El filtro va en la MISMA query, antes del LIMIT."""
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
        q = self._fts_query(query)
        if not q:
            return []
        sc, sp = _scope_sql("f.key", usuario)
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
                "AND " + sc + " ORDER BY r LIMIT ?",
                [q] + sp + [top_k]).fetchall()
        except Exception:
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

<<<<<<< HEAD
    def search_claimed(self, query, top_k=5):
        """Search the current unverified claim index. Return tier='claimed' facts as attributed context, never as deterministic answers or calculator/skill inputs, which require verified facts."""
=======
    def buscar_claimed(self, query, top_k=5, usuario=None):
        """Igual que `buscar` pero sobre el índice de CLAIMS (verified=0, authority=0, stale=0).

        Devuelve hechos con `tier='claimed'` (no verificados). El recall los usa como contexto
        ATRIBUIDO ('me dijiste que…'), nunca como respuesta determinista ni como input de
        calculator/skills (eso exige verified)."""
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
        q = self._fts_query(query)
        if not q:
            return []
        sc, sp = _scope_sql("f.key", usuario)
        try:
            rows = self.conn.execute(
                "SELECT f.key, f.value, f.unit, f.fuente, f.version, f.meta, bm25(facts_fts_claimed) AS r "
                "FROM facts_fts_claimed JOIN facts f ON f.version = facts_fts_claimed.rowid "
                "WHERE facts_fts_claimed MATCH ? AND f.verified=0 AND f.authority=0 AND f.stale=0 "
                "AND f.fuente LIKE 'chat:%' "
                "AND f.key NOT LIKE 'revocacion_pendiente:%' AND " + sc + " ORDER BY r LIMIT ?",
                [q] + sp + [top_k]).fetchall()
        except Exception:
            return []
        out = []
        for r in rows:
            score = None if r["r"] is None else round(float(r["r"]), 4)
            out.append({"key": r["key"], "value": _dec(r["value"]), "unit": r["unit"],
                        "fuente": r["fuente"], "version": r["version"], "score": score,
                        "tier": "claimed", "meta": _dec(r["meta"])})
        return out

    def search_chunks(self, query, top_k=5):
        """Search unverified cortex `chunk:*` records from mapped books or long documents using FTS. Return the relevant passage, never the whole document. The FTS index uses the raw JSON text."""
        q = self._fts_query(query)
        if not q:
            return []
        try:
            rows = self.conn.execute(
                "SELECT f.key, f.value, f.meta, f.fuente, f.version, bm25(facts_fts_claimed) AS r "
                "FROM facts_fts_claimed JOIN facts f ON f.version = facts_fts_claimed.rowid "
                "WHERE facts_fts_claimed MATCH ? AND f.key LIKE 'chunk:%' AND f.stale=0 "
                "ORDER BY r LIMIT ?",
                (q, top_k)).fetchall()
        except Exception:
            return []
        out = []
        for r in rows:
            score = None if r["r"] is None else round(float(r["r"]), 4)
            out.append({"key": r["key"], "value": _dec(r["value"]), "meta": _dec(r["meta"]),
                        "fuente": r["fuente"], "version": r["version"], "score": score})
        return out

    def find_chunk_by_position(self, page=None, paragraph=None, doc_sha=None):
        """Look up an exact passage by page and paragraph, not semantic search. Optional doc_sha restricts the lookup to one document using the first 16 characters of the root hash."""
        conds = ["key LIKE 'chunk:%'", "stale=0"]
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
        conds = ["key LIKE 'chunk:%'", "stale=0", "json_extract(meta, '$.ref') = ?"]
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
        conds = ["key LIKE 'chunk:%'", "stale=0", "json_extract(meta, '$.ref') IS NOT NULL"]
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

    def verify(self):
        """Pure read: replay the hash chain and reconcile facts_log with facts. Diagnose broken links, an out-of-sync last_log_hash, payload downgrade, missing write events or facts, and divergent payloads. Return a diagnostic dictionary."""
        problemas = []
        c = self.conn
        # Consistent WAL snapshot: without a transaction, reads across facts_log, hcma_meta
        # and facts could straddle a concurrent write and falsely report a broken chain or
        # missing facts/events.
        c.execute("BEGIN")
        # 1) Replay the hash chain.
        prev_h = ""
        head = ""
        seq_total = 0
        rota = False
        for r in c.execute("SELECT seq, payload, hash FROM facts_log ORDER BY seq").fetchall():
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
        # 3) reconciliar facts ↔ eventos write
        for r in c.execute("SELECT version, key, value FROM facts").fetchall():
            ev = c.execute("SELECT payload FROM facts_log WHERE op='write' AND version=?",
                           (r["version"],)).fetchone()
            if ev is None:
                problemas.append({"tipo": "fact_sin_evento", "version": r["version"],
                                  "key": r["key"]})
                continue
            try:
                pl = json.loads(ev[0])
            except Exception:
                problemas.append({"tipo": "payload_invalido", "version": r["version"]})
                continue
            try:
                val_dec = _dec(r["value"])
            except Exception:
                problemas.append({"tipo": "fact_value_invalido", "version": r["version"]})
                continue
            if (pl.get("k") != r["key"] or
                    json.dumps(pl.get("val"), sort_keys=True, ensure_ascii=False) !=
                    json.dumps(val_dec, sort_keys=True, ensure_ascii=False)):
                problemas.append({"tipo": "fact_payload_divergente",
                                  "version": r["version"], "key": r["key"]})
        for r in c.execute("SELECT seq, version FROM facts_log WHERE op='write' AND version>0").fetchall():
            if c.execute("SELECT 1 FROM facts WHERE version=?", (r["version"],)).fetchone() is None:
                problemas.append({"tipo": "evento_sin_fact", "seq": r["seq"], "version": r["version"]})
<<<<<<< HEAD
        anchor = self._anchor_status()
        if anchor and anchor.get("truncada"):
=======
        # 4) (hallazgo 11) reconciliar nonces_consumidos contra la cadena append-only. El nonce es la
        # unidad de gasto REAL y vive en una tabla revertible (SQLite); si alguien borra filas para
        # re-habilitar una autorización (replay), el evento de consumo SIGUE en facts_log (append-only
        # y encadenado). Un nonce consumido sin su registro en la tabla = tampering.
        for r in c.execute("SELECT payload FROM facts_log WHERE op IN ('consumir_autorizacion','nonce')").fetchall():
            try:
                pl = json.loads(r["payload"])
            except Exception:
                continue
            nonce = pl.get("nonce")
            if nonce and c.execute("SELECT 1 FROM nonces_consumidos WHERE nonce=?",
                                   (nonce,)).fetchone() is None:
                problemas.append({"tipo": "nonce_sin_registro", "nonce": nonce})
        ancla = self._ancla_estado()
        if ancla and ancla.get("truncada"):
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
            problemas.append({"tipo": "ancla_truncada",
                              "ancla_seq": anchor.get("ancla_seq"),
                              "store_seq": anchor.get("store_seq")})
        try:
            c.execute("ROLLBACK")
        except Exception:
            pass
        return {"ok": len(problemas) == 0, "problemas": problemas,
                "seq_total": seq_total, "head_hash": head, "ancla": anchor}

    # ── ancla externa (P0 A1) ──────────────────────────────────────────────────
    def _anchor(self):
        """Publish (seq, head_hash) to the external anchor if configured. Best effort: report an unwritable anchor to stderr without breaking the main operation."""
        if not self.anchor_path:
            return False
        try:
            from public_anchor import PublicAnchor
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
            from public_anchor import PublicAnchor
            a = PublicAnchor(self.anchor_path)
            _inputs, integra = a.read()
            last = a.latest()
            seq_max = self.conn.execute("SELECT COALESCE(MAX(seq),0) FROM facts_log").fetchone()[0]
            head = self.conn.execute("SELECT v FROM hcma_meta WHERE k='last_log_hash'").fetchone()
            head = head[0] if head else ""
            return {"integra": integra, "ancla_seq": last.get("seq") if last else None,
                    "ancla_head": last.get("head_hash") if last else None,
                    "store_seq": seq_max, "store_head": head,
                    "truncada": bool(last and seq_max < int(last.get("seq", 0)))}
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
