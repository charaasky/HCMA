# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Pure constants, normalization, scope (I9), sentinel (I12) and HMAC denylist helpers (I13).

Extracted from sqlite_memory.py so core TCB state transitions stay compact and auditable;
re-exported 1:1 by hcma._core.sqlite_memory for full backwards compatibility.
"""
from decimal import Decimal, InvalidOperation
import hashlib
import hmac
import json
import math
import os
import re
import sys
import unicodedata


# Safe batch size for SQLite `WHERE col IN (?, ...)` (well below historic SQLITE_MAX_VARIABLE_NUMBER=999).
_SQLITE_VAR_CHUNK = 500
# Cap FTS5 OR-terms per query so left-associative MATCH trees stay well below SQLITE_MAX_EXPR_DEPTH=1000.
_MAX_FTS_TERMS = 64

# Unicode BiDi controls (Trojan Source) and allowed orthographic joiners (ZWNJ/ZWJ in human text/emojis).
_BIDI_CONTROLS = frozenset({
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069",
    "\u200e", "\u200f", "\u061c",
})
_ALLOWED_CF_IN_TEXT = frozenset({"\u200c", "\u200d"})
_RE_NUMERIC_STR = re.compile(r"^([+-]?)(0|[1-9]\d*)(?:\.(\d+))?\Z")


def _iter_chunks(items, size=_SQLITE_VAR_CHUNK):
    """Yield slices of `items` of at most `size` elements (avoids SQLITE_MAX_VARIABLE_NUMBER)."""
    seq = list(items)
    for i in range(0, len(seq), size):
        yield seq[i:i + size]


def _validate_no_nul(*values):
    """Reject NUL bytes across Python/SQLite C-string boundaries (#282 / V3)."""
    for v in values:
        if isinstance(v, str) and "\x00" in v:
            raise ValueError("null byte is not allowed in identifiers or keys")


def has_spoofing_cf(value):
    """Return offending codepoint label ('U+XXXX') if `value` contains NUL, BiDi controls, or
    invisible format chars (Unicode category Cf excluding ZWNJ/ZWJ), inspecting dicts/lists
    recursively; return None if clean (#281 / V4)."""
    if isinstance(value, str):
        for ch in value:
            if ch == "\x00":
                return "U+0000"
            if ch in _BIDI_CONTROLS:
                return f"U+{ord(ch):04X}"
            if unicodedata.category(ch) == "Cf" and ch not in _ALLOWED_CF_IN_TEXT:
                return f"U+{ord(ch):04X}"
        return None
    if isinstance(value, dict):
        for k, v in value.items():
            bad = has_spoofing_cf(str(k)) or has_spoofing_cf(v)
            if bad:
                return bad
        return None
    if isinstance(value, (list, tuple)):
        for item in value:
            bad = has_spoofing_cf(item)
            if bad:
                return bad
    return None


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


def _canon_numeric_literal(s):
    """Canonicalize decimal/integer literals ('100.00' / '+100' / '-0.0' -> '100' / '0') while
    preserving leading-zero identifiers like PINs ('0123' stays '0123')."""
    m = _RE_NUMERIC_STR.match(s)
    if not m:
        return s
    sign, int_part, frac_part = m.group(1), m.group(2), m.group(3)
    frac = (frac_part or "").rstrip("0")
    if int_part == "0" and not frac:
        return "0"
    neg = "-" if sign == "-" else ""
    return f"{neg}{int_part}.{frac}" if frac else f"{neg}{int_part}"


def _canon_denylist_str(s):
    """Strip invisible format chars (Cf), normalize NFKC, collapse whitespace, and canonicalize
    numeric literals or JSON-encoded objects/arrays so superficial reformatting cannot evade I13."""
    cleaned = "".join(c for c in s if unicodedata.category(c) != "Cf" and c != "\x00")
    try:
        cleaned = unicodedata.normalize("NFKC", cleaned)
    except Exception:
        pass
    cleaned = " ".join(cleaned.split())
    if len(cleaned) >= 2 and ((cleaned[0] == "{" and cleaned[-1] == "}")
                              or (cleaned[0] == "[" and cleaned[-1] == "]")):
        try:
            parsed = json.loads(cleaned)
            if isinstance(parsed, (dict, list)):
                return json.dumps(_canon_denylist_obj(parsed), sort_keys=True, ensure_ascii=False,
                                  default=_json_default_decimal)
        except Exception:
            pass
    return _canon_numeric_literal(cleaned)


def _canon_denylist_obj(obj):
    if obj is None or isinstance(obj, bool):
        return obj
    if isinstance(obj, int):
        return obj
    if isinstance(obj, float):
        if not math.isfinite(obj):
            return str(obj)
        if obj.is_integer():
            return int(obj)
        try:
            d = Decimal(str(obj)).normalize()
            txt = format(d, "f")
            if "." in txt:
                txt = txt.rstrip("0").rstrip(".")
            return int(txt) if re.fullmatch(r"-?\d+", txt) else Decimal(txt)
        except (InvalidOperation, ValueError):
            return obj
    if isinstance(obj, dict):
        return {_canon_denylist_str(str(k)): _canon_denylist_obj(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_canon_denylist_obj(x) for x in obj]
    return _canon_denylist_str(str(obj))


def _json_default_decimal(o):
    if isinstance(o, Decimal):
        return float(o)
    raise TypeError(f"Object of type {type(o).__name__} is not JSON serializable")


def _normalize_value(value):
    """Canonical form of a value for I13 denylist hashing and similarity (#283 / V1):
    strips Cf invisibles, NFKC, collapsed whitespace, canonical numeric and JSON representation."""
    if isinstance(value, str):
        return _canon_denylist_str(value)
    if value is not None and not isinstance(value, bool) and isinstance(value, (int, float)):
        canon_num = _canon_denylist_obj(value)
        if isinstance(canon_num, int):
            return str(canon_num)
        return _canon_numeric_literal(str(canon_num))
    canon_obj = _canon_denylist_obj(value)
    if isinstance(canon_obj, str):
        return canon_obj
    return json.dumps(canon_obj, sort_keys=True, ensure_ascii=False, default=_json_default_decimal)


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
        raise ValueError("HCMA_DENYLIST_KEY/_FILE inválida: %s" % e) from e
    _DENYLIST_KEY = key
    return key


def _denylist_key_configured():
    """True si hay una clave HMAC del denylist ESTABLE (env `HCMA_DENYLIST_KEY`, archivo
    `HCMA_DENYLIST_KEY_FILE` o el default persistido `~/.config/hcma/denylist.key`)."""
    return bool(os.environ.get("HCMA_DENYLIST_KEY") or os.environ.get("HCMA_DENYLIST_KEY_FILE")
                or os.path.exists(_DEFAULT_DENYLIST_KEY_FILE))


def _denylist_key_cached():
    """True si este proceso ya cargó/cacheó en RAM la clave HMAC del denylist."""
    return _DENYLIST_KEY is not None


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
    u = "" if user is None else str(user)
    _validate_no_nul(u)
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


def _lineage_scope_ok(target_key, derived_from):
    """Enforce I9 non-interference on lineage (#280 / V20):
      - A public fact (`owner_from_key(target_key) is None`) cannot derive from any private `u:*` fact.
      - A private fact (`u:<alice>:*`) can derive only from public facts or `u:<alice>:*`, never `u:<bob>:*`."""
    target_owner = owner_from_key(target_key)
    for dep_key in (derived_from or {}):
        dep_owner = owner_from_key(dep_key)
        if dep_owner is not None and dep_owner != target_owner:
            return False
    return True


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
            and entity != "u" and not entity.casefold().startswith("u:"))


def _shingles_hash(value):
    """Shingles HASHEADOS (sha256) para el tombstone: la denylist guarda los n-gramas sin exponer
    el contenido en claro. La comparación de similitud compara hashes (misma representación)."""
    return [hashlib.sha256(s.encode("utf-8")).hexdigest() for s in _shingles(value)]


def _scope_sql(col, user):
    """Predicado SQL de visibilidad: lo público + lo privado PROPIO. Sin usuario => solo público.

    Usa substr exacto (sin comodines LIKE) y lower(substr(...,1,2)) <> 'u:' para paridad estricta
    con `is_private()` en Python (`U:bob:*` jamás cae como público, #282 / V3)."""
    if user is None or str(user).strip() == "":
        return "lower(substr(%s,1,2)) <> 'u:'" % col, []
    pref = private_key_prefix(user)
    return "(lower(substr(%s,1,2)) <> 'u:' OR substr(%s,1,%d) = ?)" % (col, col, len(pref)), [pref]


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


def claim_value_sha256(value):
    """Deterministic SHA-256 of a claim's canonical JSON encoding (`_enc(value)`), used to bind
    human approval to `(version, sha256(value))` against TOCTOU (#281 / V4)."""
    return hashlib.sha256(_enc(value).encode("utf-8")).hexdigest()


def _verify_claim_promotion(key, claim, expected_value_hash=None):
    """Validate claim eligibility, BiDi/Cf spoofing hygiene, and optional TOCTOU value digest
    inside `promote_claim`'s transaction; returns canonical `claim_value_sha256` (#281 / V4)."""
    if claim is None:
        raise ValueError("claim does not exist")
    if claim["verified"] or claim["authority"] or not (claim.get("fuente") or "").startswith("chat:"):
        raise ValueError("only a claim can be promoted (verified=0, source chat:*)")
    if claim.get("stale"):
        raise ValueError("cannot promote a stale or superseded claim")
    if _is_sentinel(claim["value"]):
        raise ValueError("cannot promote a claim with a sentinel value (not a fact): %r"
                         % claim["value"])
    bad_cf = has_spoofing_cf(key) or has_spoofing_cf(claim["value"])
    if bad_cf is not None:
        raise ValueError(f"cannot promote a claim with BiDi/invisible format character ({bad_cf})")
    actual_hash = claim_value_sha256(claim["value"])
    if expected_value_hash is not None:
        exp = expected_value_hash.strip().lower() if isinstance(expected_value_hash, str) else ""
        if not re.fullmatch(r"[0-9a-f]{64}", exp) or not hmac.compare_digest(actual_hash, exp):
            raise ValueError("claim value hash mismatch (TOCTOU)")
    return actual_hash


def _verify_skill_ratification(key, cand, expected_value_hash=None):
    """Validate an unverified skill candidate (`skill:<id>`) before human ratification (#295):
    enforces verified=0, authority=0, stale=0, sentinel rejection, BiDi/Cf hygiene, and optional
    TOCTOU SHA-256 value binding."""
    if cand is None:
        raise ValueError("skill candidate does not exist")
    if cand["verified"] or cand["authority"]:
        raise ValueError("skill candidate is already verified/canonical")
    if cand.get("stale"):
        raise ValueError("cannot ratify a stale skill candidate")
    if _is_sentinel(cand["value"]):
        raise ValueError("cannot ratify a skill candidate with a sentinel value: %r"
                         % cand["value"])
    bad_cf = has_spoofing_cf(key) or has_spoofing_cf(cand["value"])
    if bad_cf is not None:
        raise ValueError(f"cannot ratify a skill with BiDi/invisible format character ({bad_cf})")
    actual_hash = claim_value_sha256(cand["value"])
    if expected_value_hash is not None:
        exp = expected_value_hash.strip().lower() if isinstance(expected_value_hash, str) else ""
        if not re.fullmatch(r"[0-9a-f]{64}", exp) or not hmac.compare_digest(actual_hash, exp):
            raise ValueError("skill value hash mismatch (TOCTOU)")
    return actual_hash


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

