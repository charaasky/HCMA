# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Read-only lookups, aliases/entities, FTS5 scoped search (I9), and legacy store migrations.

Mixin for HCMAMemorySQLite isolating query/index paths from TCB write/delete transitions.
"""
from ._sqlite_helpers import (
    _MAX_FTS_TERMS,
    _STOP,
    PAYLOAD_VER,
    MemoryReadError,
    _accept_legacy_user_keyword,
    _dec,
    _enc,
    _is_valid_entity,
    _iter_chunks,
    _log_read_error,
    _norm_slug,
    _norm_slug_legacy,
    _scope_sql,
    _strip_accents,
    private_key,
    private_key_prefix,
    stem_token,
    strip_private_prefix,
    word_tokens,
)


class _SQLiteSearchMixin:
    def document_tree(self, key):
        """Return the full tree of a source such as `doc:pdf:<hash>`: root and transitive
        descendants with dependencies, for previewing the scope of legal deletion."""
        desc = self._transitive_descendants(key)
        nodes = []
        edges = []
        for d in desc:
            f = self.get_version(d["key"], d["version"])
            nodes.append(f)
            for dep_key, dep_ver in (f.get("derived_from") or {}).items():
                edges.append({"de": d["version"], "a": dep_ver, "dep_key": dep_key})
        return {"raiz": key, "nodes": nodes, "edges": edges,
                "n_descendientes": len(desc)}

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
        uniq = list(dict.fromkeys(keys))
        if not uniq:
            return False
        n = 0
        for batch in _iter_chunks(uniq):
            q = ",".join("?" for _ in batch)
            n += self.conn.execute(
                f"SELECT COUNT(*) FROM facts WHERE authority=1 AND key IN ({q})", batch).fetchone()[0]
        return n == len(uniq)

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

    # ── Search (FTS5 index) ───────────────────────────────────────────────────
    def _fts_query(self, query):
        """Candidatos FTS: cada término por su TRONCO como prefijo (`"perr"*` matchea perra,
        perro, perras…). Invariante: candidatos ⊇ lo que acepta el gate (mismo stem_token).
        Acota términos únicos a `_MAX_FTS_TERMS` y escapa comillas para impedir OperationalError
        por SQLITE_MAX_EXPR_DEPTH o sintaxis FTS5 (#287 / V2)."""
        raw_terms = [t for t in word_tokens(_strip_accents(query).lower()) if t not in _STOP]
        seen_terms = list(dict.fromkeys(raw_terms))[:_MAX_FTS_TERMS]
        partes = []
        for t in seen_terms:
            qt = t.replace('"', '""')
            qs = stem_token(t).replace('"', '""')
            for x in (f'"{qt}"', f'"{qs}"*'):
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
                "SELECT f.key, f.value, f.unit, f.fuente, f.version, f.meta, bm25(facts_fts) AS r "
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
                        "fuente": r["fuente"], "version": r["version"], "score": score,
                        "meta": _dec(r["meta"])})
        return out

    @_accept_legacy_user_keyword
    def all_current_scoped(self, user=None):
        """Todos los hechos vigentes (authority=1, stale=0) visibles a `usuario` (público + privado
        propio), excluyendo namespaces internos. Para construir índices de recuperación semántica
        respetando el scope EN la query (nunca post-filtro)."""
        sc, sp = _scope_sql("key", user)
        rows = self.conn.execute(
            "SELECT key, value, unit, fuente, version, meta FROM facts "
            "WHERE authority=1 AND stale=0 "
            "AND key NOT LIKE 'resp:%' AND key NOT LIKE 'chunk:%' "
            "AND key NOT LIKE 'revocado:%' AND key NOT LIKE 'u:%:revocado:%' "
            "AND key NOT LIKE 'revocacion_pendiente:%' "
            "AND key NOT LIKE 'skill:%' AND key NOT LIKE 'test:%' "
            "AND key NOT LIKE 'skill_test:%' AND key NOT LIKE 'skill_uso:%' "
            "AND key NOT LIKE 'inventario:%' "
            "AND " + sc + " ORDER BY key", sp).fetchall()
        return [{"key": r["key"], "value": _dec(r["value"]), "unit": r["unit"],
                 "fuente": r["fuente"], "version": r["version"], "meta": _dec(r["meta"])} for r in rows]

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
            pref = "chunk:" + str(doc_sha) + ":"
            conds.append("substr(key, 1, ?) = ?")
            args.extend([len(pref), pref])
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
            pref = "chunk:" + str(doc_sha) + ":"
            conds.append("substr(key, 1, ?) = ?")
            args.extend([len(pref), pref])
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
            pref = "chunk:" + str(doc_sha) + ":"
            conds.append("substr(key, 1, ?) = ?")
            args.extend([len(pref), pref])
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

