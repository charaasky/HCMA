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

import hashlib
import json
import os
import sqlite3
import time

from ._sqlite_helpers import (  # noqa: F401 — 1:1 public & legacy surface re-export
    _DEFAULT_DENYLIST_KEY_FILE, _DENYLIST_KEY, _RE_DUENO, _SENTINEL_VALUES,
    _SHINGLE_MAX, _SHINGLE_N, _SQLITE_VAR_CHUNK, _STOP, CATEGORIES_REVOCATION,
    GOVERNED_ACTION_PREFIX, MAX_FACT_BYTES, PAYLOAD_VER, PRIV_PREFIX,
    PUBLIC_KEY_PREFIX, QUORUM_REVOCATION_DEFAULT, SIMILAR_THRESHOLD, TRUSTED_SOURCES,
    MemoryReadError, _accept_legacy_user_keyword, _dec, _denylist_hmac_key,
    _denylist_key_cached, _denylist_key_configured, _enc, _entidad_valida,
    _es_internal_key, _es_tombstone_key, _intent_key, _is_internal_key,
    _is_sentinel, _is_tombstone_key, _is_valid_entity, _iter_chunks,
    _jaccard_similarity, _key_from_tombstone, _legacy_entidad_valida,
    _legacy_es_internal_key, _legacy_es_tombstone_key,
    _legacy_original_key_de_tombstone, _lineage_scope_ok, _log_read_error,
    _message_denylist, _norm_slug, _norm_slug_legacy, _normalize_value,
    _original_key_de_tombstone, _scope_sql, _shingles, _shingles_hash,
    _store_has_tombstones, _strip_accents, _tombstone_key, _validate_no_nul,
    _value_hash, _verify_claim_promotion, canonical_owner_id, claim_value_sha256,
    deletion_route, dueno_de, dueno_id, has_spoofing_cf, is_inventory_key,
    is_private, legacy_dueno_de, legacy_dueno_id, legacy_prefijo_privado,
    legacy_sin_prefijo, owner_from_key, prefijo_privado, private_key,
    private_key_prefix, sin_prefijo, stem_token, strip_private_prefix, word_tokens,
)
from ._sqlite_quorum import _SQLiteQuorumMixin
from ._sqlite_quarantine import _SQLiteQuarantineMixin
from ._sqlite_schema import _SQLiteSchemaMixin
from ._sqlite_search import _SQLiteSearchMixin
from ._sqlite_staging import _SQLiteStagingMixin
from ._sqlite_verify import _SQLiteVerifyMixin
from ._sqlite_verifier import _SQLiteVerifierMixin


class HCMAMemorySQLite(
    _SQLiteSchemaMixin,
    _SQLiteQuorumMixin,
    _SQLiteSearchMixin,
    _SQLiteVerifyMixin,
    _SQLiteStagingMixin,
    _SQLiteVerifierMixin,
    _SQLiteQuarantineMixin,
):
    def __init__(self, path, seq_start=0, create_schema=True, read_only=False, anchor_path=None):
        _validate_no_nul(path)
        self.path = path
        self.read_only = bool(read_only)
        # External anchor (P0 A1): publish (seq, head_hash) outside the store; use env if not supplied.
        self.anchor_path = anchor_path if anchor_path is not None else os.environ.get("HCMA_ANCLA_PATH", "")
        self._revocaciones_cache = None  # caché de _active_revocations (invalida en delete/restore)
        if read_only:
            # Read-only dashboard/audit mode opens with mode=ro, without write PRAGMAs or schema
            # creation. Any attempted write raises "readonly database" (V26/V60/V67).
            from urllib.parse import quote
            self.conn = sqlite3.connect(f"file:{quote(path, safe='/')}?mode=ro", uri=True)
            self.conn.row_factory = sqlite3.Row
            self.conn.execute("PRAGMA busy_timeout=5000")
            self.conn.execute("PRAGMA query_only=ON")
            self.conn.execute("PRAGMA trusted_schema=OFF")
            self.conn.execute("PRAGMA temp_store=MEMORY")
            return
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=FULL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.execute("PRAGMA busy_timeout=5000")
        self.conn.execute("PRAGMA trusted_schema=OFF")
        self.conn.execute("PRAGMA temp_store=MEMORY")
        if create_schema:
            self._create_schema()
        if not _denylist_key_cached() and _store_has_tombstones(self.conn) and not _denylist_key_configured():
            raise ValueError(
                "store con tombstones de revocación y sin HCMA_DENYLIST_KEY/_FILE: "
                "fijá la clave HMAC del denylist (estable entre procesos) para verificar el bloqueo exacto")
        # Idempotent payload cutover marker: subsequent writes have versioned provenance payloads (pv=2).
        self.mark_payload_version()
        if seq_start:
            self.conn.execute(
                "INSERT INTO hcma_meta(k,v) VALUES('seq_floor',?) "
                "ON CONFLICT(k) DO UPDATE SET v=MAX(CAST(v AS INTEGER), excluded.v)",
                (str(seq_start),))
            self.conn.commit()

    # ── helpers ────────────────────────────────────────────────────────────────
    def _fact(self, row):
        return {"key": row["key"], "value": _dec(row["value"]), "unit": row["unit"],
                "version": row["version"], "verified": bool(row["verified"]),
                "authority": bool(row["authority"]), "stale": bool(row["stale"]),
                "fuente": row["fuente"], "meta": _dec(row["meta"]),
                "derived_from": _dec(row["derived_from"])}

    def _lineage_ok(self, derived_from, target_key=None):
        if target_key is not None and not _lineage_scope_ok(target_key, derived_from):
            return False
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
        """Record a write with its complete payload (lineage, authority, metadata and session)."""
        authority = int(verified) if authority is None else int(authority)
        return self._append_log("write", key, version, {
            "pv": PAYLOAD_VER, "v": version, "k": key, "val": value, "u": unit,
            "ver": bool(verified), "auth": bool(authority), "f": source,
            "df": derived_from or {}, "meta": meta or {}, "sid": session_id,
        })

    def _invalidate_descendants(self, key, cause_key=None, cause_version=None):
        """Transitively mark descendants of old key versions stale and record an op=stale
        event with cause and affected versions in the hash chain (#288 / V46 chunked UPDATE)."""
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
            for batch in _iter_chunks(affected):
                ph = ",".join("?" * len(batch))
                c.execute(f"UPDATE facts SET stale=1, authority=0 WHERE version IN ({ph})", batch)
            self._append_log("stale", key, -1, {
                "pv": PAYLOAD_VER, "op": "stale", "cause_key": cause_key,
                "cause_version": cause_version, "affected": affected,
            })
        return affected

    def _transitive_descendants(self, key):
        """Return the transitive closure of descendants through lineage without filtering
        verified or authority (iterative BFS/DFS with chunked SQLite IN queries, #288 / V46)."""
        c = self.conn
        frontier = [r["version"] for r in c.execute(
            "SELECT version FROM facts WHERE key=?", (key,)).fetchall()]
        seen = set()
        while frontier:
            pending = [v for v in frontier if v not in seen]
            if not pending:
                break
            seen.update(pending)
            nxt = []
            for batch in _iter_chunks(pending):
                ph = ",".join("?" * len(batch))
                for r in c.execute(
                        f"SELECT child_version FROM lineage WHERE dep_version IN ({ph})", batch).fetchall():
                    if r["child_version"] not in seen:
                        nxt.append(r["child_version"])
            frontier = nxt
        out = []
        for batch in _iter_chunks(sorted(seen)):
            ph = ",".join("?" * len(batch))
            for r in c.execute(
                    f"SELECT key, version, verified, authority, stale FROM facts WHERE version IN ({ph})",
                    batch).fetchall():
                out.append({"key": r["key"], "version": r["version"],
                            "verified": bool(r["verified"]), "authority": bool(r["authority"]),
                            "stale": bool(r["stale"])})
        return out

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
        _validate_no_nul(key, unit, source)
        if isinstance(key, str) and key.startswith("U:"):
            raise ValueError("uppercase 'U:' private prefix is invalid (use lowercase 'u:')")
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
                verified = (bool(verified) and source in TRUSTED_SOURCES
                            and self._lineage_ok(derived_from, target_key=key))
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
                      intent=None, expected_value_hash=None, admin_override=False):
        """Promote an unverified chat claim through a human action. Create a new version
        with source 'promocion:humano' and derived_from=[claim]; the original claim remains
        unverified as lineage evidence. meta.evidence records what was approved. Binds the
        decision atomically inside BEGIN IMMEDIATE to (claimed_version, claim_value_sha256)
        and rejects BiDi/Cf spoofing characters (#281 / V4) and cross-owner promotion (I9)."""
        _validate_no_nul(key, author)
        if isinstance(key, str) and key.casefold().startswith("spec_ratificacion:"):
            raise ValueError("spec_ratificacion:* cannot be promoted (reserved for ratify_spec)")
        owner = owner_from_key(key)
        if owner is not None and not admin_override:
            try:
                caller_owner = canonical_owner_id(author)
            except ValueError:
                caller_owner = None
            if caller_owner != owner:
                raise ValueError(f"cannot promote private claim of owner {owner!r} as {author!r}")
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            claim = self.get_version(key, claimed_version)
            val_sha = _verify_claim_promotion(key, claim, expected_value_hash=expected_value_hash)
            m = self._denylist_match(key, claim["value"], intent=intent)
            if m is not None:
                raise ValueError(_message_denylist(m))
            cur = self.current(key)
            if cur is not None and cur["value"] == claim["value"] and cur["unit"] == claim["unit"]:
                c.execute("ROLLBACK")
                return cur["version"]
            newer = [r["version"] for r in c.execute(
                "SELECT version FROM facts WHERE key=? AND version>? AND verified=0 "
                "AND authority=0 AND stale=0 ORDER BY version",
                (key, claimed_version)).fetchall()]
            derived_from = {key: claimed_version}
            meta = dict(claim.get("meta") or {})
            meta.update({"tipo": "promocion", "promovido_por": author,
                         "promovido_desde": claimed_version, "evidence": evidence,
                         "claim_value_sha256": val_sha})
            if owner is not None and admin_override:
                meta["admin_override"] = True
            if newer:
                meta["newer_claims"] = newer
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
                for batch in _iter_chunks(affected):
                    ph = ",".join("?" * len(batch))
                    c.execute(f"UPDATE facts SET stale=1, authority=0 WHERE version IN ({ph})", batch)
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
        pref = "u:" + owner_id + ":"
        c = self.conn
        # cualquier versión NO-stale (verified O claimed) del dueño: substr exacto (sin comodines LIKE,
        # para que un username con '_' como 'a_b' jamás borre 'u:axb:*', #282 / V3).
        priv = [r["key"] for r in c.execute(
            "SELECT DISTINCT key FROM facts WHERE substr(key, 1, ?) = ? AND stale=0",
            (len(pref), pref)).fetchall()]
        # (fix) no purgar claves INTERNAS del dueño (tombstone `revocado:` / memo `intento:`):
        # delete() sobre ellas crearía un tombstone anidado (`u:<dueño>:revocado:revocado:...`).
        priv = [k for k in priv if not _is_internal_key(k)]
        pub = []
        if delete_public:
            pub = [r["key"] for r in c.execute(
                "SELECT DISTINCT key FROM facts "
                "WHERE lower(substr(key, 1, 2)) <> 'u:' AND stale=0 "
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
