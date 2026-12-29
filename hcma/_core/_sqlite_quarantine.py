# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Cuarentena + voto asimétrico (Carril 2): fuentes preregistradas + motor de consolidación.

Mixin for HCMAMemorySQLite. Este módulo cubre:

  - REGISTRO GOBERNADO de fuentes preregistradas (`source:<id>` → independence_class de peso +1),
    con historial append-only (`preregistered_sources_log`).
  - MOTOR de voto/consolidación por quórum θ sobre clases de independencia distintas (anti-eco),
    con veto -1 por `claim_hash` (nunca por key global) y recibo auditable
    (`meta.consolidation_receipt`) al consolidar en `facts` con fuente `verifier:cross_check`.
  - GC de ventana fija (7d sin +1 / 30d desde el primer +1 / tombstone 90d) FUERA del hash-chain.

Las tablas (`quarantine_votes`, `veto_tombstones`, `preregistered_sources`) y sus triggers viven en
`_sqlite_schema.py`. El agente jamás alcanza estos métodos (el Monitor los expone SOLO vía
GOVERNANCE_OPS); el voto lo emite el Monitor tras correr el verificador no-LLM en sandbox.
"""
import hashlib
import json
import time

from ._sqlite_helpers import _accept_legacy_user_keyword, _dec, _enc

_TS_FMT = "%Y-%m-%dT%H:%M:%SZ"
_VETO_TTL_DAYS = 90  # tombstone de veto: ventana fija (espejo de I13/denylist)


def _ts():
    return time.strftime(_TS_FMT, time.gmtime())


def _ts_plus_days(days):
    return time.strftime(_TS_FMT, time.gmtime(time.time() + days * 86400))


def _ts_ago(days):
    return time.strftime(_TS_FMT, time.gmtime(time.time() - days * 86400))


def theta_for_risk(risk):
    """θ del quórum según `connectors.effective_risk`: 2 para riesgo bajo/medio (0/1), 3 para alto (2).

    El modelo solo puede SUBIR el riesgo (nunca bajarlo), así que θ nunca se reduce por input del
    agente (espejo de `effective_risk` = max(estático, argumento, declarado)).
    """
    return 2 if int(risk) < 2 else 3


class _SQLiteQuarantineMixin:
    """Registro de fuentes preregistradas + motor de voto/consolidación/GC del Carril 2."""

    # ── registro gobernado de fuentes preregistradas ──────────────────────────────
    @staticmethod
    def _validate_source_id(source_id):
        if not isinstance(source_id, str) or not source_id:
            raise ValueError("source_id must be a non-empty string")
        if not source_id.startswith("source:"):
            raise ValueError("source_id must start with 'source:' (independence_class de peso +1)")

    @_accept_legacy_user_keyword
    def register_source(self, source_id, pubkey_hex="", *, author, session_id=None):
        """ALTA (gobernanza): inserta una fuente preregistrada activa + log append-only."""
        self._validate_source_id(source_id)
        pubkey_hex = pubkey_hex or ""
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            c.execute(
                "INSERT INTO preregistered_sources(source_id,pubkey_hex,status,updated_at,updated_by) "
                "VALUES(?,?,'active',?,?)",
                (source_id, pubkey_hex, _ts(), author),
            )
            c.execute(
                "INSERT INTO preregistered_sources_log(source_id,op,ts,author) VALUES(?,?,?,?)",
                (source_id, "register", _ts(), author),
            )
            c.execute("COMMIT")
        except Exception:
            c.execute("ROLLBACK")
            raise
        return source_id

    @_accept_legacy_user_keyword
    def revoke_source(self, source_id, *, author, session_id=None):
        """REVOCACIÓN (gobernanza): marca `status='revoked'` + log append-only. No borra la fila."""
        self._validate_source_id(source_id)
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            n = c.execute(
                "UPDATE preregistered_sources SET status='revoked', updated_at=?, updated_by=? "
                "WHERE source_id=?",
                (_ts(), author, source_id),
            ).rowcount
            if n:
                c.execute(
                    "INSERT INTO preregistered_sources_log(source_id,op,ts,author) VALUES(?,?,?,?)",
                    (source_id, "revoke", _ts(), author),
                )
            c.execute("COMMIT")
        except Exception:
            c.execute("ROLLBACK")
            raise
        return n

    def active_source(self, source_id):
        """Resuelve una fuente preregistrada ACTIVA, o None si no existe/está revocada."""
        row = self.conn.execute(
            "SELECT source_id, pubkey_hex FROM preregistered_sources "
            "WHERE source_id=? AND status='active'",
            (source_id,),
        ).fetchone()
        if row is None:
            return None
        return {"source_id": row["source_id"], "pubkey_hex": row["pubkey_hex"]}

    # ── motor de voto / veto / consolidación ──────────────────────────────────────
    @staticmethod
    def _claim_hash(key, value, unit):
        """Hash de contenido del claim (anti-eco entre re-ingestas): canon JSON sha256.

        Solo (key, value, unit), SIN fuente: re-ingestar el mismo contenido falso desde otra fuente
        produce el MISMO claim_hash, así el tombstone de 90d sigue bloqueándolo y los votos de
        fuentes distintas se agregan sobre el mismo contenido (no se fragmentan).
        """
        canon = json.dumps(
            {"key": key, "value": value, "unit": unit},
            sort_keys=True, ensure_ascii=False, separators=(",", ":"),
        )
        return hashlib.sha256(canon.encode("utf-8")).hexdigest()

    def staging_claim_hash(self, staging_seq):
        """Devuelve el claim_hash (contenido) de un evento de staging, o None si no existe."""
        row = self.conn.execute(
            "SELECT key, value, unit FROM staging_events WHERE seq=?",
            (staging_seq,),
        ).fetchone()
        if row is None:
            return None
        return self._claim_hash(row["key"], _dec(row["value"]), row["unit"])

    def _positive_classes(self, claim_hash):
        rows = self.conn.execute(
            "SELECT independence_class FROM quarantine_votes WHERE claim_hash=? AND vote=1",
            (claim_hash,),
        ).fetchall()
        return sorted({r["independence_class"] for r in rows})

    def _negative_classes(self, claim_hash):
        rows = self.conn.execute(
            "SELECT independence_class FROM quarantine_votes WHERE claim_hash=? AND vote=-1",
            (claim_hash,),
        ).fetchall()
        return sorted({r["independence_class"] for r in rows})

    def has_active_veto(self, claim_hash):
        """¿Hay un veto -1 activo (tombstone no vencido) para este claim_hash?"""
        row = self.conn.execute(
            "SELECT 1 FROM veto_tombstones WHERE claim_hash=?", (claim_hash,)
        ).fetchone()
        return row is not None

    def quarantine_decision(self, staging_seq, theta):
        """Decide el outcome de un claim en cuarentena (Capa Monitor, STOP-AND-ASK acotado).

        - `stop_and_ask`: (a) hay un veto -1 de una clase fuerte Y Y existe +1 de OTRA clase
          fuerte X (X≠Y) — desacuerdo entre vías independientes fuertes; o (b) el valor del claim
          contradice un hecho vigente en `current(key)`.
        - `veto`: hay un veto -1 SIN conflicto fuerte (descarte silencioso en cuarentena).
        - `consolidate`: quórum θ alcanzado y sin veto/tombstone.
        - `pending`: todavía no alcanza quórum.
        """
        row = self.conn.execute(
            "SELECT key, value, unit FROM staging_events WHERE seq=?", (staging_seq,)
        ).fetchone()
        if row is None:
            return {"decision": "pending", "detalle": "no_claim"}
        key = row["key"]
        value = _dec(row["value"])
        unit = row["unit"]
        claim_hash = self._claim_hash(key, value, unit)

        pos = self._positive_classes(claim_hash)
        neg = self._negative_classes(claim_hash)
        vetoed = self.has_active_veto(claim_hash)

        # desacuerdo entre vías fuertes independientes: -1 de Y y +1 de X (X ≠ Y)
        if vetoed and pos:
            return {"decision": "stop_and_ask", "detalle": "conflicto_vias_fuertes",
                    "pos": pos, "neg": neg, "claim_hash": claim_hash}

        # choque contra un hecho vigente: el claim propone un valor distinto al canónico
        cur = self.current(key)
        if cur is not None and json.dumps(cur["value"], sort_keys=True) != json.dumps(value, sort_keys=True):
            return {"decision": "stop_and_ask", "detalle": "contradice_current",
                    "key": key, "claim_hash": claim_hash}

        if vetoed:
            return {"decision": "veto", "detalle": "veto_sin_conflicto", "claim_hash": claim_hash}

        if len(pos) >= theta:
            return {"decision": "consolidate", "detalle": "quorum", "claim_hash": claim_hash}

        return {"decision": "pending", "detalle": "quorum_incompleto",
                "n_pos": len(pos), "theta": theta, "claim_hash": claim_hash}

    def record_vote(self, staging_seq, claim_hash, independence_class, vote, *,
                    author="monitor"):
        """Registra un voto +1/-1 en `quarantine_votes`.

        El trigger `quarantine_votes_weight_bi` ya rechaza (fail-closed) un +1 de peso 0 o de una
        clase inactiva. Un -1 es un veto: crea tombstone (90d) POR claim_hash y descarta el claim en
        cuarentena (silencioso, sin degradar hechos canónicos ni tocar la key global).
        """
        if vote not in (1, -1):
            raise ValueError("vote must be 1 or -1")
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            c.execute(
                "INSERT INTO quarantine_votes(staging_seq,claim_hash,independence_class,vote,ts) "
                "VALUES(?,?,?,?,?)",
                (staging_seq, claim_hash, independence_class, vote, _ts()),
            )
            if vote == -1:
                c.execute(
                    "INSERT OR REPLACE INTO veto_tombstones"
                    "(claim_hash,vetoed_at,veto_class,expires_at,epoch) VALUES(?,?,?,?,0)",
                    (claim_hash, _ts(), independence_class, _ts_plus_days(_VETO_TTL_DAYS)),
                )
                c.execute(
                    "UPDATE staging_events SET status='rejected', reject_reason=?, ts_resolved=? "
                    "WHERE seq=? AND status='pending'",
                    ("vetoed_by:" + independence_class, _ts(), staging_seq),
                )
            c.execute("COMMIT")
        except Exception:
            c.execute("ROLLBACK")
            raise
        return {"ok": True, "claim_hash": claim_hash, "vote": vote}

    def consolidate_claim(self, staging_seq, theta, *, author="monitor", session_id=None):
        """Consolida un claim en cuarentena a `facts` (fuente `verifier:cross_check`).

        Regla (Carril 2): #(clases +1 DISTINTAS) ≥ θ ∧ cero veto/tombstone activo. La revalidación
        de quórum y ausencia de veto/tombstone se hace DENTRO de `BEGIN IMMEDIATE`, justo antes del
        INSERT (TOCTOU efectivo). Emite `meta.consolidation_receipt` auditable (clases ordenadas,
        θ, claim_hash, 0 vetos) y `meta.verifier_config_hash` de la config ACTIVA de
        `verifier:cross_check` (exigido por `facts_verifier_bi`).
        """
        if int(theta) < 1:
            raise ValueError("theta must be >= 1")
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            row = c.execute(
                "SELECT * FROM staging_events WHERE seq=? AND status='pending'",
                (staging_seq,),
            ).fetchone()
            if row is None:
                c.execute("COMMIT")
                return {"ok": False, "detalle": "no_pending_claim"}
            k_name = row["key"]
            val = _dec(row["value"])
            unit = row["unit"]
            meta_in = dict(_dec(row["meta"]) or {})
            df_in = dict(_dec(row["derived_from"]) or {})

            claim_hash = self._claim_hash(k_name, val, unit)

            # revalidar quórum + ausencia de veto/tombstone dentro del lock (dos fases)
            pos = self._positive_classes(claim_hash)
            if len(pos) < theta:
                c.execute("COMMIT")
                return {"ok": False, "detalle": f"quorum_not_reached ({len(pos)}/{theta})"}
            if self.has_active_veto(claim_hash):
                c.execute("COMMIT")
                return {"ok": False, "detalle": "vetoed_claim"}

            # config ACTIVA de verifier:cross_check (facts_verifier_bi la exige + hash)
            cfg = self.active_verifier("verifier:cross_check")
            if cfg is None:
                c.execute("COMMIT")
                return {"ok": False, "detalle": "verifier_cross_check_not_active"}

            # linaje: si el claim declara derived_from, debe cerrar (insumos canónicos vigentes).
            if df_in and (self._auto_dependency(k_name, df_in) or not self._lineage_ok(df_in)):
                c.execute("COMMIT")
                return {"ok": False, "detalle": "invalid_or_unverified_lineage"}

            receipt = {
                "classes": pos,
                "threshold": theta,
                "vetoes": 0,
                "claim_hash": claim_hash,
            }
            meta_out = dict(meta_in)
            meta_out.update({
                "tipo": "consolidacion_cuarentena",
                "verifier_config_hash": cfg["config_hash"],
                "consolidation_receipt": receipt,
                "consolidado_por": author,
            })

            version = c.execute("SELECT COALESCE(MAX(version),0)+1 FROM facts").fetchone()[0]
            self._invalidate_descendants(k_name, cause_key=k_name, cause_version=version)
            c.execute("UPDATE facts SET authority=0 WHERE key=? AND authority=1", (k_name,))
            c.execute(
                "INSERT INTO facts(version,key,value,unit,verified,authority,stale,fuente,meta,derived_from) "
                "VALUES(?,?,?,?,1,1,0,'verifier:cross_check',?,?)",
                (version, k_name, _enc(val), unit, _enc(meta_out), _enc(df_in)),
            )
            for dk, dv in df_in.items():
                c.execute(
                    "INSERT INTO lineage(child_version,dep_key,dep_version) VALUES(?,?,?)",
                    (version, dk, dv),
                )
            self._log(version, k_name, val, unit, True, "verifier:cross_check",
                      derived_from=df_in, authority=1, meta=meta_out,
                      session_id=session_id or row["session_id"])
            head = c.execute("SELECT v FROM hcma_meta WHERE k='last_log_hash'").fetchone()
            head_hash = head[0] if head else ""
            c.execute(
                "UPDATE staging_events SET status='promoted', promoted_version=?, "
                "receipt_hash=?, ts_resolved=? WHERE seq=?",
                (version, head_hash, _ts(), staging_seq),
            )
            c.execute("COMMIT")
        except Exception:
            c.execute("ROLLBACK")
            raise
        self._anchor()
        return {"ok": True, "key": k_name, "version": version, "claim_hash": claim_hash,
                "classes": pos, "theta": theta}

    def gc_quarantine(self, now_ts=None):
        """GC de ventana fija FUERA del hash-chain (no toca facts ni facts_log ni el ancla).

        - claims `pending` SIN ningún +1 y `ts_enqueued` > 7d → DELETE (cascada limpia votos).
        - claims `pending` cuyo PRIMER +1 es > 30d (ventana fija, no deslizante, anti slow-drip) →
          DELETE (cascada).
        - tombstones con `expires_at` vencido → DELETE.
        Devuelve conteos. Nunca appendea a facts_log: un claim en cuarentena nunca fue un hecho.
        """
        now = now_ts or _ts()
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            n_tomb = c.execute(
                "DELETE FROM veto_tombstones WHERE expires_at < ?", (now,)
            ).rowcount

            n_no_plus = c.execute(
                "DELETE FROM staging_events WHERE status='pending' AND ts_enqueued < ? "
                "AND seq NOT IN (SELECT DISTINCT staging_seq FROM quarantine_votes WHERE vote=1)",
                (_ts_ago(7),),
            ).rowcount

            n_first_plus = c.execute(
                "DELETE FROM staging_events WHERE status='pending' AND seq IN ("
                "  SELECT staging_seq FROM quarantine_votes WHERE vote=1 "
                "  GROUP BY staging_seq HAVING MIN(ts) < ?"
                ")",
                (_ts_ago(30),),
            ).rowcount

            c.execute("COMMIT")
        except Exception:
            c.execute("ROLLBACK")
            raise
        return {"tombstones": n_tomb, "no_plus_7d": n_no_plus, "first_plus_30d": n_first_plus}
