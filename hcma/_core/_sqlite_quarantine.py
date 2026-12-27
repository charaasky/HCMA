# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Cuarentena + voto asimétrico (Carril 2): registro de fuentes preregistradas.

Mixin for HCMAMemorySQLite. En este Paso (schema) solo vive el REGISTRO GOBERNADO de fuentes
preregistradas (`source:<id>` → independence_class de peso +1). La tabla de votos
(`quarantine_votes`) y los tombstones (`veto_tombstones`) se definen en `_sqlite_schema.py`; el
motor de voto/consolidación/TTL-GC se implementa en un Paso posterior.

El alta/revocación SON métodos del plano confiable (el Monitor las expone SOLO vía GOVERNANCE_OPS;
el agente, restringido a `propuesta_write`, jamás las alcanza). Una fuente revocada deja de poder
emitir +1, pero los hechos ya consolidados no se retiran (retract/delete aparte).
"""
import time

from ._sqlite_helpers import _accept_legacy_user_keyword


def _ts():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class _SQLiteQuarantineMixin:
    """Registro/revocación de fuentes preregistradas (gobernado, no alcanzable por agente)."""

    @staticmethod
    def _validate_source_id(source_id):
        if not isinstance(source_id, str) or not source_id:
            raise ValueError("source_id must be a non-empty string")
        if not source_id.startswith("source:"):
            raise ValueError("source_id must start with 'source:' (independence_class de peso +1)")

    @_accept_legacy_user_keyword
    def register_source(self, source_id, pubkey_hex="", *, author, session_id=None):
        """ALTA (gobernanza): inserta una fuente preregistrada activa.

        Rechaza duplicado (PK `source_id`). `pubkey_hex` es la clave pública del firmante de la
        fuente (verificación de firma fuera de este Paso). Devuelve el `source_id` normalizado.
        """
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
        """REVOCACIÓN (gobernanza): marca `status='revoked'`. No borra la fila (audit trail).

        No retira hechos ya consolidados; solo impide NUEVOS +1 de esta clase (el motor consulta
        `status='active'`).
        """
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
