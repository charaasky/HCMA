# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Whitelist gobernada de verificadores no-LLM (`verifier_config`) — Carril determinista.

Mixin for HCMAMemorySQLite. Las operaciones de alta/rotación/revocación SON métodos del plano
confiable (el Monitor las expone SOLO vía GOVERNANCE_OPS; el agente, restringido a
`propuesta_write`, jamás las alcanza). `config_hash` es el hash canónico SHA-256 de
`(verifier, pin, isolation, axioms)`, re-verificable OFFLINE por `hcma_audit.py`.

Convivencia con la vía base: `calculator`/`calculadora` siguen en `TRUSTED_SOURCES` (vía base,
`escribir_calculo`). `verifier:*` es la vía del Carril determinista: NO está en `TRUSTED_SOURCES`
y exige una config ACTIVA + evidencia (derived_from / proof_digest), blindada por
`facts_verifier_bi/bu` en `_sqlite_schema.py`.
"""
import hashlib
import json
import time

from ._sqlite_helpers import _accept_legacy_user_keyword

VERIFIER_SOURCES = (
    "verifier:calculator",
    "verifier:lean",
    "verifier:symbolic",
    "verifier:cross_check",
)
VERIFIER_ISOLATIONS = ("microvm", "gvisor", "bwrap", "reject")


def _ts():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class _SQLiteVerifierMixin:
    """Alta/rotación/revocación/resolución de `verifier_config` (gobernado, no alcanzable por agente)."""

    @staticmethod
    def verifier_config_hash(verifier, pin, isolation, axioms=None):
        """Hash canónico SHA-256 de `(verifier, pin, isolation, axioms)`.

        `axioms` se ordena y serializa en JSON canónico (sort_keys, sin espacios, unicode sin
        escape): dos configs iguales dan el mismo hash, y un cambio de pin/isolation/whitelist
        cambia el hash (detectable offline).
        """
        canon = json.dumps(
            {"verifier": verifier, "pin": pin, "isolation": isolation,
             "axioms": sorted(axioms or [])},
            sort_keys=True, ensure_ascii=False, separators=(",", ":"),
        )
        return hashlib.sha256(canon.encode("utf-8")).hexdigest()

    @staticmethod
    def _validate_verifier(verifier, pin, isolation, axioms):
        if verifier not in VERIFIER_SOURCES:
            raise ValueError(f"verifier must be one of {VERIFIER_SOURCES}, got {verifier!r}")
        if not isinstance(pin, str) or not pin.strip():
            raise ValueError("verifier pin must be a non-empty string")
        if isolation not in VERIFIER_ISOLATIONS:
            raise ValueError(f"isolation must be one of {VERIFIER_ISOLATIONS}, got {isolation!r}")
        if not isinstance(axioms, (list, tuple)):
            raise ValueError("axioms must be a list")
        if not all(isinstance(a, str) for a in axioms):
            raise ValueError("axioms must be a list of strings")

    @_accept_legacy_user_keyword
    def register_verifier(self, verifier, pin, isolation, axioms=None, *, author,
                          session_id=None):
        """ALTA (gobernanza): inserta una config activa y devuelve su `config_hash`.

        Rechaza duplicado (PK `verifier`); para cambiar una config activa usar `rotate_verifier`.
        """
        axioms = list(axioms or [])
        self._validate_verifier(verifier, pin, isolation, axioms)
        config_hash = self.verifier_config_hash(verifier, pin, isolation, axioms)
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            c.execute(
                "INSERT INTO verifier_config(verifier,pin,isolation,axioms,config_hash,status,updated_at,updated_by) "
                "VALUES(?,?,?,?,?,'active',?,?)",
                (verifier, pin, isolation, json.dumps(axioms, ensure_ascii=False),
                 config_hash, _ts(), author),
            )
            c.execute(
                "INSERT INTO verifier_config_log(verifier,op,config_hash,ts,author) VALUES(?,?,?,?,?)",
                (verifier, "register", config_hash, _ts(), author),
            )
            c.execute("COMMIT")
        except Exception:
            c.execute("ROLLBACK")
            raise
        return config_hash

    @_accept_legacy_user_keyword
    def rotate_verifier(self, verifier, pin, isolation, axioms=None, *, author,
                        session_id=None):
        """ROTACIÓN (gobernanza): actualiza pin/isolation/axioms y recomputa `config_hash`.

        Exige que la config ya exista. El hash nuevo invalida hechos consolidados con el hash viejo
        solo a efectos de evidencia; los hechos ya canónicos no se retiran (retract/delete aparte).
        """
        axioms = list(axioms or [])
        self._validate_verifier(verifier, pin, isolation, axioms)
        config_hash = self.verifier_config_hash(verifier, pin, isolation, axioms)
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            n = c.execute(
                "UPDATE verifier_config SET pin=?, isolation=?, axioms=?, config_hash=?, "
                "status='active', updated_at=?, updated_by=? WHERE verifier=?",
                (pin, isolation, json.dumps(axioms, ensure_ascii=False),
                 config_hash, _ts(), author, verifier),
            ).rowcount
            if n:
                c.execute(
                    "INSERT INTO verifier_config_log(verifier,op,config_hash,ts,author) VALUES(?,?,?,?,?)",
                    (verifier, "rotate", config_hash, _ts(), author),
                )
            c.execute("COMMIT")
        except Exception:
            c.execute("ROLLBACK")
            raise
        return n

    @_accept_legacy_user_keyword
    def revoke_verifier(self, verifier, *, author, session_id=None):
        """REVOCACIÓN (gobernanza): marca `status='revoked'`. No borra la fila (audit trail).

        No retira hechos ya consolidados (retract/delete aparte); solo impide NUEVAS consolidaciones
        con esta config (facts_verifier_bi exige status='active').
        """
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            cur = c.execute(
                "SELECT config_hash FROM verifier_config WHERE verifier=?", (verifier,)
            ).fetchone()
            n = c.execute(
                "UPDATE verifier_config SET status='revoked', updated_at=?, updated_by=? "
                "WHERE verifier=?",
                (_ts(), author, verifier),
            ).rowcount
            if n and cur is not None:
                c.execute(
                    "INSERT INTO verifier_config_log(verifier,op,config_hash,ts,author) VALUES(?,?,?,?,?)",
                    (verifier, "revoke", cur["config_hash"], _ts(), author),
                )
            c.execute("COMMIT")
        except Exception:
            c.execute("ROLLBACK")
            raise
        return n

    def active_verifier(self, verifier):
        """Resuelve la config ACTIVA de `verifier`, o None si no existe/está revocada.

        El despacho del Monitor debe tratar `None` o `isolation='reject'` como fail-closed.
        """
        row = self.conn.execute(
            "SELECT verifier,pin,isolation,axioms,config_hash FROM verifier_config "
            "WHERE verifier=? AND status='active'",
            (verifier,),
        ).fetchone()
        if row is None:
            return None
        return {
            "verifier": row["verifier"],
            "pin": row["pin"],
            "isolation": row["isolation"],
            "axioms": json.loads(row["axioms"] or "[]"),
            "config_hash": row["config_hash"],
        }

    def known_verifier_config_hashes(self, verifier):
        """Todos los `config_hash` que fueron ACTIVOS para `verifier` (historial append-only).

        La rotación sobrescribe `verifier_config.config_hash` (PK=verifier), así que un hecho
        histórico consolidado con un hash viejo solo se re-valida contra este log (hcma_audit.py).
        """
        rows = self.conn.execute(
            "SELECT config_hash FROM verifier_config_log "
            "WHERE verifier=? AND op IN ('register','rotate')",
            (verifier,),
        ).fetchall()
        return {r["config_hash"] for r in rows}
