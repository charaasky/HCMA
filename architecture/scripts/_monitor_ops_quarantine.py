# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Wiring INTERNO del Carril 2 (cuarentena + cross_check) en la capa Monitor/daemon (Issue #274).

NO abre AGENT_OPS ni agrega ops de wire nuevas: estos métodos los invoca el daemon EN PROCESO
(`canal=None`, código confiable del Monitor) o un runner del Monitor. El agente (restringido a
`propuesta_write`) jamás los alcanza. Por eso NO se toca `monitor_channels.GOVERNANCE_OPS` ni
`spec/lean/HCMA.lean` (cuyo `governanceOp` espeja 1:1 a GOVERNANCE_OPS y se verifica bidireccional
en `test_lean_differential.py`).

Dos fases (TOCTOU efectivo), igual que `promote_batch`:

  - FASE 1 (fuera de lock): `run_cross_check_vote` corre `cross_check` REAL en sandbox bwrap
    (ngspice, timeout fail-closed) y registra el voto +1/-1 vía `record_vote` (que abre SU PROPIO
    `BEGIN IMMEDIATE`). Si cross_check no puede correr, NO emite voto (fail-closed: nunca afirma).
  - FASE 2 (lock): `run_quarantine_decision` decide `consolidate`/`veto`/`stop_and_ask`/`pending`;
    si `consolidate`, `consolidate_claim` revalida quórum + ausencia de veto/tombstone DENTRO de su
    `BEGIN IMMEDIATE`. STOP-AND-ASK se reporta SIN tocar `facts` (lo escala el humano/gobernanza).

Estos métodos son pipeline del plano confiable: el daemon ya re-verifica el store completo al
arranque (`verify(full=True)`) y aplica `safe_mode` en `request()` para los canales no confiables;
acá se asume que el caller (el propio Monitor) ya condujo esa decisión.
"""
import json


class _MonitorQuarantineOpsMixin:
    """Pipeline interno del Monitor: cross_check → voto → decisión → consolidación / GC."""

    # ── lectura de un claim en cuarentena (por seq) ──────────────────────────────
    def _quarantine_claim(self, staging_seq):
        mem = self.memory
        row = mem.conn.execute(
            "SELECT key, value, unit, fuente, epistemic_kind FROM staging_events "
            "WHERE seq=? AND status='pending'",
            (staging_seq,),
        ).fetchone()
        if row is None:
            return None
        return {
            "seq": staging_seq,
            "key": row["key"],
            "value": json.loads(row["value"]),
            "unit": row["unit"],
            "fuente": row["fuente"],
            "epistemic_kind": row["epistemic_kind"],
            "claim_hash": mem.staging_claim_hash(staging_seq),
        }

    # ── FASE 1: cross_check real + voto (fuera de BEGIN IMMEDIATE) ────────────────
    def run_cross_check_vote(self, staging_seq, *, runner=None):
        """Corre `cross_check` REAL en sandbox y registra el voto +1/-1 de `verifier:cross_check`.

        La verificación externa corre FUERA de cualquier `BEGIN IMMEDIATE`; `record_vote` (que abre
        su propio lock) persiste el resultado. Si cross_check no puede correr (config ausente/
        revocada, `isolation != bwrap`, ngspice/bwrap ausente, timeout, magnitudes inválidas),
        NO emite voto (fail-closed: nunca afirma). `runner` permite inyectar un verificador en tests
        (sin mock de ngspice), manteniendo idéntico el camino de dos fases.
        """
        mem = self.memory
        claim = self._quarantine_claim(staging_seq)
        if claim is None:
            return {"ok": False, "why": "no_pending_claim", "voted": False}

        from verifier_dispatch import run_cross_check
        ev_view = {"value": claim["value"]}
        res = (runner or run_cross_check)(ev_view, mem)
        vote = res.get("vote")
        if vote not in (1, -1):
            return {"ok": False, "why": res.get("why") or "cross_check_no_voto",
                    "voted": False, "resultado": res.get("resultado")}
        try:
            record = mem.record_vote(staging_seq, claim["claim_hash"],
                                     "verifier:cross_check", vote, author="monitor")
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "why": f"record_vote_error: {type(e).__name__}: {e}",
                    "voted": False}
        return {"ok": True, "vote": vote, "claim_hash": claim["claim_hash"],
                "resultado": res.get("resultado"), "record": record}

    # ── FASE 2: decisión + consolidación (revalidación dentro del lock) ───────────
    def run_quarantine_decision(self, staging_seq, *, theta=None):
        """Decide el outcome del claim y, si `consolidate`, consolida revalidando dentro del lock.

        `theta` por defecto = 2 (riesgo bajo/medio); el caller (política/daemon) puede subirlo a 3
        (riesgo alto) vía `theta_for_risk(connectors.effective_risk(...))`. El dict devuelto incluye
        la decisión (`consolidate`/`veto`/`stop_and_ask`/`pending`) y, si aplica, el resultado de
        `consolidate_claim` (`consolidated` bool + detalle).
        """
        mem = self.memory
        if theta is None:
            theta = 2
        d = mem.quarantine_decision(staging_seq, theta)
        if d.get("decision") == "consolidate":
            r = mem.consolidate_claim(staging_seq, theta, author="monitor")
            d["consolidate"] = r
            d["consolidated"] = bool(r.get("ok"))
        return d

    def run_quarantine_gc(self):
        """GC de ventana fija (7d/30d/tombstone) FUERA del hash-chain, delegando al core."""
        return self.memory.gc_quarantine()

    # ── loop completo del Monitor (dos fases) ─────────────────────────────────────
    def run_quarantine(self, staging_seq=None, *, theta=None, runner=None):
        """Loop del Monitor: cross_check → decisión → consolidación sobre claims `pending`.

        Sin `staging_seq`, recorre TODOS los `pending` en orden FIFO (`seq`). Devuelve una lista de
        `{"seq", "vote", "decision"}`. Los `stop_and_ask` quedan reportados para escalamiento
        humano (no se tocan hechos canónicos).
        """
        mem = self.memory
        if staging_seq is not None:
            seqs = [staging_seq]
        else:
            rows = mem.conn.execute(
                "SELECT seq FROM staging_events WHERE status='pending' ORDER BY seq ASC"
            ).fetchall()
            seqs = [r["seq"] for r in rows]
        out = []
        for seq in seqs:
            v = self.run_cross_check_vote(seq, runner=runner)
            d = self.run_quarantine_decision(seq, theta=theta)
            out.append({"seq": seq, "vote": v, "decision": d})
        return out
