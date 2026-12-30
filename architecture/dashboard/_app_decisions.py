# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Total memory mutations ledger and unified human decisions queue for the dashboard (#293).

Preserves deterministic Carril 1 and Carril 2 consolidation with zero human friction (Filter 2),
while exposing:
  1. `_memory_mutations`: complete causal audit view over `facts_log` + `staging_events`, classified
     by authority lane (`carril_1_verifier`, `carril_2_quarantine`, `humano_promocion`,
     `humano_ratificacion`, `claim_chat`, `observado_mcp`, `candidato_modelo`, `revocacion_borrado`,
     `gobernanza_quorum`, `canonico_semilla`, `sistema`).
  2. `_memory_decisions`: unified pending queue for human-only transitions (chat claim promotions,
     skill ratifications, multi-sig revocations, governed security actions, and pending quarantine
     items), precomputing `value_sha256` for end-to-end TOCTOU binding (#281 / V4) and enforcing
     owner isolation (`I9`) for non-admin users.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

_APP_MOD = None


def _bind_app(mod):
    global _APP_MOD
    _APP_MOD = mod


def _app():
    return _APP_MOD or sys.modules.get("app") or sys.modules[__name__]


def _classify_mutation_lane(op, fuente, verified, authority):
    """Deterministic classification of a memory mutation by authority/governance lane."""
    op_s = str(op or "")
    src = str(fuente or "")
    if op_s in ("delete", "retirar", "restore", "degradar_chat") or op_s.startswith("revocacion."):
        return "revocacion_borrado"
    if op_s.startswith("accion_gobernada.") or op_s.startswith("quorum."):
        return "gobernanza_quorum"
    if src == "verifier:cross_check":
        return "carril_2_quarantine"
    if src.startswith("verifier:") or src in ("calculator", "calculadora"):
        return "carril_1_verifier"
    if src == "promocion:humano":
        return "humano_promocion"
    if src == "ratificacion:humano":
        return "humano_ratificacion"
    if src.startswith("chat:"):
        return "claim_chat"
    if src.startswith("mcp:"):
        return "observado_mcp"
    if src == "modelo":
        return "candidato_modelo"
    if verified and authority:
        return "canonico_semilla"
    return "sistema"


def _extract_evidence(meta):
    if not isinstance(meta, dict):
        return {}
    keys = (
        "verifier_config_hash",
        "proof_digest",
        "consolidation_receipt",
        "claim_value_sha256",
        "promovido_por",
        "promovido_desde",
        "ratificado_por",
        "ratificado_desde",
        "evidence",
        "nota",
        "admin_override",
        "newer_claims",
        "conflicts_with",
        "usuario",
    )
    return {k: meta[k] for k in keys if k in meta and meta[k] is not None and meta[k] != ""}


def _has_table(conn, name):
    return conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
    ).fetchone() is not None


def _memory_mutations(limit=500, before_seq=None):
    """Complete causal mutations ledger (`facts_log` + `staging_events`) for human auditors (#293)."""
    m = _app()._memory()
    if m is None:
        return {"available": False, "mutations": [], "staging": [], "by_lane": {}}
    try:
        c = m.conn
        if before_seq is not None:
            rows = c.execute(
                "SELECT seq, ts, op, key, version, payload, hash FROM facts_log "
                "WHERE seq < ? ORDER BY seq DESC LIMIT ?",
                (before_seq, limit),
            ).fetchall()
        else:
            rows = c.execute(
                "SELECT seq, ts, op, key, version, payload, hash FROM facts_log "
                "ORDER BY seq DESC LIMIT ?",
                (limit,),
            ).fetchall()
        rows = list(reversed(rows))
        oldest_seq = rows[0]["seq"] if rows else None

        versions = sorted({int(r["version"]) for r in rows if r["version"] is not None and int(r["version"]) > 0})
        facts_by_ver = {}
        for i in range(0, len(versions), 500):
            batch = versions[i:i + 500]
            ph = ",".join("?" * len(batch))
            for fr in c.execute(f"SELECT * FROM facts WHERE version IN ({ph})", tuple(batch)):
                facts_by_ver[fr["version"]] = {
                    "version": fr["version"],
                    "key": fr["key"],
                    "value": json.loads(fr["value"]),
                    "unit": fr["unit"],
                    "verified": bool(fr["verified"]),
                    "authority": bool(fr["authority"]),
                    "stale": bool(fr["stale"]),
                    "fuente": fr["fuente"],
                    "meta": json.loads(fr["meta"] or "{}"),
                    "derived_from": json.loads(fr["derived_from"] or "{}"),
                }

        mutations = []
        by_lane = {}
        for r in rows:
            op = r["op"]
            ver = r["version"]
            payload = json.loads(r["payload"]) if r["payload"] else {}
            f = facts_by_ver.get(ver) if op == "write" else None
            if f is not None:
                fuente = f["fuente"]
                verified = f["verified"]
                authority = f["authority"]
                stale = f["stale"]
                val = f["value"]
                unit = f["unit"]
                derived_from = f["derived_from"]
                evidence = _extract_evidence(f["meta"])
            else:
                fuente = payload.get("f", payload.get("autor", ""))
                verified = bool(payload.get("ver")) if payload.get("ver") is not None else False
                authority = bool(payload.get("auth")) if payload.get("auth") is not None else False
                stale = False
                val = payload.get("val")
                unit = payload.get("u", "")
                derived_from = payload.get("df") or {}
                evidence = {k: payload[k] for k in ("motivo", "autor", "categoria", "session_id", "affected")
                            if k in payload and payload[k] is not None}
            lane = _classify_mutation_lane(op, fuente, verified, authority)
            by_lane[lane] = by_lane.get(lane, 0) + 1
            mutations.append({
                "seq": r["seq"],
                "ts": r["ts"],
                "op": op,
                "lane": lane,
                "key": r["key"],
                "version": ver,
                "fuente": fuente,
                "verified": verified,
                "authority": authority,
                "stale": stale,
                "value": val,
                "unit": unit,
                "derived_from": derived_from,
                "evidence": evidence,
                "hash": r["hash"] or "",
            })

        staging = []
        if _has_table(c, "staging_events"):
            has_votes = _has_table(c, "quarantine_votes")
            if has_votes:
                srows = c.execute(
                    "SELECT s.seq, s.event_id, s.ts_enqueued, s.ts_resolved, s.key, s.value, "
                    "       s.unit, s.fuente, s.epistemic_kind, s.status, s.reject_reason, "
                    "       s.promoted_version, s.receipt_hash, "
                    "       COALESCE(SUM(CASE WHEN q.vote = 1 THEN 1 ELSE 0 END), 0) AS votes_pos, "
                    "       COALESCE(SUM(CASE WHEN q.vote = -1 THEN 1 ELSE 0 END), 0) AS votes_neg "
                    "FROM staging_events s "
                    "LEFT JOIN quarantine_votes q ON q.staging_seq = s.seq "
                    "GROUP BY s.seq ORDER BY s.seq DESC LIMIT ?",
                    (min(limit, 200),),
                ).fetchall()
            else:
                srows = c.execute(
                    "SELECT seq, event_id, ts_enqueued, ts_resolved, key, value, unit, fuente, "
                    "       epistemic_kind, status, reject_reason, promoted_version, receipt_hash, "
                    "       0 AS votes_pos, 0 AS votes_neg "
                    "FROM staging_events ORDER BY seq DESC LIMIT ?",
                    (min(limit, 200),),
                ).fetchall()
            for sr in srows:
                staging.append({
                    "seq": sr["seq"],
                    "event_id": sr["event_id"],
                    "ts_enqueued": sr["ts_enqueued"],
                    "ts_resolved": sr["ts_resolved"],
                    "key": sr["key"],
                    "value": json.loads(sr["value"]),
                    "unit": sr["unit"],
                    "fuente": sr["fuente"],
                    "epistemic_kind": sr["epistemic_kind"],
                    "status": sr["status"],
                    "reject_reason": sr["reject_reason"],
                    "promoted_version": sr["promoted_version"],
                    "receipt_hash": sr["receipt_hash"],
                    "votes_pos": sr["votes_pos"],
                    "votes_neg": sr["votes_neg"],
                })

        last_row = c.execute("SELECT v FROM hcma_meta WHERE k='last_log_hash'").fetchone()
        older = None
        if oldest_seq is not None:
            if c.execute("SELECT 1 FROM facts_log WHERE seq < ? LIMIT 1", (oldest_seq,)).fetchone():
                older = oldest_seq
        return {
            "available": True,
            "last_log_hash": last_row[0] if last_row else "",
            "n_mutations": len(mutations),
            "n_staging": len(staging),
            "by_lane": by_lane,
            "mutations": mutations,
            "staging": staging,
            "before_seq": older,
        }
    finally:
        m.close()


def _memory_decisions(user=None, is_admin=False):
    """Unified queue of pending human decisions (#293), enforcing owner scope (I9) and TOCTOU hashes."""
    m = _app()._memory()
    if m is None:
        return {
            "available": False,
            "claims": [],
            "skills": [],
            "revocations": [],
            "governed_actions": [],
            "staging_pending": [],
            "counts": {"claims": 0, "skills": 0, "revocations": 0, "governed_actions": 0, "staging_pending": 0},
        }
    try:
        import sqlite_memory as SM
        c = m.conn
        my_owner = None
        if user and str(user).strip():
            try:
                my_owner = SM.canonical_owner_id(user)
            except ValueError:
                my_owner = None

        def _can_touch(key):
            if is_admin:
                return True
            owner = SM.owner_from_key(key)
            return owner is None or (my_owner is not None and owner == my_owner)

        # 1) Pending chat:* claims
        crows = c.execute(
            "SELECT f.key, f.value, f.unit, f.version, f.fuente, f.meta, "
            "       a.version AS auth_version, a.value AS auth_value, a.unit AS auth_unit "
            "FROM facts f "
            "LEFT JOIN facts a ON a.key = f.key AND a.authority = 1 "
            "WHERE f.verified = 0 AND f.authority = 0 AND f.stale = 0 "
            "  AND f.fuente LIKE 'chat:%' "
            "  AND (a.version IS NULL OR f.version > a.version) "
            "ORDER BY f.version DESC LIMIT 500"
        ).fetchall()
        max_ver_by_key = {}
        for r in crows:
            k = r["key"]
            if r["version"] > max_ver_by_key.get(k, 0):
                max_ver_by_key[k] = r["version"]

        claims = []
        for r in crows:
            key = r["key"]
            if not _can_touch(key):
                continue
            if key.casefold().startswith("spec_ratificacion:") or SM._is_internal_key(key):
                continue
            val = json.loads(r["value"])
            if r["auth_version"] is not None:
                auth_val = json.loads(r["auth_value"])
                if auth_val == val and r["auth_unit"] == r["unit"]:
                    continue
            meta = json.loads(r["meta"] or "{}")
            max_v = max_ver_by_key.get(key, r["version"])
            claims.append({
                "key": key,
                "visible_key": SM.strip_private_prefix(key),
                "scope": "privado" if SM.is_private(key) else "publico",
                "owner": SM.owner_from_key(key),
                "version": r["version"],
                "value": val,
                "unit": r["unit"],
                "fuente": r["fuente"],
                "author": meta.get("usuario"),
                "conflicts_with": meta.get("conflicts_with"),
                "newer_claim_version": max_v if max_v > r["version"] else None,
                "value_sha256": SM.claim_value_sha256(val),
            })

        # 2) Pending unverified skill:* candidates (#295)
        srows = c.execute(
            "SELECT f.key, f.value, f.unit, f.version, f.fuente, f.meta, "
            "       a.version AS auth_version "
            "FROM facts f "
            "LEFT JOIN facts a ON a.key = f.key AND a.authority = 1 "
            "WHERE f.verified = 0 AND f.authority = 0 AND f.stale = 0 "
            "  AND f.key LIKE 'skill:%' AND f.key NOT LIKE 'skill_uso:%' "
            "  AND (a.version IS NULL OR f.version > a.version) "
            "ORDER BY f.version DESC LIMIT 200"
        ).fetchall()
        skills_out = []
        seen_skills = set()
        for r in srows:
            key = r["key"]
            parts = key.split(":")
            if len(parts) != 2 or not parts[1] or parts[1] == "skill":
                continue
            sid = parts[1]
            if sid in seen_skills or m.is_revoked(key):
                continue
            seen_skills.add(sid)
            val = json.loads(r["value"])
            skills_out.append({
                "skill_id": sid,
                "key": key,
                "version": r["version"],
                "value": val,
                "fuente": r["fuente"],
                "value_sha256": SM.claim_value_sha256(val),
                "can_ratify": bool(is_admin),
            })

        # 3) Pending multi-signature revocations
        revocations = []
        for p in m.pending_revocations():
            if not _can_touch(p.get("key", "")):
                continue
            if not is_admin and p.get("propuesta_por") == user:
                continue
            item = dict(p)
            item["can_vote"] = p.get("propuesta_por") != user
            revocations.append(item)

        # 4) Pending governed security actions
        gov_actions = []
        for a in m.pending_governed_actions():
            item = dict(a)
            item["can_vote"] = a.get("propuesta_por") != user
            gov_actions.append(item)

        # 5) Pending quarantine / staging items (full details only for admin to preserve I9)
        staging_pending = []
        n_staging_pending = 0
        if _has_table(c, "staging_events"):
            n_staging_pending = c.execute(
                "SELECT COUNT(*) FROM staging_events WHERE status='pending'"
            ).fetchone()[0]
            if is_admin and n_staging_pending > 0:
                has_votes = _has_table(c, "quarantine_votes")
                if has_votes:
                    qrows = c.execute(
                        "SELECT s.seq, s.event_id, s.ts_enqueued, s.key, s.value, s.unit, "
                        "       s.fuente, s.epistemic_kind, "
                        "       COALESCE(SUM(CASE WHEN q.vote = 1 THEN 1 ELSE 0 END), 0) AS votes_pos, "
                        "       COALESCE(SUM(CASE WHEN q.vote = -1 THEN 1 ELSE 0 END), 0) AS votes_neg "
                        "FROM staging_events s "
                        "LEFT JOIN quarantine_votes q ON q.staging_seq = s.seq "
                        "WHERE s.status = 'pending' "
                        "GROUP BY s.seq ORDER BY s.seq DESC LIMIT 200"
                    ).fetchall()
                else:
                    qrows = c.execute(
                        "SELECT seq, event_id, ts_enqueued, key, value, unit, fuente, epistemic_kind, "
                        "       0 AS votes_pos, 0 AS votes_neg "
                        "FROM staging_events WHERE status = 'pending' "
                        "ORDER BY seq DESC LIMIT 200"
                    ).fetchall()
                for qr in qrows:
                    staging_pending.append({
                        "seq": qr["seq"],
                        "event_id": qr["event_id"],
                        "ts_enqueued": qr["ts_enqueued"],
                        "key": qr["key"],
                        "value": json.loads(qr["value"]),
                        "unit": qr["unit"],
                        "fuente": qr["fuente"],
                        "epistemic_kind": qr["epistemic_kind"],
                        "votes_pos": qr["votes_pos"],
                        "votes_neg": qr["votes_neg"],
                    })

        return {
            "available": True,
            "quorum": m.revocation_quorum(),
            "claims": claims,
            "skills": skills_out,
            "revocations": revocations,
            "governed_actions": gov_actions,
            "staging_pending": staging_pending,
            "counts": {
                "claims": len(claims),
                "skills": len(skills_out),
                "revocations": len(revocations),
                "governed_actions": len(gov_actions),
                "staging_pending": n_staging_pending,
            },
        }
    finally:
        m.close()
