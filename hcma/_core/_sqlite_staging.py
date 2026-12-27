# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""External ingestion switchboard (`staging_events`) and atomic batch promotion (`promote_batch`).

Mixin for HCMAMemorySQLite isolating unverified external/MCP staging from canonical `facts`,
FTS recall indexes, and `facts_log` until atomic promotion.
"""
import hashlib
import json
import time

from ._sqlite_helpers import (
    GOVERNED_ACTION_PREFIX,
    MAX_FACT_BYTES,
    PAYLOAD_VER,
    TRUSTED_SOURCES,
    _dec,
    _enc,
    _is_sentinel,
    strip_private_prefix,
)


class _SQLiteStagingMixin:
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

    def _order_pending(self, c, req_ids, on_intra_batch_conflict):
        """Carga el lote pendiente y devuelve (skipped, ordered_rows, rejected_pre) en orden topológico.

        `rejected_pre` = [(event_id, key, reason)] por conflictos/duplicados/ciclos intra-lote. No
        escribe: es la lectura del plan compartida por la FASE 1 (sin lock) y la FASE 2 (en lock).
        """
        import heapq

        skipped = []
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
            return skipped, [], []

        # colisiones intra-lote de la misma key
        by_key_rows = {}
        for r in pending_rows:
            by_key_rows.setdefault(r["key"], []).append(r)

        surviving_rows = []
        fifo_prev_for_id = {}
        rejected_pre = []
        for k_name, grp in by_key_rows.items():
            if len(grp) == 1:
                surviving_rows.append(grp[0])
                continue
            if on_intra_batch_conflict == "reject_both":
                distinct_vals = {(r["value"], r["unit"]) for r in grp}
                if len(distinct_vals) > 1:
                    for r in grp:
                        rejected_pre.append((r["event_id"], k_name, "intra_batch_key_conflict"))
                else:
                    surviving_rows.append(grp[0])
                    for r in grp[1:]:
                        rejected_pre.append((r["event_id"], k_name, "intra_batch_duplicate"))
            else:  # supersede_fifo
                for idx_g, r in enumerate(grp):
                    surviving_rows.append(r)
                    if idx_g > 0:
                        fifo_prev_for_id[r["event_id"]] = grp[idx_g - 1]["event_id"]

        # orden topológico intra-lote (ev_1 -> ev_2, incluso si batch_ids vino invertido)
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
            rejected_pre.append((sc_id, r_sc["key"], "intra_batch_lineage_cycle"))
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
                    rejected_pre.append((eid, r["key"], "intra_batch_lineage_cycle"))

        return skipped, ordered_rows, rejected_pre

    def _precompute_verifiers(self, c, req_ids, on_intra_batch_conflict, verifier):
        """FASE 1 (sin lock): pre-corre verificadores lentos de hechos `deducible` cuyo linaje se
        resuelve SOLO contra hechos ya canónicos (sin padres intra-lote). Devuelve
        {event_id: (v_res, resolved_df)} para reutilizar en FASE 2 si el linaje no cambió.

        ADVISORY: la decisión autoritativa (denylist/sentinel/linaje) se re-evalúa en FASE 2 bajo
        lock. Un evento con padre intra-lote se difiere a FASE 2 (no se pre-corre).
        """
        _skipped, ordered_rows, rejected_pre = self._order_pending(
            c, req_ids, on_intra_batch_conflict
        )
        if not ordered_rows:
            return {}
        rejected_ids = {eid for eid, _, _ in rejected_pre}
        promoted_event_ids = set()
        promoted_keys = set()
        cache = {}
        for r in ordered_rows:
            eid = r["event_id"]
            k_name = r["key"]
            val = _dec(r["value"])
            ep_kind = r["epistemic_kind"]
            df_in = dict(_dec(r["derived_from"]) or {})

            if (self._staging_key_protected_reason(k_name) is not None
                    or _is_sentinel(val)
                    or self._denylist_match(k_name, val, intent=None) is not None):
                rejected_ids.add(eid)
                continue

            resolved_df = {}
            external_only = True
            for dep_k, dep_ref in df_in.items():
                if isinstance(dep_ref, str) and dep_ref in promoted_event_ids:
                    external_only = False
                    break
                if isinstance(dep_ref, str) and dep_ref in rejected_ids:
                    external_only = False
                    break
                if dep_ref in ("@batch", "@staging", None, 0):
                    if dep_k in promoted_keys:
                        external_only = False
                        break
                    cur_dep = self.current(dep_k)
                    if cur_dep is not None and cur_dep["verified"] and not cur_dep["stale"]:
                        resolved_df[dep_k] = cur_dep["version"]
                    else:
                        external_only = False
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
                        external_only = False
                        break
                else:
                    external_only = False
                    break

            if not external_only:
                promoted_event_ids.add(eid)
                promoted_keys.add(k_name)
                continue

            if self._auto_dependency(k_name, resolved_df) or not self._lineage_ok(resolved_df):
                rejected_ids.add(eid)
                continue

            promoted_event_ids.add(eid)
            promoted_keys.add(k_name)

            if ep_kind == "deducible" and verifier is not None:
                ev_view = self._staging_row_to_dict(r)
                ev_view["resolved_derived_from"] = dict(resolved_df)
                cache[eid] = (verifier(ev_view, self), dict(resolved_df))
        return cache

    def _verifier_result_fresh(self, v_res):
        """¿El resultado pre-corrido en FASE 1 sigue siendo válido para reutilizar en FASE 2?

        Re-chequea la config ACTIVA: si `rotate_verifier`/`revoke_verifier` corrió entre FASE 1 y
        FASE 2, el `verifier_config_hash` del resultado quedó stale y hay que re-ejecutar el
        verificador (que resolverá la config actual y fallará cerrado si fue revocada). Así el
        fallo de `facts_verifier_bi` nunca aborta el lote: se re-ejecuta o se rechaza por ítem.
        """
        if not isinstance(v_res, dict):
            return True  # resultado no-dict (runner legacy): sin config hash que re-validar
        vname = v_res.get("fuente")
        if not vname or not vname.startswith("verifier:"):
            return True  # resultado no-verifier: sin config hash que re-validar
        cfg = self.active_verifier(vname)
        return cfg is not None and cfg.get("config_hash") == v_res.get("verifier_config_hash")

    def promote_batch(self, batch_ids, *, actor_channel="gobernanza", quorum_receipt=None,
                      verifier=None, author="operador", session_id=None,
                      on_intra_batch_conflict="reject_both"):
        """Consolida atómicamente un lote de `staging_events` a `facts` (`verified=1, authority=1`).

        Garantías:
          - Frontera de canal (`AGENT_OPS` / `vsock` / `agente` -> `PermissionError` inmediato).
          - Hechos `contingent` (`mcp:*` / externos) exigen `quorum_receipt` aprobado y vinculado a
            `batch_ids` (`I11`); hechos `deducible` exigen `verifier(ev, mem)` determinista.
          - FASE 1 (sin lock): los verificadores lentos (`deducible`) se pre-corren fuera del
            `BEGIN IMMEDIATE` y se reutilizan en FASE 2 solo si el linaje resuelto no cambió
            (TOCTOU efectivo). FASE 2 (lock): una sola transacción `BEGIN IMMEDIATE ... COMMIT`
            sobre `staging_events`, `facts`, `lineage` y `facts_log`, con un único `_anchor()`
            fuera del lock tras `COMMIT`.
          - Orden topológico intra-lote (`ev_1 -> ev_2`), detección de ciclos y manejo determinista
            de colisiones de `key` intra-lote (`reject_both` por defecto anti-ambigüedad `H3`, o
            `supersede_fifo` con `_invalidate_descendants` + baja de `authority`).
          - Re-chequeo TOCTOU dentro del lock: higiene/namespaces reservados, `_is_sentinel` (`I12`)
            y `_denylist_match` (`I13`, invalidando caché en RAM para ver `T-Delete` concurrentes).
        """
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

        # FASE 1 (sin lock): pre-correr verificadores lentos (Lean) fuera del BEGIN IMMEDIATE.
        # Los resultados se reutilizan en FASE 2 solo si el linaje resuelto no cambió (TOCTOU efectivo).
        precomputed = {}
        if verifier is not None:
            precomputed = self._precompute_verifiers(
                c, req_ids, on_intra_batch_conflict, verifier
            )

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

            # 2) Re-planificar bajo lock (autoritativo): cargar + ordenar + conflictos/ciclos.
            skipped, ordered_rows, rejected_pre = self._order_pending(
                c, req_ids, on_intra_batch_conflict
            )
            for eid, key_name, reason in rejected_pre:
                _mark_rejected(eid, key_name, reason)

            if not ordered_rows:
                head_row = c.execute("SELECT v FROM hcma_meta WHERE k='last_log_hash'").fetchone()
                head_hash = head_row[0] if head_row else ""
                c.execute("COMMIT")
                if log_advanced:
                    self._anchor()
                return {
                    "promoted": [],
                    "rejected": rejected,
                    "skipped": skipped,
                    "receipt_hash": head_hash,
                }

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
                verifier_meta = {}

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
                        if isinstance(v_res, dict):
                            v_ok = bool(v_res.get("ok"))
                            v_why = v_res.get("why") or "verifier_failed"
                        else:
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
                    cached = precomputed.get(eid)
                    if (cached is not None and cached[1] == resolved_df
                            and self._verifier_result_fresh(cached[0])):
                        v_res = cached[0]  # reutiliza (linaje y config sin cambios)
                    else:
                        v_res = verifier(ev_view, self)  # re-ejecuta (linaje/config cambiaron)
                    if isinstance(v_res, dict):
                        v_ok = bool(v_res.get("ok"))
                        v_why = v_res.get("why") or "verifier_failed"
                    else:
                        v_ok, v_why = v_res if isinstance(v_res, tuple) else (bool(v_res), "verifier_failed")
                    if not v_ok:
                        _mark_rejected(eid, k_name, v_why or "verifier_failed")
                        rejected_ids.add(eid)
                        continue
                    # El verificador (dict) dicta la fuente verifier:* y la evidencia; el evento no
                    # puede forjar proof_digest/verifier_config_hash (los calcula el Monitor).
                    fuente_verifier = v_res.get("fuente") if isinstance(v_res, dict) else None
                    if fuente_verifier in ("verifier:calculator", "verifier:lean", "verifier:symbolic"):
                        promoted_source = fuente_verifier
                        verifier_meta = {
                            "verifier_config_hash": v_res.get("verifier_config_hash"),
                            "proof_digest": v_res.get("proof_digest"),
                            "isolation": v_res.get("isolation"),
                        }
                    else:
                        promoted_source = src if (src in TRUSTED_SOURCES and (src not in ("calculator", "calculadora") or resolved_df)) else "tabla"

                # Upsert canónico en facts + lineage + facts_log (I1, I2, I3, I4, H7).
                cur = self.current(k_name)
                if (cur is not None and cur["value"] == val and cur["unit"] == unit
                        and cur["derived_from"] == resolved_df):
                    version = cur["version"]
                else:
                    # TOCTOU (parte 2): re-validar linaje dentro de la transacción, justo antes del
                    # INSERT. Un retract concurrente de derived_from durante el sandbox no puede
                    # promover un hecho huérfano (la revocación de config la cubre facts_verifier_bi).
                    if self._auto_dependency(k_name, resolved_df) or not self._lineage_ok(resolved_df):
                        _mark_rejected(eid, k_name, "lineage_invalidated_during_verify")
                        rejected_ids.add(eid)
                        continue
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
                    if verifier_meta:
                        meta_out.update({k: v for k, v in verifier_meta.items() if v is not None})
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

