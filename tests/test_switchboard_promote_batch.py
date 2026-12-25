# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_switchboard_promote_batch.py — estrés del switchboard de ingesta externa + promote_batch.

Cubre:
  0. Aislamiento del subespacio de staging (`mcp:*` invisible en `resolve()`/FTS/hash-chain hasta
     promoción, y exclusión explícita de `chat:*` para preservar `HIT_CLAIMED` sin amnesia).
  (a) Dos eventos intra-lote con la misma `key` (conflicto `reject_both`, duplicado idempotente y
      `supersede_fifo` con invalidación transitiva de descendientes `H7` + `ux_auth`).
  (b) Cadena `ev_1 -> ev_2` dentro del mismo lote (incluso con `batch_ids` invertido `[ev_2, ev_1]`,
      cascada de padre rechazado, ciclo intra-lote y propagación ulterior de `retract`/`delete`).
  (c) `T-Delete` concurrente entre `enqueue_staging` y `promote_batch` (dos conexiones SQLite sobre
      el mismo archivo WAL: invalidación de caché de revocaciones y rechazo TOCTOU `I13`).
  (d) Intento de promover hechos contingentes desde `AGENT_OPS` (`agente`/`vsock`/`GovernedMemory`),
      sin `quorum_receipt`, con `quorum_receipt` de otro lote o re-ejecutado (anti-replay), y
      intento de escalar namespaces reservados de gobernanza (incl. homoglifos cirílicos).
"""

import time

import pytest

from hcma._core import hcma_recall as HR
from hcma._core import multisignatures as MS
from hcma._core.sqlite_memory import HCMAMemorySQLite
from hcma.memory import GovernedMemory, Operator

_VALIDATOR_KEYS: dict[str, tuple[bytes, str]] = {}


def _approve_batch_with_quorum(mem: HCMAMemorySQLite, batch_ids: list[str],
                               proposer: str = "operador_a", validator: str = "validador_b") -> str:
    """Registra pubkey de `validator`, propone `promote_batch` y emite voto criptográfico real."""
    if validator not in _VALIDATOR_KEYS:
        _VALIDATOR_KEYS[validator] = MS.generate_key_pair()
    priv_pem, pub_hex = _VALIDATOR_KEYS[validator]
    if mem.public_key_for(validator) is None:
        mem.register_pubkey(validator, pub_hex, author="bootstrap")
    prop = mem.make_promote_batch_proposal(batch_ids, author=proposer, reason="consolidar lote MCP")
    proposal_hash = prop["hash_propuesta"]
    ts_exp = int(time.time()) + 120
    sig_hex = MS.sign_vote(
        MS.DOMAIN_VOTE_ACTION, proposal_hash, validator, ts_exp, priv_pem
    )
    vote = mem.vote_governed_action(
        proposal_hash, author=validator, signature_hex=sig_hex, ts_exp=ts_exp
    )
    assert vote["ejecutable"] is True
    return proposal_hash


def test_0_staging_isolation_and_chat_exclusion(tmp_path):
    anchor_file = str(tmp_path / "ancla.log")
    mem = HCMAMemorySQLite(str(tmp_path / "hcma.db"), anchor_path=anchor_file)
    try:
        # 1) chat:* permanece en claimed atribuido (sin amnesia entre turnos) y se rechaza en staging.
        mem.write("auto:color", "azul", source="chat:mauro", meta={"usuario": "mauro"})
        dec_chat = HR.resolve("auto color", mem, user="mauro")
        assert dec_chat["tipo"] == "HIT_CLAIMED"
        assert dec_chat["tier"] == "claimed"

        with pytest.raises(ValueError, match="chat:\\*"):
            mem.enqueue_staging("auto:color", "rojo", source="chat:mauro")

        # 2) mcp:* en staging tiene visibilidad CERO en recall/search/current y no toca facts_log.
        seq_before = mem.conn.execute("SELECT COALESCE(MAX(seq),0) FROM facts_log").fetchone()[0]
        ver_before = mem.conn.execute("SELECT COALESCE(MAX(version),0) FROM facts").fetchone()[0]

        eid = mem.enqueue_staging(
            "proveedor:tarifa_mensual", 420, unit="USD", source="mcp:billing:tarifas"
        )
        assert mem.get_staging_event(eid)["status"] == "pending"
        assert mem.current("proveedor:tarifa_mensual") is None
        assert mem.search("proveedor tarifa_mensual") == []
        assert mem.search_claimed("proveedor tarifa_mensual") == []
        dec_stg = HR.resolve("proveedor tarifa_mensual", mem)
        assert dec_stg["tipo"] == "NO_HIT"
        assert dec_stg["hechos"] == []

        seq_after = mem.conn.execute("SELECT COALESCE(MAX(seq),0) FROM facts_log").fetchone()[0]
        ver_after = mem.conn.execute("SELECT COALESCE(MAX(version),0) FROM facts").fetchone()[0]
        assert seq_after == seq_before
        assert ver_after == ver_before
        assert mem.verify()["ok"] is True

        # 3) Tras promote_batch con quórum firmado pasa atómicamente a RECALL_PURO (authority=1).
        receipt = _approve_batch_with_quorum(mem, [eid])
        res = mem.promote_batch([eid], actor_channel="gobernanza", quorum_receipt=receipt)
        assert len(res["promoted"]) == 1
        assert res["rejected"] == []
        assert res["receipt_hash"] != ""

        stg_done = mem.get_staging_event(eid)
        assert stg_done["status"] == "promoted"
        assert stg_done["receipt_hash"] == res["receipt_hash"]

        dec_after = HR.resolve("proveedor tarifa_mensual", mem)
        assert dec_after["tipo"] == "RECALL_PURO"
        assert dec_after["tier"] == "verified"
        assert dec_after["hechos"][0]["value"] == 420
        assert mem.verify()["ok"] is True
    finally:
        mem.close()


def test_a_intra_batch_same_key_conflict_duplicate_and_supersede(tmp_path):
    mem = HCMAMemorySQLite(str(tmp_path / "a.db"))
    try:
        # (a1) Conflicto contradictorio intra-lote (reject_both por defecto, anti-ambigüedad H3).
        e1 = mem.enqueue_staging("sensor:presion", 101.3, unit="kPa", source="mcp:plc:read")
        e2 = mem.enqueue_staging("sensor:presion", 145.9, unit="kPa", source="mcp:plc:read")
        e_ok = mem.enqueue_staging("sensor:humedad", 55, unit="%", source="mcp:plc:read")

        rec1 = _approve_batch_with_quorum(mem, [e1, e2, e_ok])
        out1 = mem.promote_batch([e1, e2, e_ok], actor_channel="gobernanza", quorum_receipt=rec1)

        assert [p["event_id"] for p in out1["promoted"]] == [e_ok]
        rej_map = {r["event_id"]: r["reason"] for r in out1["rejected"]}
        assert rej_map == {
            e1: "intra_batch_key_conflict",
            e2: "intra_batch_key_conflict",
        }
        assert mem.current("sensor:presion") is None
        assert mem.current("sensor:humedad")["value"] == 55

        # (a2) Duplicados idénticos intra-lote: promueve uno y rechaza el duplicado redundante.
        d1 = mem.enqueue_staging("sensor:rpm", 1500, unit="rpm", source="mcp:plc:read")
        d2 = mem.enqueue_staging("sensor:rpm", 1500, unit="rpm", source="mcp:plc:read")
        rec2 = _approve_batch_with_quorum(mem, [d1, d2], validator="validador_b")
        out2 = mem.promote_batch([d1, d2], actor_channel="gobernanza", quorum_receipt=rec2)
        assert [p["event_id"] for p in out2["promoted"]] == [d1]
        assert out2["rejected"] == [{"event_id": d2, "key": "sensor:rpm", "reason": "intra_batch_duplicate"}]
        auth_count = mem.conn.execute(
            "SELECT COUNT(*) FROM facts WHERE key='sensor:rpm' AND authority=1"
        ).fetchone()[0]
        assert auth_count == 1

        # (a3) supersede_fifo: preserva ux_auth (<=1 authority=1) e invalida descendientes previos (H7).
        v_base = mem.current("sensor:rpm")["version"]
        mem.write(
            "sensor:vel_angular", 157.08, unit="rad/s", source="calculator",
            verified=True, derived_from={"sensor:rpm": v_base},
        )
        assert mem.current("sensor:vel_angular") is not None

        s1 = mem.enqueue_staging("sensor:rpm", 1800, unit="rpm", source="mcp:plc:read")
        s2 = mem.enqueue_staging("sensor:rpm", 2100, unit="rpm", source="mcp:plc:read")
        rec3 = _approve_batch_with_quorum(mem, [s1, s2], validator="validador_b")
        out3 = mem.promote_batch(
            [s1, s2],
            actor_channel="gobernanza",
            quorum_receipt=rec3,
            on_intra_batch_conflict="supersede_fifo",
        )
        assert len(out3["promoted"]) == 2
        assert mem.current("sensor:rpm")["value"] == 2100
        assert mem.current("sensor:vel_angular") is None  # H7: derivado invalidado
        auth_rpm = mem.conn.execute(
            "SELECT COUNT(*) FROM facts WHERE key='sensor:rpm' AND authority=1"
        ).fetchone()[0]
        assert auth_rpm == 1
        assert mem.verify()["ok"] is True
    finally:
        mem.close()


def test_b_intra_batch_dag_chain_reverse_order_rejection_and_cycle(tmp_path):
    mem = HCMAMemorySQLite(str(tmp_path / "b.db"))
    try:
        # (b1) Cadena ev_1 -> ev_2 pasada en orden INVERTIDO [ev_2, ev_1].
        ev_1 = mem.enqueue_staging("circuito:voltaje", 12.0, unit="V", source="mcp:lab:multimetro")
        ev_2 = mem.enqueue_staging(
            "circuito:potencia", 36.0, unit="W", source="calculator",
            epistemic_kind="deducible",
            derived_from={"circuito:voltaje": ev_1},
        )

        def _det_verifier(ev, store):
            if ev["epistemic_kind"] == "deducible":
                dep_v = ev["resolved_derived_from"].get("circuito:voltaje")
                parent = store.current("circuito:voltaje")
                ok = (parent is not None and parent["version"] == dep_v
                      and abs(ev["value"] - (parent["value"] * 3.0)) < 1e-6)
                return ok, ("" if ok else "formula_mismatch")
            return True, ""

        rec = _approve_batch_with_quorum(mem, [ev_2, ev_1])
        out = mem.promote_batch(
            [ev_2, ev_1],
            actor_channel="gobernanza",
            quorum_receipt=rec,
            verifier=_det_verifier,
        )
        assert [p["event_id"] for p in out["promoted"]] == [ev_1, ev_2]
        assert out["rejected"] == []

        f1 = mem.current("circuito:voltaje")
        f2 = mem.current("circuito:potencia")
        assert f1 is not None and f2 is not None
        assert f2["derived_from"] == {"circuito:voltaje": f1["version"]}

        # Si se retracta la raíz ev_1 después, el hijo ev_2 pierde autoridad por linaje real (H7).
        mem.retract("circuito:voltaje", reason="recalibración")
        assert mem.current("circuito:voltaje") is None
        assert mem.current("circuito:potencia") is None

        # (b2) Padre rechazado (sentinel I12) -> el hijo dependiente se rechaza en cascada.
        bad_p = mem.enqueue_staging("circuito:corriente", "desconocido", source="mcp:lab:multimetro")
        child_p = mem.enqueue_staging(
            "circuito:carga", 10.0, source="mcp:lab:multimetro",
            derived_from={"circuito:corriente": bad_p},
        )
        rec_bad = _approve_batch_with_quorum(mem, [child_p, bad_p], validator="validador_b")
        out_bad = mem.promote_batch([child_p, bad_p], actor_channel="gobernanza", quorum_receipt=rec_bad)
        assert out_bad["promoted"] == []
        reasons = {r["event_id"]: r["reason"] for r in out_bad["rejected"]}
        assert reasons[bad_p] == "sentinel_value"
        assert reasons[child_p] == "rejected_parent_in_batch"

        # (b3) Ciclo intra-lote (c1 <-> c2) -> ambos rechazados fail-closed.
        c1 = mem.enqueue_staging(
            "ciclo:nodo_a", 1, source="mcp:ext:a", derived_from={"ciclo:nodo_b": "@batch"}
        )
        c2 = mem.enqueue_staging(
            "ciclo:nodo_b", 2, source="mcp:ext:b", derived_from={"ciclo:nodo_a": c1}
        )
        rec_cyc = _approve_batch_with_quorum(mem, [c1, c2], validator="validador_b")
        out_cyc = mem.promote_batch([c1, c2], actor_channel="gobernanza", quorum_receipt=rec_cyc)
        assert out_cyc["promoted"] == []
        assert {r["reason"] for r in out_cyc["rejected"]} == {"intra_batch_lineage_cycle"}
        assert mem.verify()["ok"] is True
    finally:
        mem.close()


def test_c_concurrent_t_delete_between_enqueue_and_promote_batch(tmp_path, monkeypatch):
    # Fijar clave HMAC estable para que dos conexiones independientes compartan el denylist (I13).
    monkeypatch.setenv("HCMA_DENYLIST_KEY", "ab" * 32)
    db_file = str(tmp_path / "concurrent_del.db")
    mem_ingestor = HCMAMemorySQLite(db_file)
    mem_gov = HCMAMemorySQLite(db_file)
    try:
        # Hecho existente + caché de revocaciones tibia en mem_ingestor antes del T-Delete externo.
        mem_ingestor.write("cliente:documento_pii", "DNI-998877", source="usuario", verified=True)
        _ = mem_ingestor._denylist_match("cliente:documento_pii", "DNI-998877")

        # 1) t0: entra re-ingesta externa con el mismo valor a staging.
        ev_pii = mem_ingestor.enqueue_staging(
            "cliente:documento_pii", "DNI-998877", source="mcp:crm:sync"
        )
        ev_clean = mem_ingestor.enqueue_staging(
            "cliente:plan_activo", "enterprise", source="mcp:crm:sync"
        )
        receipt = _approve_batch_with_quorum(mem_ingestor, [ev_pii, ev_clean])

        # 2) t1 (entre enqueue y promote_batch): T-Delete concurrente desde OTRA conexión (mem_gov).
        del_res = mem_gov.delete(
            "cliente:documento_pii", author="humano", reason="derecho al olvido", category="pii"
        )
        assert del_res is True
        assert mem_gov.current("cliente:documento_pii") is None

        # 3) t2: mem_ingestor ejecuta promote_batch; invalida su caché en BEGIN IMMEDIATE y bloquea PII.
        out = mem_ingestor.promote_batch(
            [ev_pii, ev_clean], actor_channel="gobernanza", quorum_receipt=receipt
        )
        assert [p["event_id"] for p in out["promoted"]] == [ev_clean]
        assert out["rejected"] == [{
            "event_id": ev_pii,
            "key": "cliente:documento_pii",
            "reason": "denylist_revoked",
        }]
        assert mem_ingestor.current("cliente:documento_pii") is None
        assert mem_ingestor.current("cliente:plan_activo")["value"] == "enterprise"
        assert mem_ingestor.verify()["ok"] is True
    finally:
        mem_gov.close()
        mem_ingestor.close()


def test_d_agent_ops_and_missing_or_forged_quorum_receipt_denied(tmp_path):
    db_file = str(tmp_path / "gov_gate.db")
    agent_view = GovernedMemory(db_file)
    op_view = Operator(db_file, name="operador_soc")
    try:
        # (d1) La vista del agente (GovernedMemory) no expone ni enqueue_staging ni promote_batch.
        assert not hasattr(agent_view, "promote_batch")
        assert not hasattr(agent_view, "enqueue_staging")

        ev_c = op_view.enqueue_staging("catalogo:sku_900", "valvula-titanio", source="mcp:erp:items")
        valid_receipt = _approve_batch_with_quorum(op_view._mem, [ev_c])

        # (d2) Desde AGENT_OPS / vsock / agente se deniega con PermissionError AUN con recibo válido.
        for bad_channel in ("agente", "vsock", "AGENT_OPS", "watcher", ""):
            with pytest.raises(PermissionError):
                op_view.promote_batch(
                    [ev_c], actor_channel=bad_channel, quorum_receipt=valid_receipt
                )
        assert op_view.get_staging_event(ev_c)["status"] == "pending"
        assert op_view.current("catalogo:sku_900") is None

        # (d3) Incluso en canal 'gobernanza', sin quorum_receipt un hecho contingente NO se promueve.
        ev_no_q = op_view.enqueue_staging("catalogo:sku_901", "bomba-inox", source="mcp:erp:items")
        out_no_q = op_view.promote_batch([ev_no_q], actor_channel="gobernanza", quorum_receipt=None)
        assert out_no_q["promoted"] == []
        assert out_no_q["rejected"] == [{
            "event_id": ev_no_q,
            "key": "catalogo:sku_901",
            "reason": "missing_quorum_receipt",
        }]
        assert op_view.current("catalogo:sku_901") is None

        # (d4) Un quorum_receipt firmado para [ev_c] NO sirve para promover [ev_c, otro] (batch binding).
        ev_extra = op_view.enqueue_staging("catalogo:sku_902", "filtro-hepa", source="mcp:erp:items")
        with pytest.raises(PermissionError, match="batch_ids mismatch"):
            op_view.promote_batch(
                [ev_c, ev_extra], actor_channel="gobernanza", quorum_receipt=valid_receipt
            )
        assert op_view.get_staging_event(ev_c)["status"] == "pending"

        # Con el batch exacto aprobado sí promueve; y un segundo intento con el mismo recibo falla (anti-replay).
        ok_out = op_view.promote_batch(
            [ev_c], actor_channel="gobernanza", quorum_receipt=valid_receipt
        )
        assert len(ok_out["promoted"]) == 1
        assert op_view.current("catalogo:sku_900")["value"] == "valvula-titanio"

        with pytest.raises(PermissionError, match="already consumed"):
            op_view.promote_batch(
                [ev_c], actor_channel="gobernanza", quorum_receipt=valid_receipt
            )

        # (d5) Protección contra escalada de namespaces reservados (incl. homoglifo cirílico 'ѕ' U+0455 -> 's')
        #      y rechazo de claves malformadas por mezcla de scripts.
        ev_priv = op_view.enqueue_staging("pubkey:atacante", "00" * 32, source="mcp:erp:items")
        ev_homoglyph = op_view.enqueue_staging(
            "\u0455pec_ratificacion:I1_authority", {"estado": "ratificado"}, source="mcp:erp:items"
        )
        ev_mixed = op_view.enqueue_staging("catalogo:\u0441ku_mix", "x", source="mcp:erp:items")
        rec_esc = _approve_batch_with_quorum(
            op_view._mem, [ev_priv, ev_homoglyph, ev_mixed], validator="validador_b"
        )
        out_esc = op_view.promote_batch(
            [ev_priv, ev_homoglyph, ev_mixed], actor_channel="gobernanza", quorum_receipt=rec_esc
        )
        assert out_esc["promoted"] == []
        reasons_esc = {r["event_id"]: r["reason"] for r in out_esc["rejected"]}
        assert reasons_esc[ev_priv] == "reserved_governance_namespace"
        assert reasons_esc[ev_homoglyph] == "reserved_governance_namespace"
        assert reasons_esc[ev_mixed].startswith("key_hygiene:")
        assert op_view.verify()["ok"] is True
    finally:
        agent_view.close()
        op_view.close()
