#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_refinement_lean.py — R3 (refinement) por CONFORMANCIA: el código Python satisface las
MISMAS propiedades que los teoremas Lean de `spec/lean/HCMA.lean`.

No es una prueba formal de que el Python "refina" la spec (eso requeriría verificar
hashlib/json/SQLite, fuera de alcance). Es el puente honesto: cada teorema Lean tiene acá una
aserción EJECUTADA sobre el código real, mapeada por nombre. Si una aserción falla, el teorema no
se cumple en la implementación (y viceversa, la conformancia no sustituye al type-check de Lean).

Mapeo teorema ↔ aserción:
  - chainHead_append            -> el head es fold de sha256(prev ++ "|" ++ payload); prefijo no se recomputa
  - tamper_changes_head         -> cambiar un payload/hash cambia el head (fingerprint)
  - verify_valid                -> cadena sana => verify() ok
  - tamper_breaks_validity      -> editar un hash => cadena_rota
  - head_eq_chainHead           -> head == fold sobre los payloads
  - I1_authority                -> authority=1 ⟹ verified=1 ∧ stale=0
  - I11_untrusted_never_canonical -> fuente no confiable nunca authority=1
  - I1_single_authority_per_key -> a lo sumo UN authority=1 por key
  - verifiedByVerifier / I1_verifier_authority -> verifier:* consolida verified=1 authority=1
  - verifier_rejects_* / I11_verifier_non_verifier_never_canonical -> fuentes no-verifier jamás canónicas
"""
import os, sys, tempfile, json, hashlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sqlite_memory import HCMAMemorySQLite, TRUSTED_SOURCES


def _tmp():
    return os.path.join(tempfile.mkdtemp(), "hcma.db")


PASS = 0
FAIL = 0


def check(theorem, name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ✅ [{theorem}] {name}")
    else:
        FAIL += 1
        print(f"  ❌ [{theorem}] {name}  {detail}")
    return cond


# ── I3: cadena de hash (chainHead_append / head_eq_chainHead / verify_valid) ──
m = HCMAMemorySQLite(_tmp())
m.write("a", 1, source="usuario", verified=True)
m.write("b", 2, source="calculadora", verified=True, derived_from={"a": 1})

rows = m.conn.execute("SELECT seq, payload, hash FROM facts_log ORDER BY seq").fetchall()
# chainHead_append / head_eq_chainHead: head = fold de sha256(prev ++ "|" ++ payload)
prev = ""
ok_fold = True
for r in rows:
    recomputed = hashlib.sha256((prev + "|" + r["payload"]).encode()).hexdigest()
    if recomputed != r["hash"]:
        ok_fold = False
        break
    prev = r["hash"]
check("chainHead_append", "head = fold de sha256(prev ++ '|' ++ payload) sobre facts_log", ok_fold)

# verify_valid: cadena sana => ok
r = m.verify()
check("verify_valid", "verify() de una cadena sana => ok", r["ok"] is True, r.get("problemas"))

# tamper_breaks_validity / tamper_changes_head: editar un hash rompe la cadena
m._drop_appendonly_triggers()
m.conn.execute("UPDATE facts_log SET hash='deadbeef' WHERE seq=1")
m.conn.commit()
r = m.verify()
check("tamper_breaks_validity", "editar un hash => cadena_rota",
      (not r["ok"]) and any(p["tipo"] == "cadena_rota" for p in r["problemas"]), r)
m.close()

# ── I1 / I11: autoridad ──
m2 = HCMAMemorySQLite(_tmp())
# I11_untrusted_never_canonical / I11_agent_cannot_force: modelo (no confiable) NO gana autoridad
m2.write("dato:modelo", {"x": 1}, source="modelo", verified=True)
f = m2.current("dato:modelo")
check("I11_untrusted_never_canonical", "source='modelo' verified=True NO gana autoridad", f is None)

# I1_authority: todo authority=1 cumple verified=1 ∧ stale=0
m2.write("z", 3, source="usuario", verified=True)
rows = m2.conn.execute("SELECT verified, stale FROM facts WHERE authority=1").fetchall()
check("I1_authority", "∀ authority=1: verified=1 ∧ stale=0",
      all(r["verified"] == 1 and r["stale"] == 0 for r in rows), rows)

# I1_single_authority_per_key: a lo sumo UN authority=1 por key
m2.write("z", 4, source="usuario", verified=True)  # pisa la autoridad previa de 'z'
dups = m2.conn.execute(
    "SELECT key, COUNT(*) c FROM facts WHERE authority=1 GROUP BY key HAVING c > 1").fetchall()
check("I1_single_authority_per_key", "a lo sumo UN authority=1 por key (tras rewrite)", not dups, dups)
m2.close()

# I1 (campo mutable, red-team): el canónico (authority=1) debe ser el MÁXIMO verified&stale=0 de su
# key. Un demote (authority=0) del canónico sin supersede lo oculta de current() => tamper.
m1b = HCMAMemorySQLite(_tmp())
_v1 = m1b.write("color", "gris", source="usuario", verified=True)
_v2 = m1b.write("color", "negro", source="usuario", verified=True)  # supersede legítimo
check("I1_supersede_clean", "supersede legítimo => verify() ok",
      m1b.verify()["ok"] is True)
m1b.conn.execute("UPDATE facts SET authority=0 WHERE version=?", (_v2,))
m1b.conn.commit()
r = m1b.verify()
check("I1_canonical_demote_detected", "demote del canónico => canonico_sin_autoridad",
      any(p["tipo"] == "canonico_sin_autoridad" for p in r["problemas"]), r)
m1b.close()

# ── I5/I6: anti-replay de nonces (T-Consume) ──
m3 = HCMAMemorySQLite(_tmp())
# I5_nonce_at_most_once: consumir el MISMO nonce dos veces => segundo rechazado (PK única)
first = m3.consume_nonce("n1", "t", "h")
second = m3.consume_nonce("n1", "t", "h")
check("I5_nonce_at_most_once", "consumir el mismo nonce dos veces => segundo rechazado",
      first is True and second is False, (first, second))

# I6_detects_missing_row: evento de consumo en la cadena SIN fila en nonces_consumidos => detectado
m3.conn.execute("DELETE FROM nonces_consumidos WHERE nonce='n1'")
m3.conn.commit()
r = m3.verify()
check("I6_detects_missing_row", "borrar la fila del nonce => nonce_sin_registro detectado",
      any(p["tipo"] == "nonce_sin_registro" for p in r["problemas"]), r)
m3.close()

# I5 (edge concurrente): exactly-once bajo concurrencia REAL.
# El modelo Lean modela T-Consume como transición atómica; la exclusión mutua bajo concurrencia
# la aporta SQLite (UNIQUE en nonce + BEGIN IMMEDIATE), NO el teorema. Acá se valida empíricamente:
# N hilos compiten por el MISMO nonce y exactamente uno lo consume (el resto ve el replay).
import threading
_db_race = _tmp()
_race_init = HCMAMemorySQLite(_db_race)   # crea schema + marcador de payload
_race_init.close()
_N = 8
_race_res = []
_race_lock = threading.Lock()
_race_start = threading.Event()

def _race(nonce):
    mm = HCMAMemorySQLite(_db_race, create_schema=False)
    _race_start.wait()
    try:
        ok = mm.consume_nonce(nonce, "tool", "hash")
    finally:
        mm.close()
    with _race_lock:
        _race_res.append(ok)

_race_threads = [threading.Thread(target=_race, args=("nonce_race",)) for _ in range(_N)]
for _t in _race_threads:
    _t.start()
_race_start.set()
for _t in _race_threads:
    _t.join()
check("I5_nonce_concurrent_at_most_once",
      f"{_N} hilos compiten por el mismo nonce => exactamente 1 lo consume",
      sum(1 for x in _race_res if x is True) == 1, _race_res)

# ── I8: binding de época (T-Epoch) ──
import epoch as EP
epdir = tempfile.mkdtemp()
epfile = os.path.join(epdir, "epoca")
open(epfile, "w").write("3\n")
# I8_epoch_binding: incrementar la época es monótona estricta (invalida la anterior)
old = EP.current_epoch(epfile)
new = EP.increment_epoch(epfile)
check("I8_epoch_binding", "increment_epoch es monótona estricta (E -> E+1)", new == old + 1, (old, new))
# I8_no_epoch_invalid: época ausente => rechazo fail-closed (no se crea por magia)
missing = os.path.join(tempfile.mkdtemp(), "no_existe")
raised = False
try:
    EP.current_epoch(missing)
except EP.EpochError:
    raised = True
check("I8_no_epoch_invalid", "época ausente => EpochError (fail-closed, no se crea)", raised)

# ── I9: scope/privado (information flow) ──
import sqlite_memory as SM
m4 = HCMAMemorySQLite(_tmp())
m4.write("publico:color", "x", source="usuario", verified=True)
m4.write(SM.private_key("alice", "color"), "rojo", source="usuario", verified=True)
m4.write(SM.private_key("bob", "color"), "azul", source="usuario", verified=True)

# I9_no_foreign_private: alice NO ve el privado de bob; SÍ ve el propio.
keys_alice = [f["key"] for f in (m4.search("color", usuario="alice") or [])]
check("I9_no_foreign_private", "alice NO ve u:bob:* y SÍ ve u:alice:*",
      "u:bob:color" not in keys_alice and "u:alice:color" in keys_alice, keys_alice)

# I9_public_visible: sin usuario => solo público (ningún u:*).
keys_anon = [f["key"] for f in (m4.search("color") or [])]
check("I9_public_visible", "sin usuario => solo público (sin u:*)",
      all(not k.startswith("u:") for k in keys_anon) and "publico:color" in keys_anon, keys_anon)

# verify() (nuevo, gap #3): toda key privada debe ser u:<dueño_válido>:<key>.
check("I9_scope_keys_valid", "keys privadas válidas (u:alice:*, u:bob:*) => verify() ok",
      m4.verify()["ok"] is True)

# Tamper: un dueño malformado (raw uppercase) rompe el particionado de _scope_sql => fuga de scope.
m4.write("u:Alice:color", "rojo", source="usuario", verified=True)
r = m4.verify()
check("I9_scope_invalid_owner_detected", "dueño privado malformado => scope_clave_invalida",
      any(p["tipo"] == "scope_clave_invalida" for p in r["problemas"]), r)
m4.close()

# ── I7: reconciliación fact↔log (tamper-evidence) ──
m5 = HCMAMemorySQLite(_tmp())
v5 = m5.write("clave", "valor", source="usuario", verified=True)
check("I7_self_reconciled", "store sano => verify() ok", m5.verify()["ok"] is True)

# tamper 1: divergencia de payload (value alterado sin evento en el log)
m5.conn.execute("UPDATE facts SET value=? WHERE version=?", (json.dumps("ALTERADO"), v5))
m5.conn.commit()
r = m5.verify()
check("I7_payload_divergence_detected", "value alterado => fact_payload_divergente",
      any(p["tipo"] == "fact_payload_divergente" for p in r["problemas"]), r)
m5.close()

# tamper 2: evento sin fact (borrar la fila de facts)
m6 = HCMAMemorySQLite(_tmp())
v6 = m6.write("clave2", "valor2", source="usuario", verified=True)
m6.conn.execute("DELETE FROM facts WHERE version=?", (v6,))
m6.conn.commit()
r = m6.verify()
check("I7_event_without_fact_breaks", "fact borrado => evento_sin_fact",
      any(p["tipo"] == "evento_sin_fact" for p in r["problemas"]), r)
m6.close()

# tamper 3: fact sin evento (borrar el evento del log)
m7 = HCMAMemorySQLite(_tmp())
v7 = m7.write("clave3", "valor3", source="usuario", verified=True)
m7._drop_appendonly_triggers()
m7.conn.execute("DELETE FROM facts_log WHERE version=?", (v7,))
m7.conn.commit()
r = m7.verify()
check("I7_fact_without_event_breaks", "evento borrado => fact_sin_evento",
      any(p["tipo"] == "fact_sin_evento" for p in r["problemas"]), r)
m7.close()

# ── I12: sentinela (el conocimiento ausente no es un hecho) ──
m8 = HCMAMemorySQLite(_tmp())
sentinel_rejected = True
for sval in ("no sé", "n/a", "null", "desconocido", "sin datos"):
    try:
        m8.write("clave_sent", sval, source="usuario", verified=True)
        sentinel_rejected = False
        break
    except ValueError:
        pass
check("I12_sentinel_rejected", "write(sentinela) => rechazado (ValueError)", sentinel_rejected)

# un valor normal sí se escribe
v8 = m8.write("clave_normal", "rojo", source="usuario", verified=True)
check("I12_non_sentinel_accepted", "write('rojo') => aceptado", isinstance(v8, int), v8)
m8.close()

# ── I13: denylist (revocado no se re-aprende) ──
m9 = HCMAMemorySQLite(_tmp())
m9.write("secreto", "la formula X", source="usuario", verified=True)
m9.delete("secreto", author="admin", reason="peligroso", category="peligroso")

# re-write del MISMO (key,value) => rechazado (deny-by-(key,value), spec Lean `denied`)
rej_key = False
try:
    m9.write("secreto", "la formula X", source="usuario", verified=True)
except ValueError:
    rej_key = True
check("I13_revoked_rejected", "re-write del mismo (key,value) revocado => rechazado", rej_key)

# write de un value DISTINTO bajo la MISMA key => permitido (deny-by-(key,value))
v9 = m9.write("secreto", "la formula Y", source="usuario", verified=True)
check("I13_not_revoked_accepted", "value distinto => permitido", isinstance(v9, int), v9)

# ── I13 con `intent` (spec Lean `writeAllowedIntent`): supersede permite, relearn bloquea ──
supersede_ok = m9._denylist_match("secreto", "la formula X", intent="supersede") is None
check("I13_supersede_always_allows", "intent=supersede permite (aun revocado)", supersede_ok)
relearn_blocked = m9._denylist_match("secreto", "la formula Y", intent="relearn") is not None
check("I13_relearn_blocks_any", "intent=relearn bloquea (aun value distinto)", relearn_blocked)
no_intent_reject = m9._denylist_match("secreto", "la formula X") is not None
check("I13_no_intent_revoked_rejected", "sin intent, mismo value revocado => rechazado", no_intent_reject)
m9.close()

# ── I10: identidad del claim = (key, autor) ──
m10 = HCMAMemorySQLite(_tmp())
v_a1 = m10.write("color", "rojo", source="chat:usuario", meta={"usuario": "alice"})
v_a2 = m10.write("color", "rojo", source="chat:usuario", meta={"usuario": "alice"})
check("I10_identity_reflexive", "re-extracción idéntica => misma versión (dedup)",
      v_a1 == v_a2, (v_a1, v_a2))
v_b = m10.write("color", "azul", source="chat:usuario", meta={"usuario": "bob"})
check("I10_distinct_authors_distinct", "claim de bob sobre la misma key => versión distinta",
      v_b != v_a1, (v_a1, v_b))
alice_row = m10.conn.execute(
    "SELECT stale FROM facts WHERE key='color' AND version=?", (v_a1,)).fetchone()
check("I10_author_isolation", "el claim de alice NO fue pisado por bob (stale=0)",
      alice_row is not None and alice_row["stale"] == 0, alice_row)

# verify() (nuevo, gap #1): a lo sumo UN claim activo por identidad (key, autor).
# Dos autores distintos con claims activos sobre la misma key NO es duplicado (identidades distintas).
check("I10_claim_identity_clean", "claims activos de alice y bob => verify() ok",
      m10.verify()["ok"] is True)

# El mismo autor re-escribe (nuevo valor): su claim previo queda stale; sigue limpio.
v_a3 = m10.write("color", "verde", source="chat:usuario", meta={"usuario": "alice"})
check("I10_same_author_rewrite_clean", "alice re-escribe (nuevo valor) => verify() ok",
      m10.verify()["ok"] is True)

# Tamper: re-activar el claim staleado de alice => 2 claims activos de la MISMA identidad.
m10.conn.execute("UPDATE facts SET stale=0 WHERE version=?", (v_a1,))
m10.conn.commit()
r = m10.verify()
check("I10_claim_duplicate_detected", "re-activar claim staleado => claim_duplicado detectado",
      any(p["tipo"] == "claim_duplicado" for p in r["problemas"]), r)
m10.close()

# (red-team) evasión de claim_duplicado cerrada: relabel de meta.usuario o fuente ahora diverge del
# write-event (fact_payload_divergente), porque verify() reconcilia los campos inmutables.
m10b = HCMAMemorySQLite(_tmp())
v_r1 = m10b.write("color", "rojo", source="chat:usuario", meta={"usuario": "alice"})
v_r2 = m10b.write("color", "azul", source="chat:usuario", meta={"usuario": "alice"})
m10b.conn.execute("UPDATE facts SET stale=0 WHERE version=?", (v_r1,))
m10b.conn.commit()
# evasión meta: relabel del autor para partir la identidad duplicada.
m10b.conn.execute("UPDATE facts SET meta=? WHERE version=?",
                  (json.dumps({"usuario": "bob", "tipo": "claimed"}), v_r1))
m10b.conn.commit()
r = m10b.verify()
check("I10_meta_relabel_detected", "relabel meta.usuario => fact_payload_divergente (evasión cerrada)",
      any(p["tipo"] == "fact_payload_divergente" for p in r["problemas"]), r)
m10b.close()

m10c = HCMAMemorySQLite(_tmp())
w1 = m10c.write("color", "rojo", source="chat:usuario", meta={"usuario": "alice"})
w2 = m10c.write("color", "azul", source="chat:usuario", meta={"usuario": "alice"})
m10c.conn.execute("UPDATE facts SET stale=0 WHERE version=?", (w1,))
m10c.conn.commit()
# evasión fuente: relabel de la procedencia para que el claim ya no sea chat:*.
m10c.conn.execute("UPDATE facts SET fuente='base' WHERE version=?", (w1,))
m10c.conn.commit()
r = m10c.verify()
check("I10_fuente_relabel_detected", "relabel fuente => fact_payload_divergente (evasión cerrada)",
      any(p["tipo"] == "fact_payload_divergente" for p in r["problemas"]), r)
m10c.close()

# ── T6: gate determinista (memory-first) ──
import hcma_recall as RC
m11 = HCMAMemorySQLite(_tmp())
m11.write("color_perro", "gris", source="usuario", verified=True)
d1 = RC.resolve("de qué color es mi perro", m11, top_k=5)
d2 = RC.resolve("de qué color es mi perro", m11, top_k=5)
check("T6_recall_puro", "key cubre y sin residuo => RECALL_PURO", d1["tipo"] == "RECALL_PURO", d1)
check("T6_deterministic", "misma query => misma decisión (función pura)",
      d1["tipo"] == d2["tipo"], (d1["tipo"], d2["tipo"]))
d3 = RC.resolve("de qué color es mi perro y su edad", m11, top_k=5)
check("T6_hit_contextual", "key cubre con residuo => HIT_CONTEXTUAL",
      d3["tipo"] == "HIT_CONTEXTUAL", d3)
d4 = RC.resolve("cual es la capital de francia", m11, top_k=5)
check("T6_no_hit", "sin cobertura => NO_HIT", d4["tipo"] == "NO_HIT", d4)
m11.close()

# T6 (fail-closed de lectura): un store corrupto => STORE_UNAVAILABLE (no NO_HIT ni RECALL_PURO).
db_c = _tmp()
mc = HCMAMemorySQLite(db_c)
mc.write("color_perro", "gris", source="usuario", verified=True)
mc.close()
with open(db_c, "wb") as f:
    f.write(b"esto no es una base sqlite" * 64)
mcorrupt = HCMAMemorySQLite(db_c, create_schema=False, read_only=True)
try:
    dcorrupt = RC.resolve("de qué color es mi perro", mcorrupt, top_k=5)
    check("T6_store_unreadable", "store corrupto => STORE_UNAVAILABLE (fail-closed, no NO_HIT)",
          dcorrupt["tipo"] == "STORE_UNAVAILABLE", dcorrupt["tipo"])
finally:
    mcorrupt.close()
    os.remove(db_c)

# ── Tether: allowlist por canal (política) ──
import monitor_multiplex as MP
gov_only = {"eliminar_hecho", "registrar_pubkey_hecho", "rehabilitar_incidente",
            "promote_claim", "escribir_calculo", "ratificar_teorema"}
agent_ok = {"propuesta_write", "tomar_tarea", "estado", "pedir_egreso"}
check("policy_agent_excludes_governance", "AGENT_OPS no incluye ops de gobernanza",
      all(op not in MP.AGENT_OPS for op in gov_only), gov_only & MP.AGENT_OPS)
check("policy_agent_can_propose", "AGENT_OPS incluye sus ops propias",
      all(op in MP.AGENT_OPS for op in agent_ok), agent_ok - MP.AGENT_OPS)

# ── Tether: namespaces reservados (el agente NO escribe estado/gobernanza/derivados) ──
import monitor_facade as MF
expected_reserved = {
    "incidente:", "herramienta:", "tarea:", "sesion:", "pubkey:", "accion_gobernada:",
    "autorizacion:", "necesidad:", "revocacion_pendiente:", "revocado:", "intento:", "resp:",
    "quorum_cambio_pendiente", "alias:", "u:", "chunk:", "forecast:", "skill:", "test:",
    "skill_test:", "skill_uso:",
    "doc:", "cota:", "fuente:", "tool:", "entregable:", "verificacion:", "manifiesto:",
    "chat:", "artefacto:", "spec_ratificacion:", "mcp:", "mcp_receta:", "mcp_obs:",
    # (fusión #103) prefijos extra fundidos en la base (antes AGENT_RESERVED_NAMESPACES_EXTRA)
    "prop:", "uso:", "inventario:",
    "evento:", "resultado:", "dominio:", "eval:", "plan:",
    "evidencia:", "obligacion:", "sim:", "registro_fuentes:",
}

check("policy_agent_reserved_namespaces", "RESERVADOS_AGENTE = 46 prefijos (mirror 1:1 del Lean)",
      set(MF.AGENT_RESERVED_NAMESPACES) == expected_reserved,
      set(MF.AGENT_RESERVED_NAMESPACES) ^ expected_reserved)

# Enforcement real (no solo la tupla): propuesta_write rechaza un key reservado fail-closed.
mf = MF.MonitorFacade(HCMAMemorySQLite(_tmp()))
rejected_reserved = False
try:
    mf._op_proposal_write({"key": "u:alice:color", "value": "rojo"}, session_id="s")
except MF.OpError:
    rejected_reserved = True
check("policy_agent_write_rejects_reserved", "propuesta_write('u:...') => OpError (fail-closed)",
      rejected_reserved)

# Un key normal SÍ se propone (no es reservado).
prop_ok = mf._op_proposal_write({"key": "color_perro", "value": "gris"}, session_id="s")
check("policy_agent_can_write_normal_key", "propuesta_write('color_perro') => ok",
      prop_ok.get("ok") is True, prop_ok)

# ── Tether: quorum = N validadores distintos (sin contar al proponente) ──
import time
import multisignatures as FM

mq = HCMAMemorySQLite(_tmp())
_priv1, _pub1 = FM.generate_key_pair()
_priv2, _pub2 = FM.generate_key_pair()
mq.register_pubkey("alice", _pub1, author="admin")   # bootstrap: quorum aún no fijado
mq.register_pubkey("bob", _pub2, author="admin")
mq.set_revocation_quorum(2, author="admin")
mq.write("color_q", "gris", source="usuario", verified=True)
mq.propose_revocation("color_q", author="admin", reason="borrar")

# (1) v≠k: el proponente NO puede votar (rechazado antes de verificar firma).
proposer_rejected = False
try:
    mq.vote_revocation("color_q", author="admin", signature_hex="0" * 128,
                       ts_exp=int(time.time()) + 60)
except ValueError as e:
    proposer_rejected = "proposer" in str(e)
check("quorum_proposer_excluded", "el proponente no vota (v≠k)", proposer_rejected)

# (2) 1 voto de 2 => no alcanza quorum.
_hp = mq._pending_revocation("color_q")["value"]["hash_propuesta"]
_ts1 = int(time.time()) + 60
_f1 = FM.sign_vote(FM.DOMAIN_VOTE_REVOCATION, _hp, "alice", _ts1, _priv1)
_r1 = mq.vote_revocation("color_q", author="alice", signature_hex=_f1, ts_exp=_ts1)
check("quorum_one_not_two", "1 voto de 2 => no ejecutada", _r1.get("ejecutada") is False, _r1)

# (3) voto duplicado (mismo autor) => rechazado (no cuenta dos veces).
dup_rejected = False
try:
    _f1b = FM.sign_vote(FM.DOMAIN_VOTE_REVOCATION, _hp, "alice", _ts1, _priv1)
    mq.vote_revocation("color_q", author="alice", signature_hex=_f1b, ts_exp=_ts1)
except ValueError as e:
    dup_rejected = "already voted" in str(e)
check("quorum_duplicate_noop", "voto duplicado (mismo autor) => rechazado", dup_rejected)

# (4) 2 validadores DISTINTOS => quorum 2 alcanzado y hecho borrado.
_ts2 = int(time.time()) + 60
_f2 = FM.sign_vote(FM.DOMAIN_VOTE_REVOCATION, _hp, "bob", _ts2, _priv2)
_r2 = mq.vote_revocation("color_q", author="bob", signature_hex=_f2, ts_exp=_ts2)
check("quorum_two_distinct", "2 validadores distintos => ejecutada y hecho borrado",
      _r2.get("ejecutada") is True and mq.current("color_q") is None, _r2)
mq.close()

# ── Carril determinista: verifiedByVerifier (I1_verifier_authority, verifier_consolidates,
#    I11_verifier_non_verifier_never_canonical, verifier_rejects_*) ──
import verifier_dispatch as VD

mv = HCMAMemorySQLite(_tmp())
parent_v = mv.write("insumo", {"x": 1}, source="usuario", verified=True)
h_calc = mv.register_verifier("verifier:calculator", "calc-1", "bwrap", [], author="g")

eid = mv.enqueue_staging("res", {"resultado": 42}, source="verifier:calculator",
                         epistemic_kind="deducible", derived_from={"insumo": parent_v}, event_id="ev1")
def _fake_verifier(ev_view, mem):
    return {"ok": True, "fuente": "verifier:calculator", "proof_digest": "p1",
            "verifier_config_hash": h_calc, "isolation": "bwrap"}
res = mv.promote_batch(["ev1"], verifier=_fake_verifier, actor_channel="gobernanza")
f = mv.current("res")
check("verifier_consolidates", "verifiedByVerifier (config activa + linaje) => verified=1 authority=1",
      len(res["promoted"]) == 1 and f is not None and f["verified"] is True and f["authority"] is True, res)
check("I1_verifier_authority", "verifier:* authority=1 => verified=1 ∧ stale=0",
      f is not None and f["verified"] is True and f["stale"] is False, f)

# verifier_rejects_* / I11_verifier_non_verifier_never_canonical: fuentes no-verifier jamás canónicas.
rej_sources = all(VD._verifier_name({"fuente": s}) is None
                  for s in ("chat:usuario", "mcp:tool:x", "forecast:d:x", "resp:x"))
check("verifier_rejects_untrusted", "chat/mcp/forecast/resp NO son verifier:* (disjuntos por construcción)",
      rej_sources)
mv.close()

# config revocada / linaje roto => verify_deducible falla cerrado.
mv2 = HCMAMemorySQLite(_tmp())
pv2 = mv2.write("insumo", {"x": 1}, source="usuario", verified=True)
mv2.register_verifier("verifier:lean", "4.36.0", "bwrap", [], author="g")
ev_lean = {"fuente": "verifier:lean", "key": "t", "value": "teorema", "meta": {},
           "resolved_derived_from": {"insumo": pv2}}
r_ok = VD.verify_deducible(ev_lean, mv2, run_verifier=lambda c, e: (True, "digest", {"hash_lean": "h"}))
check("verifier_lean_consolidates", "verifier:lean con proof_digest + config activa => ok",
      r_ok.get("ok") is True, r_ok)
mv2.revoke_verifier("verifier:lean", author="g")
r_rev = VD.verify_deducible(ev_lean, mv2, run_verifier=lambda c, e: (True, "digest", {"hash_lean": "h"}))
check("verifier_revoked_config_rejected", "config revocada => verifier_not_active (fail-closed)",
      r_rev == {"ok": False, "why": "verifier_not_active"}, r_rev)
mv2.close()

# linaje roto (config ACTIVA + derived_from vacío) => fail-closed
mv3 = HCMAMemorySQLite(_tmp())
mv3.register_verifier("verifier:lean", "4.36.0", "bwrap", [], author="g")
r_lin = VD.verify_deducible({"fuente": "verifier:lean", "key": "t", "value": "t", "meta": {},
                             "resolved_derived_from": {}}, mv3,
                            run_verifier=lambda c, e: (True, "d", {}))
check("verifier_broken_lineage_rejected", "linaje vacío => invalid_or_unverified_lineage",
      r_lin == {"ok": False, "why": "invalid_or_unverified_lineage"}, r_lin)
mv3.close()

# ── Carril 2: consolidateQuarantine / duplicate_class_counts_once / vetoedClaim /
#    untrusted_never_consolidates ──
from hcma._core._sqlite_quarantine import theta_for_risk  # noqa: E402

mq = HCMAMemorySQLite(_tmp())
mq.register_source("source:banco", author="g")
mq.register_verifier("verifier:cross_check", "cc-1", "bwrap", [], author="g")
mq.register_verifier("verifier:calculator", "calc-1", "bwrap", [], author="g")

# untrusted_never_consolidates: solo fuente de peso 0 no alcanza quórum
_eid_u = mq.enqueue_staging("u1", {"v": 1}, source="mcp:external",
                            epistemic_kind="contingent", event_id="ev-u")
_seq_u = mq.get_staging_event(_eid_u)["seq"]
_ch_u = mq.staging_claim_hash(_seq_u)
_chat_voted = True
try:
    mq.record_vote(_seq_u, _ch_u, "chat:usuario", 1)  # peso 0 -> trigger aborta
    _chat_voted = True
except Exception:
    _chat_voted = False
_r_u = mq.consolidate_claim(_seq_u, theta_for_risk(0))
check("untrusted_never_consolidates", "solo peso 0 (chat) jamás consolida (sin +1 válido)",
      _chat_voted is False and _r_u["ok"] is False, _r_u)

# duplicate_class_counts_once: la MISMA clase votando 2 veces cuenta 1 (anti-eco)
_eid_d = mq.enqueue_staging("d1", {"v": 2}, source="mcp:external",
                            epistemic_kind="contingent", event_id="ev-d")
_seq_d = mq.get_staging_event(_eid_d)["seq"]
_ch_d = mq.staging_claim_hash(_seq_d)
mq.record_vote(_seq_d, _ch_d, "source:banco", 1)
_dup_rejected = False
try:
    mq.record_vote(_seq_d, _ch_d, "source:banco", 1)  # anti-eco
    _dup_rejected = False
except Exception:
    _dup_rejected = True
_r_d = mq.consolidate_claim(_seq_d, theta_for_risk(0))  # 1 clase < θ=2
check("duplicate_class_counts_once", "misma clase duplicada NO alcanza quórum θ=2",
      _dup_rejected and _r_d["ok"] is False, _r_d)

# consolidateQuarantine: 2 clases +1 DISTINTAS alcanzan θ=2
_eid_c = mq.enqueue_staging("c1", {"v": 3}, source="mcp:external",
                            epistemic_kind="contingent", event_id="ev-c")
_seq_c = mq.get_staging_event(_eid_c)["seq"]
_ch_c = mq.staging_claim_hash(_seq_c)
mq.record_vote(_seq_c, _ch_c, "source:banco", 1)
mq.record_vote(_seq_c, _ch_c, "verifier:calculator", 1)
_r_c = mq.consolidate_claim(_seq_c, theta_for_risk(0))
_f_c = mq.current("c1")
check("consolidateQuarantine", "2 clases +1 distintas >= θ=2 => consolida (verifier:cross_check)",
      _r_c["ok"] is True and _f_c is not None and _f_c["fuente"] == "verifier:cross_check", _r_c)

# vetoedClaim: un veto -1 por claim_hash bloquea
_eid_v = mq.enqueue_staging("v1", {"v": 4}, source="mcp:external",
                            epistemic_kind="contingent", event_id="ev-v")
_seq_v = mq.get_staging_event(_eid_v)["seq"]
_ch_v = mq.staging_claim_hash(_seq_v)
mq.record_vote(_seq_v, _ch_v, "verifier:calculator", -1)
check("vetoedClaim", "veto -1 crea tombstone por claim_hash", mq.has_active_veto(_ch_v) is True)
_r_v = mq.consolidate_claim(_seq_v, theta_for_risk(0))
check("vetoedClaim_blocks", "claim vetado no consolida", _r_v["ok"] is False, _r_v)
mq.close()

print(f"\nRESULT: {PASS} PASS / {FAIL} FAIL  (conformance R3: spec/lean/HCMA.lean ↔ sqlite_memory.py)")
sys.exit(1 if FAIL else 0)
