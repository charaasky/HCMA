#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Tests de integridad de la cadena (verify + marcador de payload v1→v2).

Invariantes:
  1. Una cadena sana pasa verify() (ok=True).
  2. Editar un hash de facts_log => cadena_rota.
  3. Escribir un payload pv=1 después del marcador => downgrade_payload.
  4. Divergencia fact.value ↔ log.val => fact_payload_divergente.
  5. El marcador payload_ver se emite una sola vez (idempotente).
"""
import os, sys, tempfile, json, hashlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sqlite_memory import HCMAMemorySQLite


def _tmp():
    return os.path.join(tempfile.mkdtemp(), "hcma.db")


def test_verify_sano():
    m = HCMAMemorySQLite(_tmp())
    m.write("x", 1, source="usuario", verified=True)
    m.write("y", 2, source="calculadora", verified=True, derived_from={"x": 1})
    r = m.verify()
    assert r["ok"] is True, r
    assert r["seq_total"] >= 3  # marcador + 2 writes
    m.close()
    print("  ✔ verify() sano")


def test_tampering_breaks_chain():
    m = HCMAMemorySQLite(_tmp())
    m.write("x", 1, source="usuario", verified=True)
    m._drop_appendonly_triggers()  # simular atacante con escritura
    m.conn.execute("UPDATE facts_log SET hash='deadbeef' WHERE seq=1")
    m.conn.commit()
    r = m.verify()
    assert r["ok"] is False
    assert any(p["tipo"] == "cadena_rota" for p in r["problemas"]), r
    m.close()
    print("  ✔ tamper de hash detectado (cadena_rota)")


def test_payload_downgrade_detected():
    m = HCMAMemorySQLite(_tmp())
    m.write("a", 1, source="usuario", verified=True)
    # inyectar un write pv=1 (sin procedencia) tras el marcador
    prev = m.conn.execute("SELECT v FROM hcma_meta WHERE k='last_log_hash'").fetchone()[0]
    canon = json.dumps({"pv": 1, "v": 99, "k": "mal", "val": 1}, sort_keys=True)
    h = hashlib.sha256((prev + "|" + canon).encode()).hexdigest()
    m.conn.execute("INSERT INTO facts_log(ts,op,key,version,payload,hash) VALUES(?,?,?,?,?,?)",
                   ("2026-11-22T00:00:00Z", "write", "mal", 99, canon, h))
    m.conn.execute("INSERT INTO hcma_meta(k,v) VALUES('last_log_hash',?) "
                   "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (h,))
    m.conn.execute("INSERT INTO facts(version,key,value,unit,verified,authority,stale,fuente,meta,derived_from) "
                   "VALUES(99,'mal','1','',0,0,0,'base','{}','{}')")
    m.conn.commit()
    r = m.verify()
    assert r["ok"] is False
    assert any(p["tipo"] == "downgrade_payload" for p in r["problemas"]), r
    m.close()
    print("  ✔ downgrade payload pv=1 detectado")


def test_divergencia_fact_log():
    m = HCMAMemorySQLite(_tmp())
    m.write("x", 1, source="usuario", verified=True)
    # editar el valor del fact in-place (sin tocar el log)
    m.conn.execute("UPDATE facts SET value='999' WHERE key='x'")
    m.conn.commit()
    r = m.verify()
    assert r["ok"] is False
    assert any(p["tipo"] == "fact_payload_divergente" for p in r["problemas"]), r
    m.close()
    print("  ✔ divergencia fact↔log detectada")


def test_legitimate_consumption_does_not_diverge():
    """(hallazgo 10) consumir una autorización NO muta el hecho => verify() sigue ok=True."""
    m = HCMAMemorySQLite(_tmp())
    m.write("autorizacion:k", {"tool_id": "openfoam", "hash_accion": "h", "nonce": "n1",
                               "usada": 0}, source="usuario", verified=True)
    assert m.consume_authorization_atomically("autorizacion:k", "n1", "openfoam", "h") is True
    r = m.verify()
    assert r["ok"] is True, r
    m.close()
    print("  ✔ consumo legítimo no diverge (hallazgo 10)")


def test_deleted_nonce_detected():
    """(hallazgo 11) borrar un nonce de la tabla revertible se detecta contra la cadena append-only."""
    m = HCMAMemorySQLite(_tmp())
    m.write("autorizacion:k", {"tool_id": "openfoam", "hash_accion": "h", "nonce": "n1",
                               "usada": 0}, source="usuario", verified=True)
    assert m.consume_authorization_atomically("autorizacion:k", "n1", "openfoam", "h") is True
    # atacante con escritura borra el nonce para re-habilitar (replay)
    m.conn.execute("DELETE FROM nonces_consumidos WHERE nonce='n1'")
    m.conn.commit()
    r = m.verify()
    assert r["ok"] is False
    assert any(p["tipo"] == "nonce_sin_registro" for p in r["problemas"]), r
    m.close()
    print("  ✔ nonce borrado detectado (hallazgo 11)")


def test_nonce_meta_tamper_detectado():
    """(H-002) reescribir tool_id/hash_accion del nonce en `nonces_consumidos` se detecta."""
    m = HCMAMemorySQLite(_tmp())
    m.write("autorizacion:k", {"tool_id": "openfoam", "hash_accion": "h", "nonce": "n1",
                               "usada": 0}, source="usuario", verified=True)
    assert m.consume_authorization_atomically("autorizacion:k", "n1", "openfoam", "h") is True
    # atacante reescribe la metadata del nonce in-place (sin tocar la cadena append-only)
    m.conn.execute("UPDATE nonces_consumidos SET tool_id='toolB', hash_accion='hashB' WHERE nonce='n1'")
    m.conn.commit()
    r = m.verify()
    assert r["ok"] is False
    assert any(p["tipo"] == "nonce_meta_divergente" for p in r["problemas"]), r
    m.close()
    print("  ✔ nonce metadata tamper detectado (H-002)")


def test_appendonly_triggers_block_update_delete():
    """(issue #124) facts_log es append-only: UPDATE/DELETE directos se rechazan por trigger."""
    import sqlite3
    m = HCMAMemorySQLite(_tmp())
    m.write("x", 1, source="usuario", verified=True)
    try:
        m.conn.execute("UPDATE facts_log SET hash='deadbeef' WHERE seq=1")
        m.conn.commit()
        assert False, "UPDATE sobre facts_log no debería permitirse"
    except sqlite3.IntegrityError as e:
        assert "append-only" in str(e), e
    try:
        m.conn.execute("DELETE FROM facts_log WHERE seq=1")
        m.conn.commit()
        assert False, "DELETE sobre facts_log no debería permitirse"
    except sqlite3.IntegrityError as e:
        assert "append-only" in str(e), e
    m.close()
    print("  ✔ facts_log append-only: UPDATE/DELETE bloqueados por trigger")


def test_marcador_idempotente():
    m = HCMAMemorySQLite(_tmp())
    n1 = m.conn.execute("SELECT COUNT(*) FROM facts_log WHERE op='payload_ver'").fetchone()[0]
    m.mark_payload_version()
    n2 = m.conn.execute("SELECT COUNT(*) FROM facts_log WHERE op='payload_ver'").fetchone()[0]
    assert n1 == 1 and n2 == 1, (n1, n2)
    m.close()
    print("  ✔ marcador payload_ver idempotente")


if __name__ == "__main__":
    test_verify_sano()
    test_tampering_breaks_chain()
    test_payload_downgrade_detected()
    test_divergencia_fact_log()
    test_legitimate_consumption_does_not_diverge()
    test_deleted_nonce_detected()
    test_nonce_meta_tamper_detectado()
    test_appendonly_triggers_block_update_delete()
    test_marcador_idempotente()
    print("\nTODOS LOS TESTS DE INTEGRIDAD (verify) PASARON")
