#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_hcma_audit.py — the INDEPENDENT read-only auditor (issue #84) detects the same tampering
as the monitor's verify(), using its OWN logic (it imports sqlite3 + stdlib, NOT sqlite_memory).

The store is CREATED via sqlite_memory (setup), but the auditor re-verifies independently.
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sqlite_memory import HCMAMemorySQLite, private_key  # noqa: E402  (setup only)
import hcma_audit  # noqa: E402  (the independent auditor under test)


def _tmp():
    return os.path.join(tempfile.mkdtemp(), "mem.db")


def _probs(r):
    return [p["tipo"] for p in r["problemas"]]


def test_clean_ok():
    m = HCMAMemorySQLite(_tmp())
    m.write("color_perro", "gris", source="usuario", verified=True)
    m.write("color", "rojo", source="chat:usuario", meta={"usuario": "alice"})
    m.write(private_key("alice", "color"), "rojo", source="usuario", verified=True)
    m.consume_nonce("n1", "t", "h")
    db = m.path
    m.close()
    r = hcma_audit.audit(db)
    assert r["ok"] is True, _probs(r)
    print("  ✔ store sano => auditor OK")


def test_broken_chain():
    m = HCMAMemorySQLite(_tmp())
    m.write("color_perro", "gris", source="usuario", verified=True)
    db = m.path
    m.close()
    import sqlite3
    c = sqlite3.connect(db)
    c.executescript("DROP TRIGGER IF EXISTS facts_log_no_update; DROP TRIGGER IF EXISTS facts_log_no_delete;")
    c.execute("UPDATE facts_log SET hash='deadbeef' WHERE seq=1")
    c.commit(); c.close()
    r = hcma_audit.audit(db)
    assert "cadena_rota" in _probs(r), _probs(r)
    print("  ✔ hash alterado => cadena_rota")


def test_canonical_without_authority():
    m = HCMAMemorySQLite(_tmp())
    v = m.write("color_perro", "gris", source="usuario", verified=True)
    db = m.path
    m.close()
    import sqlite3
    c = sqlite3.connect(db)
    c.execute("UPDATE facts SET authority=0 WHERE version=?", (v,))
    c.commit(); c.close()
    r = hcma_audit.audit(db)
    assert "canonico_sin_autoridad" in _probs(r), _probs(r)
    print("  ✔ demote del canónico => canonico_sin_autoridad")


def test_relabel_inmutable():
    m = HCMAMemorySQLite(_tmp())
    v = m.write("color", "rojo", source="chat:usuario", meta={"usuario": "alice"})
    db = m.path
    m.close()
    import sqlite3, json
    c = sqlite3.connect(db)
    c.execute("UPDATE facts SET fuente='base' WHERE version=?", (v,))
    c.commit(); c.close()
    r = hcma_audit.audit(db)
    assert "fact_payload_divergente" in _probs(r), _probs(r)
    print("  ✔ relabel de fuente => fact_payload_divergente")


def test_downgrade_payload():
    """Downgrade de pv + recomputar la cadena (no rompe el hash) => el auditor debe detectarlo."""
    import hashlib
    import json
    import sqlite3
    m = HCMAMemorySQLite(_tmp())
    m.write("color", "rojo", source="usuario", verified=True)
    db = m.path
    m.close()
    c = sqlite3.connect(db)
    c.row_factory = sqlite3.Row
    row = c.execute("SELECT seq, payload FROM facts_log WHERE op='write' ORDER BY seq").fetchone()
    pl = json.loads(row["payload"])
    pl["pv"] = 1  # downgrade
    new_payload = json.dumps(pl, sort_keys=True, ensure_ascii=False)
    prev = c.execute("SELECT hash FROM facts_log WHERE seq<? ORDER BY seq DESC LIMIT 1",
                     (row["seq"],)).fetchone()
    prev_h = prev["hash"] if prev else ""
    new_h = hashlib.sha256((prev_h + "|" + new_payload).encode()).hexdigest()
    c.executescript("DROP TRIGGER IF EXISTS facts_log_no_update; DROP TRIGGER IF EXISTS facts_log_no_delete;")
    c.execute("UPDATE facts_log SET payload=?, hash=? WHERE seq=?", (new_payload, new_h, row["seq"]))
    c.execute("UPDATE hcma_meta SET v=? WHERE k='last_log_hash'", (new_h,))
    c.commit(); c.close()
    r = hcma_audit.audit(db)
    assert "downgrade_payload" in [p["tipo"] for p in r["problemas"]], r
    print("  ✔ downgrade_payload detectado (cadena recomputada, sin cadena_rota)")


def test_nonce_meta_divergente():
    """(H-002) reescribir tool_id/hash_accion del nonce => el auditor independiente lo detecta."""
    m = HCMAMemorySQLite(_tmp())
    m.consume_nonce("n1", "t", "h")
    db = m.path
    m.close()
    import sqlite3
    c = sqlite3.connect(db)
    c.execute("UPDATE nonces_consumidos SET tool_id='toolB', hash_accion='hashB' WHERE nonce='n1'")
    c.commit(); c.close()
    r = hcma_audit.audit(db)
    assert "nonce_meta_divergente" in _probs(r), _probs(r)
    print("  ✔ nonce metadata divergente detectado (H-002)")


def test_duplicate_claim_and_scope():
    m = HCMAMemorySQLite(_tmp())
    v1 = m.write("color", "rojo", source="chat:usuario", meta={"usuario": "alice"})
    v2 = m.write("color", "azul", source="chat:usuario", meta={"usuario": "alice"})
    m.write("u::color", "x", source="usuario", verified=True)  # scope inválido
    db = m.path
    m.close()
    import sqlite3
    c = sqlite3.connect(db)
    c.execute("UPDATE facts SET stale=0 WHERE version=?", (v1,))  # re-activar => claim duplicado
    c.commit(); c.close()
    r = hcma_audit.audit(db)
    p = _probs(r)
    assert "claim_duplicado" in p, p
    assert "scope_clave_invalida" in p, p
    print("  ✔ claim duplicado + scope inválido detectados")


def test_garantia_flag():
    """(#188) la CLI --garantia imprime SOLO el nivel de tamper-evidence (para el health-check)."""
    import io
    import contextlib
    m = HCMAMemorySQLite(_tmp())
    m.write("color", "gris", source="usuario", verified=True)
    db = m.path
    m.close()
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = hcma_audit.main([db, "--garantia"])
    assert rc == 0, rc
    assert buf.getvalue().strip() == "consistencia_interna", buf.getvalue()
    print("  ✔ --garantia devuelve el nivel de tamper-evidence")


def test_anchor_truncation():
    """(issue #218) el auditor detecta truncamiento del store contra el último (seq, head_hash) del ancla."""
    import sqlite3
    import public_anchor as PA
    m = HCMAMemorySQLite(_tmp())
    m.write("color_perro", "gris", source="usuario", verified=True)
    m.write("color", "rojo", source="chat:usuario", meta={"usuario": "alice"})
    db = m.path
    seq_last, head_last = m.conn.execute(
        "SELECT seq, hash FROM facts_log ORDER BY seq DESC LIMIT 1").fetchone()
    m.close()
    # anclar el último (seq, head_hash)
    anchor_path = os.path.join(tempfile.mkdtemp(), "ancla.log")
    PA.PublicAnchor(anchor_path).anchor(seq_last, head_last)
    # truncar el store: borrar la última fila de facts_log (el ancla sigue apuntando a ella)
    c = sqlite3.connect(db)
    c.executescript("DROP TRIGGER IF EXISTS facts_log_no_update; DROP TRIGGER IF EXISTS facts_log_no_delete;")
    c.execute("DELETE FROM facts_log WHERE seq=?", (seq_last,))
    c.commit(); c.close()
    r = hcma_audit.audit(db, anchor_path=anchor_path)
    assert "ancla_truncada" in _probs(r), _probs(r)
    print("  ✔ store truncado por debajo del ancla => ancla_truncada")


if __name__ == "__main__":
    test_clean_ok()
    test_broken_chain()
    test_canonical_without_authority()
    test_relabel_inmutable()
    test_duplicate_claim_and_scope()
    test_downgrade_payload()
    test_nonce_meta_divergente()
    test_garantia_flag()
    test_anchor_truncation()
    print("\nTEST_HCMA_AUDIT OK")
