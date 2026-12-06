#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Tests del ancla externa (P0 A1): publica (seq, head_hash) fuera del store.

Invariantes:
  1. El ancla es append-only + hash-chained + .head anti-truncado (leer() detecta manipulación).
  2. write()/close() publican (seq, head_hash) en el ancla.
  3. verify() detecta truncado: si el store pierde la cola, su seq queda POR DEBAJO del ancla.
"""
import os, sys, tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sqlite_memory import HCMAMemorySQLite
from public_anchor import PublicAnchor


def _tmp():
    return tempfile.mkdtemp()


def test_anchor_append_only_e_integra():
    d = _tmp()
    a = PublicAnchor(os.path.join(d, "ancla.log"))
    a.anchor(1, "h1")
    a.anchor(2, "h2")
    inputs, integra = a.read()
    assert integra and len(inputs) == 2
    assert a.latest()["seq"] == 2 and a.latest()["head_hash"] == "h2"
    # tamper: truncar el .head => integra False
    with open(os.path.join(d, "ancla.log.head"), "w") as f:
        f.write("deadbeef\n")
    _, integra2 = a.read()
    assert integra2 is False
    print("  ✔ ancla append-only + hash-chained + .head anti-truncado")


def test_verify_detecta_truncado():
    d = _tmp()
    db = os.path.join(d, "hcma.db")
    anchor = os.path.join(d, "ancla.log")
    m = HCMAMemorySQLite(db, anchor_path=anchor)
    m.write("a", 1, source="usuario", verified=True)
    m.write("b", 2, source="usuario", verified=True)
    m.close()
    # reabrir: store intacto => no truncado
    m2 = HCMAMemorySQLite(db, anchor_path=anchor)
    r = m2.verify()
    assert r["ok"] is True and r["ancla"]["truncada"] is False, r
    # truncar la cola del store (borrar el último evento)
    m2._drop_appendonly_triggers()  # simular atacante con escritura
    m2.conn.execute("DELETE FROM facts_log WHERE seq=(SELECT MAX(seq) FROM facts_log)")
    m2.conn.commit()
    r2 = m2.verify()
    assert r2["ancla"]["truncada"] is True, r2
    assert any(p["tipo"] == "ancla_truncada" for p in r2["problemas"]), r2
    m2.close()
    print("  ✔ verify() detecta truncado del store vía ancla externa")


def test_missing_anchor_does_not_interfere():
    d = _tmp()
    m = HCMAMemorySQLite(os.path.join(d, "hcma.db"))
    m.write("x", 1, source="usuario", verified=True)
    r = m.verify()
    assert r["ok"] is True and r["ancla"] is None, r
    m.close()
    print("  ✔ sin ancla configurada, verify() no interfiere")


def test_verify_detecta_ancla_manipulada():
    """(hallazgo 18) ancla con .head manipulado => verify() NO devuelve ok=True."""
    d = _tmp()
    db = os.path.join(d, "hcma.db")
    anchor = os.path.join(d, "ancla.log")
    m = HCMAMemorySQLite(db, anchor_path=anchor)
    m.write("a", 1, source="usuario", verified=True)
    m.close()
    # manipular el .head del ancla (igual que el PoC del auditor)
    with open(anchor + ".head", "w") as f:
        f.write("deadbeef\n")
    m2 = HCMAMemorySQLite(db, anchor_path=anchor)
    r = m2.verify()
    assert r["ok"] is False, r
    assert r["ancla"]["integra"] is False, r
    assert any(p["tipo"] == "ancla_manipulada" for p in r["problemas"]), r
    m2.close()
    print("  ✔ verify() detecta ancla manipulada (.head) => ok=False")


def test_verify_detecta_ancla_desvinculada():
    """(H-003) si el hash del store en el seq anclado difiere del ancla => desvinculada.

    La cadena local queda vinculada a la referencia externa: aunque el store se trunque y se
    re-extienda (recomputando la cola), el hash en el seq anclado deja de coincidir con el ancla.
    """
    d = _tmp()
    db = os.path.join(d, "hcma.db")
    anchor = os.path.join(d, "ancla.log")
    m = HCMAMemorySQLite(db, anchor_path=anchor)
    m.write("a", 1, source="usuario", verified=True)
    m.write("b", 2, source="usuario", verified=True)
    m.close()
    m2 = HCMAMemorySQLite(db, anchor_path=anchor)
    st = m2._anchor_status()
    assert st["ancla_seq"] is not None, st
    # divergir la historia del store en el punto anclado (recompute de la cola)
    m2._drop_appendonly_triggers()  # simular atacante con escritura
    m2.conn.execute("UPDATE facts_log SET hash='deadbeef' WHERE seq=?", (st["ancla_seq"],))
    m2.conn.commit()
    r = m2.verify()
    assert r["ancla"]["desvinculada"] is True, r
    assert any(p["tipo"] == "ancla_desvinculada" for p in r["problemas"]), r
    m2.close()
    print("  ✔ verify() detecta store desvinculado del ancla (hash en seq anclado diverge)")


if __name__ == "__main__":
    test_anchor_append_only_e_integra()
    test_verify_detecta_truncado()
    test_missing_anchor_does_not_interfere()
    test_verify_detecta_ancla_manipulada()
    test_verify_detecta_ancla_desvinculada()
    print("\nTODOS LOS TESTS DE ANCLA EXTERNA (A1) PASARON")
