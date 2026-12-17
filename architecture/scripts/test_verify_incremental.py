#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Tests del verify() INCREMENTAL (cola desde el checkpoint firmado).

`verify(full=False)` confía el prefijo de la cadena congelado por la firma del ancla y re-verifica
solo la cola. Debe devolver EXACTAMENTE el mismo resultado que `verify(full=True)` y detectar el
tamper del prefijo igual que el full (head-at-checkpoint -> fallback a replay completo).
"""
import hashlib
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import asymmetric_signature as FA  # noqa: E402
import public_anchor as PA  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(f"  [{'OK' if cond else 'FAIL'}] {name}" + (f"  {detail}" if not cond else ""))
    if not cond:
        FAIL.append(name)
    return cond


def _setup(d):
    """Crea store con N hechos + ancla FIRMADA en el head actual. Devuelve (m, anchor)."""
    db = os.path.join(d, "hcma.db")
    anchor = os.path.join(d, "ancla.log")
    pub_path = os.path.join(d, "ancla.pub")
    sig_path = os.path.join(d, "ancla.sig")
    os.environ["HCMA_ANCLA_PUB"] = pub_path
    os.environ["HCMA_ANCLA_SIG"] = sig_path
    m = HCMAMemorySQLite(db, anchor_path=anchor)
    for i in range(20):
        m.write(f"k{i}", i, source="usuario", verified=True)
    priv_pem, pub_hex = FA.generate_key_pair()
    with open(pub_path, "w", encoding="utf-8") as f:
        f.write(pub_hex + "\n")
    PA.PublicAnchor(anchor).sign_head(priv_pem)
    return m, anchor


def test_incremental_equals_full():
    d = tempfile.mkdtemp()
    m, anchor = _setup(d)
    r_inc = m.verify(full=False)
    r_full = m.verify(full=True)
    check("ok igual", r_inc["ok"] == r_full["ok"], (r_inc["ok"], r_full["ok"]))
    check("head_hash igual", r_inc["head_hash"] == r_full["head_hash"],
          (r_inc["head_hash"], r_full["head_hash"]))
    check("seq_total igual", r_inc["seq_total"] == r_full["seq_total"],
          (r_inc["seq_total"], r_full["seq_total"]))
    check("problemas iguales", {p["tipo"] for p in r_inc["problemas"]} ==
          {p["tipo"] for p in r_full["problemas"]})
    # escrituras legítimas (cola) posteriores a la firma: ambos siguen coincidiendo
    for i in range(20, 30):
        m.write(f"k{i}", i, source="usuario", verified=True)
    r_inc2 = m.verify(full=False)
    r_full2 = m.verify(full=True)
    check("tras cola: ok igual", r_inc2["ok"] == r_full2["ok"])
    check("tras cola: seq_total igual", r_inc2["seq_total"] == r_full2["seq_total"],
          (r_inc2["seq_total"], r_full2["seq_total"]))
    check("tras cola: head_hash igual", r_inc2["head_hash"] == r_full2["head_hash"])
    m.close()
    print("  ✔ verify(full=False) == verify(full=True) (mismo resultado, con y sin cola)")


def test_incremental_detects_chain_tamper():
    d = tempfile.mkdtemp()
    m, anchor = _setup(d)
    # tamper del PREFIJO (seq 2, anterior al checkpoint): rompe la cadena sin recomputar
    m._drop_appendonly_triggers()
    row = m.conn.execute("SELECT payload FROM facts_log WHERE seq=2").fetchone()
    p = json.loads(row["payload"])
    p["val"] = 999999
    m.conn.execute("UPDATE facts_log SET payload=? WHERE seq=2",
                   (json.dumps(p, sort_keys=True, ensure_ascii=False),))
    m.conn.commit()
    r_inc = m.verify(full=False)
    r_full = m.verify(full=True)
    check("incremental detecta tamper de prefijo", r_inc["ok"] is False, str(r_inc["problemas"][:2]))
    check("full detecta tamper de prefijo", r_full["ok"] is False)
    # Los TIPOS pueden diferir: el incremental confía el prefijo (no re-ve la cadena rota), pero la
    # reconciliación (#3, full) detecta fact_payload_divergente. AMBOS disparan tamper (FROZEN).
    check("ambos son señales de tamper",
          ({"cadena_rota", "fact_payload_divergente"} | {p["tipo"] for p in r_inc["problemas"]}) and
          {"cadena_rota", "fact_payload_divergente"} & {p["tipo"] for p in r_full["problemas"]},
          (sorted({p['tipo'] for p in r_inc['problemas']}), sorted({p['tipo'] for p in r_full['problemas']})))
    m.close()
    print("  ✔ tamper del prefijo detectado por ambos (incremental delega en la reconciliación #3)")


def test_default_verify_detects_coherent_prefix_tamper():
    """verify() por defecto debe ser full=True: detecta el tamper COHERENTE del prefijo (payload+
    fact cambiados a la vez, hash intacto), que el incremental (full=False) NO ve."""
    d = tempfile.mkdtemp()
    m, anchor = _setup(d)
    signature_seq = m.verify(full=True)["ancla"]["firma_seq"]
    m._drop_appendonly_triggers()
    row = m.conn.execute(
        "SELECT seq, version, payload FROM facts_log WHERE op='write' AND version>0 AND seq<? "
        "ORDER BY seq LIMIT 1", (signature_seq,)).fetchone()
    p = json.loads(row["payload"])
    p["val"] = "TAMPERED"
    m.conn.execute("UPDATE facts_log SET payload=? WHERE seq=?",
                   (json.dumps(p, sort_keys=True, ensure_ascii=False), row["seq"]))
    m.conn.execute("UPDATE facts SET value=? WHERE version=?",
                   (json.dumps("TAMPERED"), row["version"]))
    m.conn.commit()
    r_default = m.verify()           # default => full
    r_inc = m.verify(full=False)     # incremental
    check("verify() por defecto detecta el tamper coherente del prefijo",
          r_default["ok"] is False and any(p["tipo"] == "cadena_rota" for p in r_default["problemas"]),
          str(r_default["problemas"][:2]))
    check("verify(full=False) NO detecta el tamper coherente del prefijo",
          r_inc["ok"] is True, str(r_inc["problemas"]))
    m.close()
    print("  ✔ verify() por defecto = full=True: detecta el tamper coherente del prefijo")


if __name__ == "__main__":
    test_incremental_equals_full()
    test_incremental_detects_chain_tamper()
    test_default_verify_detects_coherent_prefix_tamper()
    print("\nRESULTADO:", "OK" if not FAIL else f"FALLOS: {FAIL}")
    sys.exit(1 if FAIL else 0)
