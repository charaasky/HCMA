#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_verify_guarantee.py — verify() distingue consistencia interna de tamper-evidence.

Auditoría: verify() devolvía ok=True tanto sin ancla como con ancla firmada, presentando
implícitamente la cadena como tamper-evident cuando en realidad una reescritura coherente
(facts + write-event) con recomputo pasaba SIN ancla. Ahora devuelve `garantia`
(consistencia_interna | ancla_sin_firma | ancla_firmada) y `tamper_evident` (bool), y el auditor
independiente (`hcma_audit.py`) reporta lo mismo. La frontera real contra la reescritura es el
ancla EXTERNA (firmada = clave offline), no el replay interno de la cadena.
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
import hcma_audit as H  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(f"  [{'OK' if cond else 'FAIL'}] {name}" + (f"  {detail}" if not cond else ""))
    if not cond:
        FAIL.append(name)
    return cond


def _tmp():
    return tempfile.mkdtemp()


def _recompute_chain(m):
    rows = m.conn.execute("SELECT seq, payload FROM facts_log ORDER BY seq").fetchall()
    prev = ""
    for r in rows:
        h = hashlib.sha256((prev + "|" + r["payload"]).encode()).hexdigest()
        m.conn.execute("UPDATE facts_log SET hash=? WHERE seq=?", (h, r["seq"]))
        prev = h
    m.conn.execute("UPDATE hcma_meta SET v=? WHERE k='last_log_hash'", (prev,))
    m.conn.commit()
    return prev


def _coherent_rewrite_value(m, version, new_value):
    """Atacante con escritura: cambia el valor de un hecho de forma COHERENTE (facts + write-event)
    y rehace la cadena. Sin ancla externa, verify() NO lo detecta (sigue ok=True)."""
    # 1) write-event de ese version
    row = m.conn.execute("SELECT payload FROM facts_log WHERE op='write' AND version=?",
                         (version,)).fetchone()
    p = json.loads(row["payload"])
    p["val"] = new_value
    m.conn.execute("UPDATE facts_log SET payload=? WHERE op='write' AND version=?",
                   (json.dumps(p, sort_keys=True, ensure_ascii=False), version))
    # 2) la fila facts (mismo valor, misma codificación canónica)
    m.conn.execute("UPDATE facts SET value=? WHERE version=?",
                   (json.dumps(new_value, sort_keys=True, ensure_ascii=False, allow_nan=False), version))
    # 3) recomputar la cadena
    _recompute_chain(m)


def test_without_anchor():
    d = _tmp()
    m = HCMAMemorySQLite(os.path.join(d, "hcma.db"))  # sin ancla
    v = m.write("color", "gris", source="usuario", verified=True)
    r = m.verify()
    check("sin ancla: ok=True", r["ok"] is True, str(r["problemas"]))
    check("sin ancla: garantia=consistencia_interna", r["garantia"] == "consistencia_interna", r["garantia"])
    check("sin ancla: tamper_evident=False", r["tamper_evident"] is False)
    # atacante con escritura: reescribe el valor de forma coherente y rehace la cadena => pasa igual
    m._drop_appendonly_triggers()
    _coherent_rewrite_value(m, v, "verde")
    r2 = m.verify()
    check("reescritura coherente sin ancla: pasa (ok=True)", r2["ok"] is True, str(r2["problemas"]))
    check("reescritura coherente sin ancla: sigue tamper_evident=False", r2["tamper_evident"] is False)
    m.close()
    print("  ✔ sin ancla: consistencia_interna (reescritura coherente indetectable, no tamper-evident)")


def test_anchor_without_signature():
    d = _tmp()
    os.environ.pop("HCMA_ANCLA_PUB", None)
    os.environ.pop("HCMA_ANCLA_SIG", None)
    m = HCMAMemorySQLite(os.path.join(d, "hcma.db"), anchor_path=os.path.join(d, "ancla.log"))
    m.write("x", 1, source="usuario", verified=True)
    r = m.verify()
    check("ancla sin firma: ok=True", r["ok"] is True, str(r["problemas"]))
    check("ancla sin firma: garantia=ancla_sin_firma", r["garantia"] == "ancla_sin_firma", r["garantia"])
    check("ancla sin firma: tamper_evident=True (referencia externa)", r["tamper_evident"] is True)
    m.close()
    print("  ✔ ancla sin firma: garantia=ancla_sin_firma, tamper_evident=True")


def test_signed_anchor():
    d = _tmp()
    db = os.path.join(d, "hcma.db")
    anchor = os.path.join(d, "ancla.log")
    pub_path = os.path.join(d, "ancla.pub")
    sig_path = os.path.join(d, "ancla.sig")
    os.environ["HCMA_ANCLA_PUB"] = pub_path
    os.environ["HCMA_ANCLA_SIG"] = sig_path
    m = HCMAMemorySQLite(db, anchor_path=anchor)
    m.write("a", 1, source="usuario", verified=True)
    priv, pub = FA.generate_key_pair()
    with open(pub_path, "w", encoding="utf-8") as f:
        f.write(pub + "\n")
    PA.PublicAnchor(anchor).sign_head(priv)
    r = m.verify()
    check("ancla firmada: ok=True", r["ok"] is True, str(r["problemas"]))
    check("ancla firmada: garantia=ancla_firmada", r["garantia"] == "ancla_firmada", r["garantia"])
    check("ancla firmada: tamper_evident=True", r["tamper_evident"] is True)
    m.close()
    print("  ✔ ancla firmada: garantia=ancla_firmada, tamper_evident=True")


def test_signed_anchor_with_unsigned_tail():
    """La firma es un checkpoint PERIÓDICO: cubre SOLO hasta firma_seq. Si hay hechos escritos
    DESPUÉS de firmar (cola sin firmar), 'ancla_firmada' se degrada a 'ancla_sin_firma': la cola
    NO está protegida por la firma (un escritor store+ancla la puede reescribir y recomputar)."""
    d = _tmp()
    db = os.path.join(d, "hcma.db")
    anchor = os.path.join(d, "ancla.log")
    pub_path = os.path.join(d, "ancla.pub")
    sig_path = os.path.join(d, "ancla.sig")
    os.environ["HCMA_ANCLA_PUB"] = pub_path
    os.environ["HCMA_ANCLA_SIG"] = sig_path
    m = HCMAMemorySQLite(db, anchor_path=anchor)
    m.write("a", 1, source="usuario", verified=True)
    priv, pub = FA.generate_key_pair()
    with open(pub_path, "w", encoding="utf-8") as f:
        f.write(pub + "\n")
    PA.PublicAnchor(anchor).sign_head(priv)  # firma en el head actual (seq de 'a')
    m.write("b", 2, source="usuario", verified=True)  # cola SIN firmar
    r = m.verify()
    check("cola sin firmar: ok=True (cola legítima, no es tamper)", r["ok"] is True, str(r["problemas"]))
    check("cola sin firmar: garantia degrada a ancla_sin_firma", r["garantia"] == "ancla_sin_firma", r["garantia"])
    check("cola sin firmar: firma_seq < seq_total", r["firma_seq"] is not None and r["firma_seq"] < r["seq_total"], (r["firma_seq"], r["seq_total"]))
    check("cola sin firmar: cola_sin_firmar=True", r["cola_sin_firmar"] is True)
    m.close()
    print("  ✔ ancla firmada con cola sin firmar degrada a ancla_sin_firma (cobertura honesta)")


def test_rewrite_with_anchor_detected():
    d = _tmp()
    db = os.path.join(d, "hcma.db")
    anchor = os.path.join(d, "ancla.log")
    pub_path = os.path.join(d, "ancla.pub")
    sig_path = os.path.join(d, "ancla.sig")
    os.environ["HCMA_ANCLA_PUB"] = pub_path
    os.environ["HCMA_ANCLA_SIG"] = sig_path
    m = HCMAMemorySQLite(db, anchor_path=anchor)
    v = m.write("a", 1, source="usuario", verified=True)
    priv, pub = FA.generate_key_pair()
    with open(pub_path, "w", encoding="utf-8") as f:
        f.write(pub + "\n")
    PA.PublicAnchor(anchor).sign_head(priv)
    # reescritura coherente + re-anclado: la firma (offline) no se puede forjar => desvinculada
    m._drop_appendonly_triggers()
    _coherent_rewrite_value(m, v, 999)
    for suffix in ("", ".head"):
        try:
            os.remove(anchor + suffix)
        except FileNotFoundError:
            pass
    m._anchor()
    r = m.verify()
    check("reescritura coherente con ancla firmada: ok=False", r["ok"] is False)
    check("reescritura coherente con ancla firmada: ancla_firma_desvinculada",
          any(p["tipo"] == "ancla_firma_desvinculada" for p in r["problemas"]), str(r["problemas"]))
    # el checkpoint firmado quedó desvinculado => la garantía 'firmada' se degrada; el ancla sin
    # firmar (re-anclada coherentemente por el atacante) sigue ahí => ancla_sin_firma / tamper_evident.
    check("reescritura coherente: garantia degrada a ancla_sin_firma",
          r["garantia"] == "ancla_sin_firma", r["garantia"])
    check("reescritura coherente: tamper_evident=True (hay ancla externa, pero ok=False)",
          r["tamper_evident"] is True)
    m.close()
    print("  ✔ con ancla firmada la reescritura coherente se detecta (ok=False, firma desvinculada)")


def test_auditor_misma_garantia():
    d = _tmp()
    m = HCMAMemorySQLite(os.path.join(d, "hcma.db"))  # sin ancla
    m.write("x", 1, source="usuario", verified=True)
    db = m.path
    m.close()
    r = H.audit(db, anchor_path=None)
    check("auditor sin ancla: garantia=consistencia_interna", r["garantia"] == "consistencia_interna", r["garantia"])
    check("auditor sin ancla: tamper_evident=False", r["tamper_evident"] is False)
    print("  ✔ auditor independiente devuelve la misma garantia/tamper_evident")


if __name__ == "__main__":
    test_without_anchor()
    test_anchor_without_signature()
    test_signed_anchor()
    test_signed_anchor_with_unsigned_tail()
    test_rewrite_with_anchor_detected()
    test_auditor_misma_garantia()
    print("\nRESULTADO:", "OK" if not FAIL else f"FALLOS: {FAIL}")
    sys.exit(1 if FAIL else 0)
