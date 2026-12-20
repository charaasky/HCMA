#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Tests del ancla externa FIRMADA (cierra la raíz de H1).

H1 residual: el ancla (public_anchor.PublicAnchor) es hash-chained pero UNSIGNED y la escribe el
MISMO UID que el store. Quien escribe ambos puede recomputar ambos coherentemente y dejar
`verify()` verde. La firma del head (clave offline, el monitor solo VERIFICA) cierra esto: un
checkpoint (seq, head_hash) congelado que un escritor del store+ancla no puede forjar.

Invariantes:
  1. Con clave pública configurada, la firma del head es OBLIGATORIA (fail-closed).
  2. Una firma forjada (válida JSON, firma basura) => ancla_firma_invalida.
  3. Una firma ausente => ancla_firma_ausente.
  4. Una reescritura COHERENTE de store+ancla (H1 raíz) deja la firma válida pero el store
     DESVINCULADO del checkpoint firmado => ancla_firma_desvinculada.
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


def _tmp():
    return tempfile.mkdtemp()


def _setup(d):
    """Crea store + ancla firmada (clave offline, pública en temp). Devuelve (m, anchor, pub, sig)."""
    db = os.path.join(d, "hcma.db")
    anchor = os.path.join(d, "ancla.log")
    pub_path = os.path.join(d, "ancla.pub")
    sig_path = os.path.join(d, "ancla.sig")
    os.environ["HCMA_ANCLA_PUB"] = pub_path
    os.environ["HCMA_ANCLA_SIG"] = sig_path
    m = HCMAMemorySQLite(db, anchor_path=anchor)
    m.write("a", 1, source="usuario", verified=True)
    m.write("b", 2, source="usuario", verified=True)
    priv_pem, pub_hex = FA.generate_key_pair()
    with open(pub_path, "w", encoding="utf-8") as f:
        f.write(pub_hex + "\n")
    PA.PublicAnchor(anchor).sign_head(priv_pem)
    return m, anchor, pub_path, sig_path


def _recompute_chain(m):
    """Atacante con escritura: rehace la cadena de facts_log para que sea internamente coherente."""
    rows = m.conn.execute("SELECT seq, payload FROM facts_log ORDER BY seq").fetchall()
    prev = ""
    for r in rows:
        h = hashlib.sha256((prev + "|" + r["payload"]).encode()).hexdigest()
        m.conn.execute("UPDATE facts_log SET hash=? WHERE seq=?", (h, r["seq"]))
        prev = h
    m.conn.execute("UPDATE hcma_meta SET v=? WHERE k='last_log_hash'", (prev,))
    m.conn.commit()
    return prev


def test_signed_head_green():
    d = _tmp()
    m, anchor, pub, sig = _setup(d)
    st = m._anchor_status()
    check("firma esperada y presente", st["firma_esperada"] is True and st["firma_presente"] is True)
    check("firma válida", st["firma_valida"] is True, str(st))
    check("no desvinculada", st["firma_desvinculada"] is False, str(st))
    r = m.verify()
    check("verify() ok con ancla firmada", r["ok"] is True, str(r["problemas"]))
    # una escritura legítima POSTERIOR a la firma NO invalida el checkpoint (solo avanza el store)
    m.write("c", 3, source="usuario", verified=True)
    st2 = m._anchor_status()
    check("escritura legítima no invalida la firma", st2["firma_valida"] is True, str(st2))
    m.close()
    print("  ✔ ancla firmada: verify() verde y checkpoint estable ante escrituras legítimas")


def test_forged_signature():
    d = _tmp()
    m, anchor, pub, sig = _setup(d)
    # atacante que no tiene la privada: escribe un JSON válido con una firma basura
    with open(sig, "w", encoding="utf-8") as f:
        json.dump({"seq": 2, "head_hash": m._anchor_status()["firma_head"], "firma": "00" * 64}, f)
    r = m.verify()
    check("verify() rechaza firma forjada", r["ok"] is False)
    check("ancla_firma_invalida presente",
          any(p["tipo"] == "ancla_firma_invalida" for p in r["problemas"]), str(r["problemas"]))
    m.close()
    print("  ✔ firma forjada (sin privada) => ancla_firma_invalida")


def test_missing_signature():
    d = _tmp()
    m, anchor, pub, sig = _setup(d)
    os.remove(sig)
    r = m.verify()
    check("verify() rechaza firma ausente", r["ok"] is False)
    check("ancla_firma_ausente presente",
          any(p["tipo"] == "ancla_firma_ausente" for p in r["problemas"]), str(r["problemas"]))
    m.close()
    print("  ✔ firma ausente (con clave pública configurada) => ancla_firma_ausente")


def test_recomputed_store_and_anchor_caught():
    """H1 raíz: reescritura COHERENTE de store + ancla. La firma (offline) no se puede forjar."""
    d = _tmp()
    m, anchor, pub, sig = _setup(d)
    st = m._anchor_status()
    signature_head = st["firma_head"]
    # atacante con escritura: cambia el valor del hecho 1, rehace la cadena y re-ancla TODO coherente
    m._drop_appendonly_triggers()
    row = m.conn.execute("SELECT payload FROM facts_log WHERE seq=1").fetchone()
    p = json.loads(row["payload"])
    p["val"] = 999
    m.conn.execute("UPDATE facts_log SET payload=? WHERE seq=1",
                   (json.dumps(p, sort_keys=True, ensure_ascii=False),))
    _recompute_chain(m)
    # re-ancla: borra el ancla y deja que _anchor() escriba un head NUEVO coherente con el store
    for suffix in ("", ".head"):
        try:
            os.remove(anchor + suffix)
        except FileNotFoundError:
            pass
    m._anchor()
    st2 = m._anchor_status()
    check("ancla sin firmar ahora 'integra' (re-anclada coherentemente)", st2["integra"] is True)
    check("firma sigue siendo VÁLIDA (es real, pero sobre el head viejo)",
          st2["firma_valida"] is True, str(st2))
    check("store DESVINCULADO del checkpoint firmado",
          st2["firma_desvinculada"] is True, str(st2))
    check("head firmado difiere del head recomputado",
          st2["firma_head"] == signature_head and st2["firma_head"] != st2["store_head_at_anchor"],
          f"firma_head={st2['firma_head']} store_head_at_anchor={st2['store_head_at_anchor']}")
    r = m.verify()
    check("verify() rechaza la reescritura coherente", r["ok"] is False)
    check("ancla_firma_desvinculada presente",
          any(p["tipo"] == "ancla_firma_desvinculada" for p in r["problemas"]), str(r["problemas"]))
    m.close()
    print("  ✔ reescritura coherente store+ancla => ancla_firma_desvinculada (la firma la cierra)")


def test_unsigned_anchor_still_backward_compatible():
    """Sin clave pública configurada, el ancla sin firmar sigue funcionando (sin regresión)."""
    d = _tmp()
    # sin HCMA_ANCLA_PUB: signed_head() devuelve esperado=False, verify() no exige firma
    os.environ.pop("HCMA_ANCLA_PUB", None)
    os.environ.pop("HCMA_ANCLA_SIG", None)
    db = os.path.join(d, "hcma.db")
    anchor = os.path.join(d, "ancla.log")
    m = HCMAMemorySQLite(db, anchor_path=anchor)
    m.write("x", 1, source="usuario", verified=True)
    r = m.verify()
    check("sin clave pública verify() no exige firma", r["ok"] is True, str(r["problemas"]))
    check("firma_esperada False", m._anchor_status()["firma_esperada"] is False)
    m.close()
    print("  ✔ ancla sin firmar (sin clave pública) sigue siendo compatible")


def test_independent_auditor_catches_forgery():
    """El auditor INDEPENDIENTE (hcma_audit.py, sin sqlite_memory) también exige la firma."""
    import hcma_audit as H
    d = _tmp()
    m, anchor, pub, sig = _setup(d)
    db = m.path
    m.close()
    r = H.audit(db, anchor_path=anchor)
    check("auditor OK con ancla firmada", r["ok"] is True, str(r["problemas"]))
    with open(sig, "w", encoding="utf-8") as f:
        json.dump({"seq": 2, "head_hash": "x", "firma": "00" * 64}, f)
    r2 = H.audit(db, anchor_path=anchor)
    check("auditor detecta firma forjada",
          any(p["tipo"] == "ancla_firma_invalida" for p in r2["problemas"]), str(r2["problemas"]))
    print("  ✔ auditor independiente (hcma_audit) exige la firma del ancla")


def test_legacy_sig_without_scheme_still_valid():
    """Retrocompatibilidad (issue #253): un ancla.sig JSON SIN campo 'scheme' verifica bajo el
    esquema activo (no se exige el metadato nuevo)."""
    d = _tmp()
    m, anchor, pub, sig = _setup(d)
    with open(sig, "r", encoding="utf-8") as f:
        d0 = json.load(f)
    d0.pop("scheme", None)
    with open(sig, "w", encoding="utf-8") as f:
        json.dump(d0, f, sort_keys=True)
    st = m._anchor_status()
    check("legacy sin scheme sigue válido", st["firma_valida"] is True, str(st))
    m.close()
    print("  ✔ ancla.sig legacy (sin scheme) verifica bajo el esquema activo")


def test_scheme_mismatch_rejected():
    """Anti-downgrade (issue #253): un ancla.sig que declara otro scheme (o null/"") se rechaza."""
    d = _tmp()
    m, anchor, pub, sig = _setup(d)
    for bad in ("ed25519", None, ""):
        with open(sig, "r", encoding="utf-8") as f:
            d0 = json.load(f)
        d0["scheme"] = bad
        with open(sig, "w", encoding="utf-8") as f:
            json.dump(d0, f, sort_keys=True)
        st = m._anchor_status()
        check(f"scheme {bad!r} => firma inválida", st["firma_valida"] is False, str(st))
    r = m.verify()
    check("verify() rechaza scheme mismatch",
          any(p["tipo"] == "ancla_firma_invalida" for p in r["problemas"]), str(r["problemas"]))
    m.close()
    print("  ✔ ancla.sig con scheme distinto/null/'' => ancla_firma_invalida (anti-downgrade)")


if __name__ == "__main__":
    test_signed_head_green()
    test_forged_signature()
    test_missing_signature()
    test_recomputed_store_and_anchor_caught()
    test_unsigned_anchor_still_backward_compatible()
    test_independent_auditor_catches_forgery()
    test_legacy_sig_without_scheme_still_valid()
    test_scheme_mismatch_rejected()
    print("\nRESULTADO:", "OK" if not FAIL else f"FALLOS: {FAIL}")
    sys.exit(1 if FAIL else 0)
