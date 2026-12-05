#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_artifact.py — contrato de artefactos: content-addressed + gobernado + tamper-evident.

Verifica:
  - register_artifact escribe el archivo (content-addressed) y el registro `artefacto:<sha256>`.
  - serve_artifact devuelve bytes + filename + mime.
  - tamper del archivo -> serve_artifact None (no se sirve contenido alterado).
  - borrar el registro -> validate falla.
  - lineage: si un node_id deja de ser la versión vigente -> lineage_stale.
  - kind inválido -> rechazo.
"""
import os
import sys
import tempfile

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import artifact as ART  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def main():
    tmpdir = tempfile.mkdtemp(prefix="art_")
    ART.ARTIFACT_DIR = tmpdir
    db = os.path.join(tmpdir, "m.db")
    m = HCMAMemorySQLite(db, create_schema=True)

    # ── registro + serve ──
    pdf = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"
    r = ART.register_artifact(m, "pdf", "memoria.pdf", pdf, deliverable_ref="entregable:lamp1")
    check("register ok", r.get("ok") is True, r)
    h = r["content_hash"]
    check("archivo content-addressed existe", os.path.exists(os.path.join(tmpdir, h)))
    fact = m.current_raw("artefacto:" + h)
    check("registro gobernado existe", fact is not None and fact["value"]["kind"] == "pdf")

    srv = ART.serve_artifact(m, h)
    check("serve devuelve bytes + filename + mime",
          srv is not None and srv["data"] == pdf and srv["filename"] == "memoria.pdf"
          and srv["mime"] == "application/pdf", srv)

    # ── tamper-evidence ──
    with open(os.path.join(tmpdir, h), "wb") as f:
        f.write(b"%PDF-1.4 corrupted")
    check("tamper del archivo -> serve None", ART.serve_artifact(m, h) is None)

    # restaurar + borrar el registro
    with open(os.path.join(tmpdir, h), "wb") as f:
        f.write(pdf)
    m.conn.execute("DELETE FROM facts WHERE key=?", ("artefacto:" + h,))
    m.conn.commit()
    check("sin registro -> validate falla", ART.validate_artifact(m, h)["ok"] is False)

    # ── lineage ──
    v1 = m.write("a", 1, source="usuario", verified=True)
    r2 = ART.register_artifact(m, "txt", "a.txt", b"el valor de a",
                               node_ids=[{"clave": "a", "version": v1}])
    h2 = r2["content_hash"]
    check("lineage ok con node_id vigente", ART.validate_artifact(m, h2)["lineage_stale"] == [])
    m.write("a", 2, source="usuario", verified=True)  # nueva versión de 'a'
    val = ART.validate_artifact(m, h2)
    check("lineage stale detectado tras cambio de 'a'", "a" in val["lineage_stale"], val["lineage_stale"])

    # ── kind inválido ──
    bad = ART.register_artifact(m, "exe", "x.exe", b"evil")
    check("kind inválido rechazado", bad.get("ok") is False, bad)

    # ── list ──
    lst = ART.list_artifacts(m)
    check("list_artifacts incluye los válidos", any(x["content_hash"] == h2 for x in lst), lst)

    m.close()
    print("\nRESULT: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
