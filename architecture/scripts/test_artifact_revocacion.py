#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Regresión (auditoría): borrado gobernado de artefacto + filename saneado + linaje fatal.

Hallazgos:
  1. Un artefacto borrado por gobernanza se seguía sirviendo (validate usaba current_raw, que
     ignora revocaciones; no se borraba el archivo en disco; el linaje era advisory).
  3. El filename se guardaba verbatim (CRLF -> inyección de Content-Disposition).
"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import artifact as ART  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(f"  [{'OK' if cond else 'FAIL'}] {name}" + (f"  {detail}" if not cond else ""))
    if not cond:
        FAIL.append(name)
    return cond


def main():
    tmp = tempfile.mkdtemp(prefix="art_rev_")
    ART.ARTIFACT_DIR = tmp
    m = HCMAMemorySQLite(os.path.join(tmp, "m.db"), create_schema=True)

    # 1) filename saneado: CRLF/control no llega al registro
    r = ART.register_artifact(m, "txt", 'x"\r\nSet-Cookie: pwn=1; .txt', b"datos")
    fact = m.current_raw("artefacto:" + r["content_hash"])
    import re as _re
    fn = (fact["value"] or {}).get("filename", "")
    check("filename saneado (solo [A-Za-z0-9._-])",
          bool(_re.fullmatch(r"[A-Za-z0-9._-]+", fn)), repr(fn))

    # 2) borrado gobernado -> archivo eliminado + validate falla + serve None
    h = r["content_hash"]
    fpath = os.path.join(tmp, h)
    check("archivo existe antes del borrado", os.path.exists(fpath))
    m.delete("artefacto:" + h, author="admin", reason="pii", category="pii")
    check("archivo eliminado tras borrado gobernado", not os.path.exists(fpath))
    check("validate falla tras borrado (tombstone)", ART.validate_artifact(m, h)["ok"] is False,
          ART.validate_artifact(m, h))
    check("serve_artifact None tras borrado", ART.serve_artifact(m, h) is None)

    # 3) linaje obsoleto BLOQUEA entrega (ok=False, no advisory)
    v1 = m.write("a", 1, source="usuario", verified=True)
    r2 = ART.register_artifact(m, "txt", "a.txt", b"v", node_ids=[{"clave": "a", "version": v1}])
    h2 = r2["content_hash"]
    m.write("a", 2, source="usuario", verified=True)  # nueva versión de 'a'
    val = ART.validate_artifact(m, h2)
    check("linaje obsoleto bloquea entrega (ok=False)",
          val["ok"] is False and "a" in val["lineage_stale"], val)

    m.close()
    print("\nRESULTADO:", "OK" if not FAIL else f"{len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
