#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Regresión (derecho al olvido): la sobreescritura de blobs corre antes del unlink.

Verifica:
  - _overwrite_file reescribe los bytes (pasadas 0x00/0xff/aleatoria), el contenido original no queda.
  - remove_artifact_file desvincula el blob y es idempotente (archivo ya inexistente -> True).
  - remove_artifact_file rechaza hashes inválidos sin tocar el filesystem.
  - el `delete` gobernado de un `artefacto:*` dispara la sobreescritura end-to-end.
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
    tmp = tempfile.mkdtemp(prefix="art_shred_")
    ART.ARTIFACT_DIR = tmp
    m = HCMAMemorySQLite(os.path.join(tmp, "m.db"), create_schema=True)

    # 1) _overwrite_file reescribe el contenido (chunk chico para ejercitar el loop de escritura)
    r = ART.register_artifact(m, "txt", "secreto.txt", b"CONFIDENCIAL-ORIGINAL" * 1024)
    h = r["content_hash"]
    fpath = os.path.join(tmp, h)
    with open(fpath, "rb") as f:
        original = f.read()
    check("archivo existe con contenido original", original.startswith(b"CONFIDENCIAL"))
    ok = ART._overwrite_file(fpath, chunk=8)
    check("_overwrite_file devuelve True", ok is True)
    with open(fpath, "rb") as f:
        overwritten = f.read()
    check("bytes originales ya no están", b"CONFIDENCIAL" not in overwritten, overwritten[:32])

    # 2) remove_artifact_file desvincula
    check("remove_artifact_file devuelve True", ART.remove_artifact_file(h) is True)
    check("archivo desvinculado", not os.path.exists(fpath))

    # 3) idempotente: archivo ya inexistente -> True
    check("remove_artifact_file idempotente (inexistente -> True)",
          ART.remove_artifact_file(h) is True)

    # 4) hash inválido no toca el filesystem
    check("hash inválido (no-hex) -> False", ART.remove_artifact_file("z" * 64) is False)
    check("hash no-string -> False", ART.remove_artifact_file(None) is False)

    # 5) borrado gobernado dispara la sobreescritura end-to-end
    r2 = ART.register_artifact(m, "txt", "pii.txt", b"DATO-PII" * 4096)
    h2 = r2["content_hash"]
    fpath2 = os.path.join(tmp, h2)
    check("segundo artefacto existe", os.path.exists(fpath2))
    m.delete("artefacto:" + h2, author="admin", reason="pii", category="pii")
    check("delete gobernado desvincula el blob", not os.path.exists(fpath2))
    check("validate falla tras delete (tombstone)",
          ART.validate_artifact(m, h2)["ok"] is False)

    # 6) _overwrite_file NO sigue symlinks (no tritura un archivo ajeno vía enlace)
    victim = os.path.join(tmp, "victima.txt")
    with open(victim, "wb") as f:
        f.write(b"VICTIMA-NO-TOCAR" * 10)
    sym = os.path.join(tmp, "a" * 64)
    os.symlink(victim, sym)
    ART._overwrite_file(sym)  # debe fallar (O_NOFOLLOW) y NO tocar el objetivo
    with open(victim, "rb") as f:
        tras = f.read()
    check("_overwrite_file NO tritura el objetivo de un symlink",
          tras.startswith(b"VICTIMA-NO-TOCAR"), tras[:32])
    # remove_artifact_file sobre un symlink desvincula el ENLACE, no el objetivo
    check("remove_artifact_file borra el enlace, no el objetivo",
          ART.remove_artifact_file("a" * 64) is True and os.path.exists(victim))
    os.remove(victim)

    m.close()
    print("\nRESULTADO:", "OK" if not FAIL else f"{len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
