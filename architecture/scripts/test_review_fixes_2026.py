#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_review_fixes_2026.py — regresiones de la revisión adversarial 2026-12-10.

Cubre 4 bugs reportados por revisión externa y corregidos (cada check FALLA contra el código
anterior):

  1) `public_anchor.PublicAnchor.anchor()`: el `.head` se escribía FUERA del `flock` y sin
     atomicidad (tmp + os.replace) → carrera entre escritores rompía la cadena / dejaba un `.head`
     desfasado.
  2) `signer_uid._es_signer()`: usaba `getpass.getuser()` (lee USER/LOGNAME, spoofeables) → ahora
     deriva el nombre del UID real (`pwd`).
  3) `sqlite_memory.mark_stale_source()`: marcaba `stale=1` sin `authority=0` → `IntegrityError`
     si una fila coincidente era canónica (authority=1).
  4) `sqlite_memory.purge_user()`: re-tombstoneaba tombstones privados (tombstone anidado
     `u:<dueño>:revocado:revocado:...`).

Exit 0 = OK, 1 = FAIL.
"""
import os
import sys
import tempfile

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import public_anchor as PA  # noqa: E402
import signer_uid as FU  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def test_public_anchor_head_atomico():
    # Concurrencia: N hilos anclando a la vez; la cadena debe quedar íntegra y sin `.tmp` residual.
    import threading
    d = tempfile.mkdtemp(prefix="hcma_anchor_")
    a = PA.PublicAnchor(os.path.join(d, "ancla.log"))
    n = 60
    errs = []

    def _anchor(i):
        try:
            a.anchor(i, "h%d" % i)
        except Exception as e:  # noqa: BLE001
            errs.append(e)

    hilos = [threading.Thread(target=_anchor, args=(i,)) for i in range(n)]
    for h in hilos:
        h.start()
    for h in hilos:
        h.join()
    check("anchor concurrente sin excepción", not errs, errs[:3])
    entradas, integra = a.read()
    check("cadena íntegra tras anclado concurrente", integra, "entradas=%d" % len(entradas))
    check("todas las entradas ancladas", len(entradas) == n, len(entradas))
    check("sin .tmp residual", not os.path.exists(a.head_path + ".tmp"))


def test_signer_uid_ignora_env():
    # Forjar USER/LOGNAME no debe convertir a este proceso en 'firmante': _es_signer usa el UID real.
    import pwd
    real = pwd.getpwuid(os.getuid()).pw_name
    old = {k: os.environ.get(k) for k in ("USER", "LOGNAME", "LNAME", "USERNAME")}
    try:
        os.environ["USER"] = FU.SIGNER_USER
        os.environ["LOGNAME"] = FU.SIGNER_USER
        os.environ["LNAME"] = FU.SIGNER_USER
        os.environ["USERNAME"] = FU.SIGNER_USER
        esperado = real == os.environ.get("HCMA_SIGNER_USER", FU.SIGNER_USER)
        check("_es_signer usa el UID real (pwd), no USER/LOGNAME",
              FU._es_signer() is esperado,
              "real=%s _es_signer=%s" % (real, FU._es_signer()))
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def test_mark_stale_source_canonical():
    m = HCMAMemorySQLite(":memory:")
    m.write("k1", "v1", source="usuario", verified=True)  # authority=1, fuente='usuario'
    n = m.mark_stale_source("usuario", exact=True)
    check("mark_stale_source sobre canónico no levanta IntegrityError", n == 1, n)
    check("canónico quedó stale", m.current("k1") is None)


def test_purge_user_no_nested_tombstone():
    m = HCMAMemorySQLite(":memory:")
    m.write("u:carol:privado:pin", "1234", source="usuario", verified=True)
    m.write("u:carol:privado:viejo", "viejo", source="usuario", verified=True)
    m.delete("u:carol:privado:viejo", author="carol", reason="off")  # crea u:carol:revocado:privado:viejo
    check("tombstone privado existe", m.current("u:carol:revocado:privado:viejo") is not None)
    borradas = m.purge_user("carol")
    check("purge borra el hecho privado activo", "u:carol:privado:pin" in borradas, borradas)
    check("purge NO crea tombstone anidado",
          m.current("u:carol:revocado:revocado:privado:viejo") is None)
    check("purge no re-tombstonea el tombstone existente",
          "u:carol:revocado:privado:viejo" not in borradas, borradas)
    check("tombstone original sigue vigente",
          m.current("u:carol:revocado:privado:viejo") is not None)


if __name__ == "__main__":
    test_public_anchor_head_atomico()
    test_signer_uid_ignora_env()
    test_mark_stale_source_canonical()
    test_purge_user_no_nested_tombstone()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
