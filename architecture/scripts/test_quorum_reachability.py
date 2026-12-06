#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Regresión (auditoría, hallazgo #2): el quórum debe ser ALCANZABLE, nunca imborrable.

Dos bugs:
  (a) `set_revocation_quorum`/`propose_quorum_change` aceptaban un quórum mayor que el número de
      validadores registrados (inalcanzable).
  (b) con `n_validadores == quórum`, una propuesta hecha por un validador no podía alcanzar quórum
      (el proponente no puede votar su propia propuesta) y `eliminar_hecho` directo se rechazaba,
      dejando el hecho imborrable.
"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import multisignatures as FM  # noqa: E402
from monitor_facade import MonitorFacade  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(f"  [{'OK' if cond else 'FAIL'}] {name}" + (f"  {detail}" if not cond else ""))
    if not cond:
        FAIL.append(name)
    return cond


def _tmp():
    return os.path.join(tempfile.mkdtemp(), "hcma.db")


def _register(m, user):
    priv, pub = FM.generate_key_pair()
    m.register_pubkey(user, pub, author="admin")
    return priv


def main():
    # (a) quorum > n_validadores rechazado en bootstrap y en cambio
    m = HCMAMemorySQLite(_tmp())
    _register(m, "alice")
    _register(m, "bob")
    try:
        m.set_revocation_quorum(3, author="admin")
        check("bootstrap quorum 3 con 2 validadores rechazado", False)
    except ValueError as e:
        check("bootstrap quorum 3 con 2 validadores rechazado", "exceeds" in str(e), str(e))

    m.set_revocation_quorum(2, author="admin")
    try:
        m.propose_quorum_change(3, author="admin")
        check("cambio a quorum 3 con 2 validadores rechazado", False)
    except ValueError as e:
        check("cambio a quorum 3 con 2 validadores rechazado", "exceeds" in str(e), str(e))
    m.close()

    # (b) n_val == quorum => eliminar_hecho directo es el fallback (no imborrable)
    m2 = HCMAMemorySQLite(_tmp())
    f = MonitorFacade(m2)
    _register(m2, "alice")
    _register(m2, "bob")
    m2.set_revocation_quorum(2, author="admin")
    m2.write("dato", "v", source="usuario", verified=True)
    r = f.request({"tipo": "eliminar_hecho", "key": "dato", "autor": "admin", "motivo": "m"})
    check("n_val==quorum: eliminar_hecho directo permitido (no imborrable)",
          r.get("ok") is True and r.get("ejecutada") is True, r)
    m2.close()

    # n_val > quorum sigue exigiendo quórum (no se degrada a borrado directo)
    m3 = HCMAMemorySQLite(_tmp())
    f3 = MonitorFacade(m3)
    _register(m3, "alice")
    _register(m3, "bob")
    _register(m3, "carol")
    m3.set_revocation_quorum(2, author="admin")
    m3.write("dato2", "v", source="usuario", verified=True)
    r3 = f3.request({"tipo": "eliminar_hecho", "key": "dato2", "autor": "admin", "motivo": "m"})
    check("n_val>quorum: eliminar_hecho directo rechazado (exige quórum)",
          r3.get("ok") is False, r3)
    m3.close()

    print("\nRESULTADO:", "OK" if not FAIL else f"{len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
