#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Test de borrado de skill (gobernado, versionado, oculto tras aceptación)."""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
sys.path.insert(0, HERE)
sys.path.insert(0, SCRIPTS)

from memoria_sqlite import HCMAMemoriaSQLite  # noqa: E402
import monitor_fachada as MF  # noqa: E402
import skills  # noqa: E402


def _tmp():
    fd, p = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    return p


def main():
    db = _tmp()
    m = HCMAMemoriaSQLite(db, crear_esquema=True)
    fachada = MF.MonitorFachada(m)
    ok = True

    def check(nombre, cond, detalle=""):
        nonlocal ok
        ok &= cond
        print(f"  [{'OK' if cond else 'FALLA'}] {nombre}" + (f"  ({detalle})" if detalle else ""))

    m.write("skill:hola_mundo_c", {"descripcion": "hola mundo en C", "inputs": [], "formulas": []},
            unit="", fuente="modelo", verified=False, meta={"tipo": "skill"})

    ids = [s["id"] for s in skills.list_skills(m)]
    check("skill listada antes del borrado", "hola_mundo_c" in ids, f"ids={ids}")

    r = fachada.pedir({"tipo": "eliminar_hecho", "key": "skill:hola_mundo_c",
                       "autor": "admin", "motivo": "skill trivial", "categoria": "error"})
    check("eliminar_hecho ejecuta directo", r.get("ok") and r.get("ejecutada") is True, f"r={r}")
    check("tombstone denylist vigente", m.esta_revocada("skill:hola_mundo_c") is True)
    ids2 = [s["id"] for s in skills.list_skills(m)]
    check("skill OCULTA tras el borrado", "hola_mundo_c" not in ids2, f"ids2={ids2}")
    try:
        m.write("skill:hola_mundo_c", {"descripcion": "hola mundo en C", "inputs": [], "formulas": []},
                unit="", fuente="modelo", verified=False, meta={"tipo": "skill"})
        check("re-escritura de skill borrada se rechaza", False)
    except ValueError as e:
        check("re-escritura de skill borrada se rechaza", "revocado" in str(e), f"e={e}")

    m.close()
    os.remove(db)
    print("\nRESULTADO:", "✔ borrado de skill (versionado + oculto) OK" if ok else "✘ hay fallas")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
