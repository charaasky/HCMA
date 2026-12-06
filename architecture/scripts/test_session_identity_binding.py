#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Regresión #113 — el actor (usuario/autor) NO sale del peer de transporte.

El `session_id` del monitor es la identidad del PEER (boot-id + contador, o el fijo 'humano' en
la gobernanza), NO el usuario autenticado. Antes, `_op_write_fact` y las ops de gobernanza hacían
`op.get("usuario"/"autor") or session_id or ...`, atribuyendo un hecho/acción al peer cuando el
dashboard omitía el actor. Ahora el actor es el usuario autenticado (lo fija el dashboard) o un
marcador explícito ('~anon' para hechos, 'humano' para acciones), nunca el session_id.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import monitor_facade as MF  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(f"  [{'OK' if cond else 'FAIL'}] {name}" + (f"  {detail}" if not cond else ""))
    if not cond:
        FAIL.append(name)
    return cond


def main():
    m = HCMAMemorySQLite(":memory:")
    f = MF.MonitorFacade(m)

    # 1) escribir_hecho SIN usuario y CON session_id de peer -> meta.usuario = '~anon' (no el peer)
    r = f.request({"tipo": "escribir_hecho", "key": "color_perro", "value": "gris",
                   "alcance": "publico"}, session_id="boot:abc:1")
    fact = m.current_raw("color_perro")
    ok = (r.get("ok") and fact is not None
          and (fact["meta"] or {}).get("usuario") == "~anon")
    check("hecho sin usuario NO se atribuye al peer (meta.usuario='~anon')", ok,
          f"r={r} meta={fact and fact['meta']}")

    # 2) escribir_hecho CON usuario autenticado -> meta.usuario = ese usuario (no el peer)
    r2 = f.request({"tipo": "escribir_hecho", "key": "color_gato", "value": "negro",
                    "usuario": "alice", "alcance": "publico"}, session_id="boot:abc:2")
    f2 = m.current_raw("color_gato")
    ok2 = (r2.get("ok") and f2 is not None
           and (f2["meta"] or {}).get("usuario") == "alice")
    check("hecho con usuario autenticado respeta ese usuario", ok2,
          f"r={r2} meta={f2 and f2['meta']}")

    # 3) op de gobernanza SIN autor y CON session_id de peer -> autor = 'humano' (no el peer)
    r3 = f.request({"tipo": "proponer_revocacion_hecho", "key": "color_perro",
                    "motivo": "test de identidad"}, session_id="boot:abc:3")
    pend = m.current_raw("revocacion_pendiente:color_perro")
    prop = (pend["value"] if pend else {})
    ok3 = (r3.get("ok") and pend is not None
           and prop.get("propuesta_por") == "humano")
    check("proponer_revocacion sin autor NO se atribuye al peer (autor='humano')", ok3,
          f"r={r3} propuesta_por={prop.get('propuesta_por')}")

    m.close()
    print("\nRESULTADO:", "OK" if not FAIL else f"{len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
