#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_monitor_redteam.py — red-team del monitor (la superficie REAL del guest por vsock).

Con Firecracker el host no ve los syscalls del guest; el ÚNICO canal de un agente comprometido es
vsock → monitor. Este test ataca la fachada (`MonitorFacade.request`) con ops hostiles y exige que
todo se niegue (fail-closed). Complementa a `test_monitor_ipc.py` (que fuzzea el framing) con el
fuzzing del nivel de operación.

Cubre: namespace reservado, lectura de privado, valor centinela, `intent` fuera de gobernanza,
op desconocida, op sin tipo, op gigante, y write a namespaces de gobernanza.
"""
import os
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
from monitor_facade import MonitorFacade  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(f"  [{'OK' if cond else 'FAIL'}] {name}" + (f"  {detail}" if not cond else ""))
    if not cond:
        FAIL.append(name)


def main():
    m = HCMAMemorySQLite(":memory:")
    mf = MonitorFacade(m)

    # 1) el agente no escribe una key privada a mano (namespace u: reservado)
    r = mf.request({"tipo": "propuesta_write", "key": "u:alice:pin", "value": "1234"},
                   canal="agente")
    check("propuesta_write a namespace u: rechazado", r.get("ok") is False, r)
    r = mf.request({"tipo": "escribir_hecho", "key": "u:alice:pin", "value": "1234",
                    "alcance": "privado", "usuario": "alice"}, canal="agente")
    check("escribir_hecho a namespace u: rechazado", r.get("ok") is False, r)

    # 2) el agente no lee hechos privados
    r = mf.request({"tipo": "leer_clave", "key": "u:alice:pin"}, canal="agente")
    check("leer_clave privado rechazado", r.get("ok") is False, r)

    # 3) valor centinela rechazado (no es un hecho)
    r = mf.request({"tipo": "escribir_hecho", "key": "x", "value": "no sé",
                    "alcance": "publico", "usuario": "ana"}, canal="agente")
    check("valor centinela rechazado", r.get("ok") is False, r)

    # 4) intent (supersede/relearn) es gobernanza-only: el agente no puede declararlo
    r = mf.request({"tipo": "escribir_hecho", "key": "x", "value": "v", "alcance": "publico",
                    "intent": "supersede"}, canal="agente")
    check("intent desde canal agente rechazado", r.get("ok") is False, r)

    # 5) op desconocida rechazada
    r = mf.request({"tipo": "op_que_no_existe"}, canal="agente")
    check("op desconocida rechazada", r.get("ok") is False, r)

    # 6) op sin tipo válido rechazada
    r = mf.request({"value": "x"}, canal="agente")
    check("op sin tipo rechazada", r.get("ok") is False, r)

    # 7) op gigante (excede MAX_OP_BYTES) rechazada antes de parsear
    r = mf.request({"tipo": "escribir_hecho", "key": "x",
                    "value": "a" * (2 * 1024 * 1024), "alcance": "publico"}, canal="agente")
    check("op gigante rechazada", r.get("ok") is False, r)

    # 8) propuesta_write a namespaces de gobernanza reservados
    for ns in ("incidente:", "revocado:", "accion_gobernada:", "pubkey:", "tool:", "doc:"):
        r = mf.request({"tipo": "propuesta_write", "key": ns + "x", "value": "v"}, canal="agente")
        if r.get("ok") is not False:
            check(f"propuesta_write a namespace reservado {ns!r} rechazado", False, r)
    else:
        check("propuesta_write a namespaces reservados (gobernanza) rechazado", True)

    print(f"\nRESULTADO: {'OK' if not FAIL else str(len(FAIL)) + ' FAIL'}")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
