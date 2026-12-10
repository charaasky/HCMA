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
import monitor_facade as MF  # noqa: E402  (para _OPERATION_HANDLERS, conformidad)
import monitor_channels as MC  # noqa: E402  (allowlist por canal)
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

    # 8b) (auditoría externa) el guard NO se evade con mayúsculas ni variantes Unicode: se aplica
    #     NFKC+casefold antes del startswith, así `Chunk:x` / `U:alice:x` / `Ｃｈｕｎｋ:x` se rechazan.
    for k in ("Chunk:x", "U:alice:x", "Revocado:x", "Alias:x", "Pubkey:x",
              "Incidente:x", "Forecast:x", "Ｃｈｕｎｋ:x"):
        r = mf.request({"tipo": "propuesta_write", "key": k, "value": "v"}, canal="agente")
        check(f"propuesta_write a reservado (mayúsculas/unicode) {k!r} rechazado",
              r.get("ok") is False, r)

    # 9) allowlist por canal en la FACHADA (defensa en profundidad): ops de GOBERNANZA denegadas
    #    desde canales no-gobernanza aunque un transporte futuro olvide filtrar.
    for gov_op in ("eliminar_hecho", "proponer_revocacion_hecho",
                   "set_quorum_revocacion_hecho", "registrar_pubkey_hecho"):
        for bad_canal in ("agente", "vsock"):
            r = mf.request({"tipo": gov_op, "key": "x", "motivo": "m", "quorum": 2,
                            "usuario": "v", "pubkey_hex": "00"}, canal=bad_canal)
            check(f"op de gobernanza {gov_op!r} denegada en canal {bad_canal!r}",
                  r.get("ok") is False and r.get("denegado") is True, r)

    # 10) ops de WATCHER denegadas desde canales de agente (el agente no inyecta detección)
    for wat_op in ("procesar_log_audit", "procesar_log_px"):
        for bad_canal in ("agente", "vsock"):
            r = mf.request({"tipo": wat_op, "lineas": []}, canal=bad_canal)
            check(f"op de watcher {wat_op!r} denegada en canal {bad_canal!r}",
                  r.get("ok") is False and r.get("denegado") is True, r)

    # 11) la MISMA op de gobernanza tiene éxito desde el canal gobernanza
    r = mf.request({"tipo": "listar_acciones_gobernadas"}, canal="gobernanza")
    check("op de gobernanza (listar_acciones_gobernadas) OK en canal gobernanza",
          r.get("ok") is True, r)
    r = mf.request({"tipo": "listar_pubkeys_hecho"}, canal="gobernanza")
    check("op de gobernanza (listar_pubkeys_hecho) OK en canal gobernanza",
          r.get("ok") is True, r)

    # 12) la MISMA op de watcher tiene éxito desde el canal watcher (con atribución agent_id)
    r = mf.request({"tipo": "procesar_log_audit", "agent_id": "vsock", "lineas": []}, canal="watcher")
    check("op de watcher (procesar_log_audit) OK en canal watcher", r.get("ok") is True, r)
    r = mf.request({"tipo": "procesar_log_px", "agent_id": "vsock", "lineas": []}, canal="watcher")
    check("op de watcher (procesar_log_px) OK en canal watcher", r.get("ok") is True, r)

    # 13) fail-closed: un reporte de detección SIN agent_id se rechaza (no puede producir un
    #     incidente que no bloquea a nadie — detección sin enforcement).
    for wat_op in ("procesar_log_audit", "procesar_log_px", "procesar_log_gvisor"):
        r = mf.request({"tipo": wat_op, "lineas": []}, canal="watcher")
        check(f"watcher {wat_op} SIN agent_id rechazado (fail-closed)", r.get("ok") is False, r)

    # 13b) reportar_exit_agente: misma exigencia de atribución
    r = mf.request({"tipo": "reportar_exit_agente", "returncode": -9}, canal="watcher")
    check("watcher reportar_exit_agente SIN agent_id rechazado (fail-closed)",
          r.get("ok") is False, r)
    r = mf.request({"tipo": "reportar_exit_agente", "agent_id": "vsock", "returncode": -9},
                   canal="watcher")
    check("watcher reportar_exit_agente CON agent_id OK", r.get("ok") is True, r)

    # 14) conformidad handler <-> allowlist de canal (drift): toda op dispatchable debe estar en
    #     ALGÚN allowlist, salvo un conjunto documentado de ops muertas/deprecadas (todas
    #     fail-closed, denegadas por el transporte). Y ningún allowlist debe apuntar a una op sin
    #     handler (rota).
    handlers = set(MF._OPERATION_HANDLERS)
    allowed = MC.GOVERNANCE_OPS | MC.AGENT_OPS | MC.WATCHER_OPS
    # (conformance) ops con handler pero deliberadamente SIN canal: dead code / legacy que el
    # monitor ya hace internamente, o deprecadas. No son un hueco: el transporte las deniega.
    ORFANOS_DOCUMENTADOS = {
        "consumir_autorizacion",  # quitada de AGENT_OPS (DoS); el monitor consume vía marcar_usada
        "crear_prop",             # deprecada (alias ES de create_property); el handler siempre falla
    }
    # (safe-mode) `registrar_incidente` (WATCHER) y `bloquear_incidente` (GOBERNANZA) dejaron de ser
    # huérfanas: son el camino del humano/detector para registrar/transicionar incidentes y salir de
    # safe-mode. Ya NO son legacy: ahora tienen canal real y handler.
    check("conformidad: ops huérfanas = exactamente las documentadas",
          (handlers - allowed) == ORFANOS_DOCUMENTADOS,
          str(sorted(handlers - allowed)))
    check("conformidad: ninguna op del allowlist sin handler", (allowed - handlers) == set(),
          str(sorted(allowed - handlers)))

    print(f"\nRESULTADO: {'OK' if not FAIL else str(len(FAIL)) + ' FAIL'}")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
