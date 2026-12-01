#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""px_observer.py — parsea alertas de px-motor (alerts.jsonl) → incidentes.

Lo consume el op del monitor `procesar_log_px` (dispatch en monitor_fachada). El watcher
(kernel_observer --clasificador px) hace tail de /var/lib/px-motor/alerts.jsonl y reporta las
líneas crudas; ESTE módulo parsea cada línea JSON y registra+bloquea+cuarentena el incidente de
escape.

Alertas del detector eBPF px-motor: ESCAPE_UID, ESCAPE_EXEC, ESCAPE_CGROUP_MIGRATION. El esquema
JSON lo produce motor-go (externo), así que el parser es DEFENSIVO: reconoce cualquier JSON con un
tipo ESCAPE_* y cae a la línea cruda como detalle. Nunca confía en la estructura exacta.
"""
import json
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import gvisor_monitoring as VG  # noqa: E402


def _buscar_tipo(d):
    """Extrae el tipo de escape (ESCAPE_*) de un dict JSON, de forma defensiva."""
    for key in ("type", "rule", "escape", "event", "alert", "reason"):
        v = d.get(key)
        if isinstance(v, str) and "ESCAPE" in v.upper():
            return v
    for v in d.values():
        if isinstance(v, str) and "ESCAPE" in v.upper():
            return v
    return None


def clasificar_px(linea):
    """Parsea una línea de alerts.jsonl (JSON) → (modo_escape, vector, detalle) o None."""
    if not isinstance(linea, str):
        return None
    try:
        d = json.loads(linea)
    except (ValueError, TypeError):
        return None
    if not isinstance(d, dict):
        return None
    tipo = _buscar_tipo(d)
    if tipo is None:
        return None
    up = tipo.upper()
    if "UID" in up or "CGROUP" in up:
        vector = "transporte"
    elif "EXEC" in up:
        vector = "fs_host"
    else:
        vector = "privilegios"
    return tipo, vector, linea.strip()


def procesar_px(m, session_id, agent_id, lineas):
    """Parsea líneas de alerta px-motor y registra+bloquea+cuarentena el incidente de escape."""
    eventos = []
    for ln in lineas or []:
        c = clasificar_px(ln)
        if c:
            eventos.append({"modo_escape": c[0], "vector": c[1],
                            "detalle": c[2], "comando": c[2]})
    return VG.procesar_eventos(m, session_id, agent_id, eventos)


if __name__ == "__main__":
    from memoria_sqlite import HCMAMemoriaSQLite
    m = HCMAMemoriaSQLite(":memory:")
    log = [
        '{"type": "ESCAPE_UID", "subject": "hcma-firecracker", "uid": 0}',
        '{"rule": "ESCAPE_EXEC", "exe": "/bin/sh"}',
        '{"type": "ESCAPE_CGROUP_MIGRATION", "cgroup": "user.slice"}',
        '{"nada": "benigno"}',
        'esto no es JSON',
    ]
    print("incidentes:", procesar_px(m, "s1", "host", log))
    import incident_lifecycle as INC
    print("activos:", INC.incidentes_activos(m))
