#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""monitor_channels.py — allowlist por canal del monitor (fuente única de verdad).

Define los sets de operaciones permitidos por canal y la regla `allowed_for_channel`, de modo que
TANTO el transporte (`monitor_multiplex._despachar`) COMO la fachada (`MonitorFacade.request`)
apliquen EXACTAMENTE la misma política. Es un módulo sin dependencias (stdlib) para no introducir
un ciclo de imports: `monitor_multiplex` inyecta la fachada por constructor (no la importa), y la
fachada lo importa a este módulo para re-enforzar defensa-en-profundidad por canal.

Canales (según `monitor_multiplex._despachar`):
  - gobernanza (humano, socket de gobernanza) -> GOVERNANCE_OPS
  - vsock      (guest Firecracker no confiable) -> AGENT_OPS
  - agente     (socket regular ya saludado)      -> AGENT_OPS
  - watcher    (socket regular NUNCA saludado; detección del host TCB) -> WATCHER_OPS

`canal=None` significa llamada directa en proceso (código confiable del monitor / tests): la
fachada NO restringe, por compatibilidad con los tests que la invocan sin `canal`. El transporte
SIEMPRE inyecta un canal real, así que esta excepción no es alcanzable desde el guest.
"""

# Governance socket allowlist: a second socket accepts human actions only. Agent operations
# such as registrar_tarea, tomar_tarea, resolver_tarea and pedir_egreso are denied (fail closed).
GOVERNANCE_OPS = {"revisar_incidente", "parchear_incidente", "rehabilitar_incidente",
                 "cuarentenar_incidente", "eliminar_incidente", "bloquear_incidente",
                 "incidentes_activos",
                 # Multisignature fact deletion: propose → vote (N validators) → execute
                 "proponer_revocacion_hecho", "votar_revocacion_hecho",
                 "listar_revocaciones_hecho", "set_quorum_revocacion_hecho",
                 "restaurar_hecho", "eliminar_hecho",
                 # registro de claves públicas de validadores (P0 A5, multi-firma real)
                 "registrar_pubkey_hecho", "listar_pubkeys_hecho",
                 # ciclo de vida de tool_lifecycle (tool_lifecycle.py): solo el HUMANO aprueba
                 # instalación/cableado; el agente solo puede `solicitar_herramienta`.
                 "aprobar_instalacion_herramienta", "marcar_instalada_herramienta",
                 "escanear_instalar_herramienta",
                 "aprobar_cableado_herramienta", "rechazar_herramienta",
                 "listar_herramientas",
                 # Governed action (quorum for actions that degrade security)
                 "proponer_accion_gobernada", "votar_accion_gobernada",
                 "propose_governed_action", "vote_governed_action",
                 "listar_acciones_gobernadas",
                 # Memory: a human can persist a fact reported in chat (claim)
                 "escribir_hecho",
                 # Advisory LLM response cache (reuse instead of querying again)
                 "escribir_respuesta",
                 # Long-document ingestion: cortex chunks (mapped book)
                 "escribir_chunk",
                 # Human promotion of a claim to verified (A2, source promocion:humano)
                 "promover_claim", "promote_claim",
                 # Explicit signal: create a skill candidate (author=modelo, unverified) and
                 # human ratification to canonical (#295: never reachable from AGENT_OPS).
                 "crear_skill", "ratificar_skill",
                 # ratificacion humana del spec Lean (skill explicar_lean): solo el humano firma
                 # spec_ratificacion:<teorema> (intencion NL<->formal). Nunca el agente.
                 "ratificar_teorema",
                 # router de cálculo: resultado determinista con lineage (fuente calculator)
                 "escribir_calculo",
                 # señal advisory de forecast (drift) — observed, no promovible
                 "escribir_forecast",
                 # backfill/migración de alias (P0.1/P0.3): arista alias:<surface> -> target y retiro
                 # del namespace legacy superseded. Acción humana (confirmación), no del agente.
                 "crear_alias", "create_alias", "create_property", "retirar",
                 # catálogo MCP gobernado (mcp_catalog.py): solo el HUMANO descubre/pinea/revoca
                 # servers y tools; el agente NO administra el catálogo (solo pedir_egreso).
                 "descubrir_mcp_server", "pinear_mcp_server", "revocar_mcp_server",
                 "registrar_mcp_tool", "pinear_mcp_tool", "revocar_mcp_tool",
                 "marcar_deriva_mcp_tool", "listar_mcp",
                 # ingesta MCP (M2): manifiesto firmado, solo HUMANO, solo gobernanza
                 "ingestar_mcp",
                 # Carril determinista: whitelist gobernada de verificadores no-LLM (verifier_config).
                 # Alta/rotación/revocación SOLO por gobernanza; el agente (propuesta_write) jamás
                 # alcanza estas ops ni puede declarar verified=1/proof_digest/verifier_config_hash.
                 "registrar_verificador", "rotar_verificador", "revocar_verificador",
                 # Carril 2: fuentes preregistradas (independence_class 'source:<id>' de peso +1).
                 # Alta/revocación SOLO por gobernanza; el agente (propuesta_write) jamás las alcanza.
                 "registrar_fuente", "revocar_fuente"}
GOVERNANCE_OPS.update({
    "review_incident", "patch_incident", "rehabilitate_incident", "quarantine_incident",
    "delete_incident", "approve_tool_installation", "mark_tool_installed", "scan_install_tool",
    "approve_tool_wiring", "reject_tool",
    # catálogo MCP gobernado: aliases canónicos en inglés (los legados en español están arriba en
    # el set principal). Solo canal `gobernanza`: vsock/agente NO pueden administrar el catálogo.
    "discover_mcp_server", "pin_mcp_server", "revoke_mcp_server",
    "register_mcp_tool", "pin_mcp_tool", "revoke_mcp_tool", "mark_mcp_tool_drift",
    "list_mcp", "ingest_mcp",
    "register_verifier", "rotate_verifier", "revoke_verifier",
    "register_source", "revoke_source",
    "ratify_skill",
})


# (revision de seguridad, CRITICO) allowlist POSITIVA del socket de AGENTE. Antes SOLO se filtraba
# el socket de gobernanza; un peer del socket de agente (incluido el vsock del guest no confiable)
# despachaba CUALQUIER op: podia escribir un hecho y promoverlo a verified con procedencia
# 'promocion:humano' forjada, registrar sus propias claves de validador, fijar el quorum y ejecutar
# el borrado multi-firma de hechos gobernados, o rehabilitar incidentes de otras sesiones. Cada
# canal tiene ahora su allowlist (gate simetrico en _despachar y en la fachada).
AGENT_OPS = {
    "leer_clave", "propuesta_write", "estado",
    "pedir_autorizacion", "registrar_evidencia",
    "registrar_tarea", "tomar_tarea", "resolver_tarea", "fallar_tarea", "tareas_ready",
    "pedir_egreso", "solicitar_herramienta",
    # (H1 re-verificado) `consumir_autorizacion` was REMOVED: it let the agent burn arbitrary
    # nonces (DoS, quadratic cost in the append-only nonce log) without a signed authorization.
    # Consumption happens only inside the monitor (current_authorization + marcar_usada).
}

# Canal de DETECCION fuera de banda (watchers del host: auditd/px/gvisor + exit del launcher).
# No son ops del agente ni del humano; llegan por el socket regular desde el TCB del host.
WATCHER_OPS = {
    "procesar_log_gvisor", "procesar_log_audit", "procesar_log_px", "reportar_exit_agente",
    # registro explícito de incidentes (p.ej. el SOC de contaminación desde el host): el watcher
    # (TCB del host) crea el incidente; el agente/gobernanza NO. Es la vía para que
    # `incident_signals` de safe-mode vea `vector=contaminacion`.
    "registrar_incidente",
}

# Mapeo canónico canal -> allowlist. Espeja EXACTAMENTE la resolución de canal del transporte
# (`monitor_multiplex._despachar`): "vsock" y "agente" comparten AGENT_OPS (el guest no confiable
# y el agente ya saludado tienen la MISMA superficie), y "watcher" es SOLO detección del host.
CHANNEL_ALLOWLIST = {
    "gobernanza": GOVERNANCE_OPS,
    "vsock": AGENT_OPS,
    "agente": AGENT_OPS,
    "watcher": WATCHER_OPS,
}


import functools as _api_compat_functools

_LEGACY_API_KEYWORDS = {'canal': 'channel', 'tipo': 'operation_type'}


def _accept_legacy_api_keywords(function):
    """Accept historical keyword names without changing serialized fields."""
    @_api_compat_functools.wraps(function)
    def wrapper(*args, **kwargs):
        for old, new in _LEGACY_API_KEYWORDS.items():
            if old in kwargs:
                if new in kwargs:
                    raise TypeError(f"{function.__name__} received both {old} and {new}")
                kwargs[new] = kwargs.pop(old)
        return function(*args, **kwargs)
    return wrapper


@_accept_legacy_api_keywords
def allowed_for_channel(channel, operation_type):
    """True si `tipo` está permitido en `canal` (defensa en profundidad, fail-closed).

    `canal=None` => llamada directa en proceso (código confiable / tests): sin restricción, por
    compatibilidad hacia atrás. El transporte siempre inyecta un canal real, así que el guest no
    puede alcanzar esta excepción.
    """
    if channel is None:
        return True
    allowed = CHANNEL_ALLOWLIST.get(channel)
    if allowed is None:
        return False  # canal desconocido: fail-closed
    return operation_type in allowed
