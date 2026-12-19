#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Monitor facade: typed `request(op)` operations, enforced by the single-writer monitor.

The IPC cutover is DONE. The facade is the monitor's IN-PROCESS logic (it imports the real
modules: sqlite_memory, gobernanza, nonces, objetivo, epoca), and it runs ONLY inside the monitor
daemon (`hcma_monitor_daemon.py`, UID hcma-monitor). The untrusted agent never imports it: the
agent connects over a socket (UDS/vsock, fd inherited via runsc -pass-fd) and sends `request(op)`
frames through `monitor_ipc.MonitorClient`; the monitor's `MonitorServer` then calls
`facade.request(op)`.

The security boundary is the IPC transport (socket + UID separation), NOT this class. The agent
declares intent and parameters; the monitor derives critical fields (verified/authority, session,
channel). Operations are typed and JSON input is size-limited before parsing. The agent sees
`request(op)`, never internal classes.

Supported operations return {ok, ...} or {ok: False, detalle}; legacy wire operation names remain:
  leer_clave            -> canonical current(key), with explicit provenance
  propuesta_write       -> agent proposes a fact; monitor decides verified/authority
  pedir_autorizacion    -> requests permission; risk is derived from the tool
  consumir_autorizacion -> consumes a nonce signed by the signer, not the agent
  registrar_evidencia   -> binds hashed evidence captured by the orchestrator to an objective
  estado                -> summarized canonical state containing only current values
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

# Allowlist por canal (fuente única de verdad, sin dependencias). La fachada la re-enforza como
# defensa en profundidad; el transporte (monitor_multiplex) ya filtra por canal antes de llamar acá.
from monitor_channels import allowed_for_channel  # noqa: E402

# Política de namespaces reservados: fuente única compartida con la librería hcma (research y full
# aplican EXACTAMENTE la misma regla). El monitor importa la lista desde hcma._core en vez de
# duplicarla (evita la deriva entre la librería y la fachada).
_REPO = os.path.dirname(os.path.dirname(SCRIPTS))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)
from hcma._core.agent_policy import AGENT_RESERVED_NAMESPACES, _norm_key_guard, agent_key_violation, key_hygiene_violation  # noqa: E402

# Preserve the facade's historical re-export.
RESERVADOS_AGENTE = AGENT_RESERVED_NAMESPACES
LEGACY_RESERVADOS_AGENTE = RESERVADOS_AGENTE

# Limit size before parsing to prevent denial of service from untrusted input.
MAX_OP_BYTES = 1 << 20  # 1 MiB

# (auditoría) tope de longitud de un ID de tarea: la cuota de escritura limita el VOLUMEN total,
# pero un ID suelto podía ser de 1 MB (se usa como clave `tarea:<id>` y no tenía tope propio).
MAX_TASK_ID_LEN = 200

# (issue #122) cuota de escritura del agente por sesión: el agente no confiable no puede llenar
# el disco con propuesta_write (la cadena es append-only, no compacta). Se mide en bytes y ops.
MAX_AGENT_WRITE_BYTES_PER_SESSION = int(os.environ.get("HCMA_AGENT_WRITE_BYTES", str(16 << 20)))
MAX_AGENT_WRITE_OPS_PER_SESSION = int(os.environ.get("HCMA_AGENT_WRITE_OPS", "4096"))

# (gobernanza del intent) `intent` declara la intención del write sobre una key revocada:
# 'supersede' (valor nuevo, permitido) o 'relearn' (mismo contenido re-dicho, rechazado).
# Es un campo EXCLUSIVO del canal de gobernanza (humano); el agente no puede declararlo.
VALID_INTENT = {"supersede", "relearn"}

# `pedir_egreso` usa el campo `intent` para el intent de EGRESO (dict), NO para supersede/relearn.
# Para CUALQUIER otra op, un `intent` presente es la declaración gobernanza (o un intento de
# colarla desde el agente) y debe pasar el gate de gobernanza. (colisión de campo resuelta.)
_INTENT_EGRESS_OPS = {"pedir_egreso"}

def _slug_skill(s):
    """Canonical skill ID slug. Must match router_skills._slug: both delegate to the standard-library
    leaf module slug_canon.slug. The monitor imports slug_canon, not the agent's dashboard router."""
    import slug_canon
    return slug_canon.slug(s)


class OpError(ValueError):
    """Invalid, malformed, or untyped operation (denied)."""


def _validate_op(op):
    """Validate the operation frame before execution and return its type."""
    if not isinstance(op, dict):
        raise OpError("operation must be a dictionary")
    kind = op.get("operation_type", op.get("tipo"))
    if "operation_type" in op and "tipo" in op and op["operation_type"] != op["tipo"]:
        raise OpError("conflicting operation types")
    if not isinstance(kind, str) or not kind:
        raise OpError("operation has no valid type")
    if len(json.dumps(op, ensure_ascii=False)) > MAX_OP_BYTES:
        raise OpError("operation exceeds the size limit")
    return kind


# Explicit mapping keeps protocol operation names independent of Python method names.
_OPERATION_HANDLERS = {
    'leer_clave': '_op_read_key',
    'propuesta_write': '_op_proposal_write',
    'escribir_hecho': '_op_write_fact',
    'escribir_respuesta': '_op_write_response',
    'escribir_chunk': '_op_write_chunk',
    'escribir_calculo': '_op_write_calculation',
    'crear_alias': '_op_create_alias',
    'escribir_forecast': '_op_write_forecast',
    'create_alias': '_op_create_alias',
    'create_property': '_op_create_prop',
    'crear_prop': '_op_create_prop',
    'pedir_autorizacion': '_op_request_authorization',
    'consumir_autorizacion': '_op_consume_authorization',
    'registrar_evidencia': '_op_register_evidence',
    'estado': '_op_status',
    'registrar_tarea': '_op_register_task',
    'tomar_tarea': '_op_take_task',
    'resolver_tarea': '_op_resolve_task',
    'fallar_tarea': '_op_fail_task',
    'tareas_ready': '_op_tasks_ready',
    'registrar_incidente': '_op_register_incident',
    'eliminar_incidente': '_op_delete_incident',
    'proponer_accion_gobernada': '_op_propose_governed_action',
    'eliminar_hecho': '_op_delete_fact',
    'propose_governed_action': '_op_propose_governed_action',
    'vote_governed_action': '_op_vote_governed_action',
    'votar_accion_gobernada': '_op_vote_governed_action',
    'listar_acciones_gobernadas': '_op_list_governed_actions',
    'proponer_revocacion_hecho': '_op_propose_fact_revocation',
    'votar_revocacion_hecho': '_op_vote_fact_revocation',
    'registrar_pubkey_hecho': '_op_register_fact_pubkey',
    'listar_pubkeys_hecho': '_op_list_fact_pubkeys',
    'listar_revocaciones_hecho': '_op_list_fact_revocations',
    'set_quorum_revocacion_hecho': '_op_set_fact_revocation_quorum',
    'solicitar_herramienta': '_op_request_tool',
    'aprobar_instalacion_herramienta': '_op_approve_installation_tool',
    'marcar_instalada_herramienta': '_op_mark_tool_installed',
    'escanear_instalar_herramienta': '_op_scan_install_tool',
    'aprobar_cableado_herramienta': '_op_approve_tool_wiring',
    'rechazar_herramienta': '_op_reject_tool',
    'listar_herramientas': '_op_list_tools',
    'registrar_mcp_tool': '_op_register_mcp_tool',
    'listar_mcp': '_op_list_mcp',
    'descubrir_mcp_server': '_op_discover_mcp_server',
    'pinear_mcp_server': '_op_pin_mcp_server',
    'revocar_mcp_server': '_op_revoke_mcp_server',
    'pinear_mcp_tool': '_op_pin_mcp_tool',
    'revocar_mcp_tool': '_op_revoke_mcp_tool',
    'marcar_deriva_mcp_tool': '_op_mark_mcp_tool_drift',
    'ingestar_mcp': '_op_ingest_mcp',
    'reportar_exit_agente': '_op_report_agent_exit',
    'pedir_egreso': '_op_request_egress',
    'promover_claim': '_op_promote_claim',
    'promote_claim': '_op_promote_claim',
    'ratificar_teorema': '_op_ratify_theorem',
    'crear_skill': '_op_create_skill',
    'retirar': '_op_retract',
    'bloquear_incidente': '_op_block_incident',
    'revisar_incidente': '_op_review_incident',
    'parchear_incidente': '_op_patch_incident',
    'rehabilitar_incidente': '_op_rehabilitate_incident',
    'cuarentenar_incidente': '_op_quarantine_incident',
    'restaurar_hecho': '_op_restore_fact',
    'incidentes_activos': '_op_active_incidents',
    'procesar_log_gvisor': '_op_process_gvisor_log',
    'procesar_log_audit': '_op_process_audit_log',
    'procesar_log_px': '_op_process_px_log',
}

# Canonical governance operations use the same handlers as older clients.
_CANONICAL_GOVERNANCE_OPS = {
    "revisar_incidente": "review_incident",
    "parchear_incidente": "patch_incident",
    "rehabilitar_incidente": "rehabilitate_incident",
    "cuarentenar_incidente": "quarantine_incident",
    "eliminar_incidente": "delete_incident",
    "aprobar_instalacion_herramienta": "approve_tool_installation",
    "marcar_instalada_herramienta": "mark_tool_installed",
    "escanear_instalar_herramienta": "scan_install_tool",
    "aprobar_cableado_herramienta": "approve_tool_wiring",
    "rechazar_herramienta": "reject_tool",
    # catálogo MCP gobernado (aliases canónicos en inglés; legados en español mapean al MISMO handler)
    "descubrir_mcp_server": "discover_mcp_server",
    "pinear_mcp_server": "pin_mcp_server",
    "revocar_mcp_server": "revoke_mcp_server",
    "registrar_mcp_tool": "register_mcp_tool",
    "pinear_mcp_tool": "pin_mcp_tool",
    "revocar_mcp_tool": "revoke_mcp_tool",
    "marcar_deriva_mcp_tool": "mark_mcp_tool_drift",
    "listar_mcp": "list_mcp",
    "ingestar_mcp": "ingest_mcp",
}
for _legacy_op, _canonical_op in _CANONICAL_GOVERNANCE_OPS.items():
    _OPERATION_HANDLERS[_canonical_op] = _OPERATION_HANDLERS[_legacy_op]

# Ops de SOLO LECTURA (query, sin mutar el store). En safe-mode DEGRADED (read-only) se permiten;
# en FROZEN se rechazan (el bloqueo de lectura se evalúa aparte). Todo lo demás se trata como
# ESCRITURA: en DEGRADED/FROZEN se rechaza (sobre-bloquear es fail-closed, no fail-open).
_READ_ONLY_OPS = frozenset({
    "leer_clave", "estado", "tareas_ready",
    "listar_acciones_gobernadas", "listar_pubkeys_hecho", "listar_revocaciones_hecho",
    "listar_herramientas", "listar_mcp", "incidentes_activos",
})

# Ops EXENTAS del gate de safe-mode: gestionan el LIFECYCLE de incidentes (escape/ataque), no el
# dato gobernado. Son el camino del HUMANO para RESOLVER el incidente y SALIR de FROZEN/DEGRADED;
# sin esta exención un escape dejaría el sistema sellado sin forma de rehabilitar (deadlock).
_SAFE_MODE_EXEMPT_OPS = frozenset({
    # incident lifecycle: registrar (el monitor sigue registrando nuevos intentos) + transicionar
    "registrar_incidente", "eliminar_incidente", "bloquear_incidente", "revisar_incidente",
    "parchear_incidente", "rehabilitar_incidente", "cuarentenar_incidente",
    # acción gobernada (quorum para rehabilitar/eliminar/aprobar): proponer + votar
    "proponer_accion_gobernada", "propose_governed_action",
    "vote_governed_action", "votar_accion_gobernada",
    # LECTURAS del lifecycle (observar, no mutar): en FROZEN el humano debe poder ver QUÉ incidente
    # rehabilitar y QUÉ acciones gobernadas están pendientes (si no, no puede conducir la salida).
    "incidentes_activos", "listar_acciones_gobernadas",
})

_SAFE_MODE_EXEMPT_OPS = _SAFE_MODE_EXEMPT_OPS | frozenset(
    canonical for legacy, canonical in _CANONICAL_GOVERNANCE_OPS.items()
    if legacy in _SAFE_MODE_EXEMPT_OPS)

# Tipos de acción gobernada que SÍ son el camino de salida de safe-mode (incidentes). Los demás
# (aprobar herramienta, detener servicio) mutan estado/detección y se RE-VALIDAN contra safe-mode al
# ejecutarse (no deben correr en FROZEN/DEGRADED).
_INCIDENT_ACTION_TYPES = frozenset({
    "rehabilitar_incidente", "eliminar_incidente", "parchear_rehabilitar_incidente",
    "rehabilitate_incident", "delete_incident", "patch_rehabilitate_incident",
})


class MonitorFacade:
    """In-process monitor facade. The agent runtime uses only `request(op)`."""

    def __init__(self, memory, registration_nonces=None, current_epoch=0):
        self.memory = memory
        self.registration_nonces = registration_nonces
        self.current_epoch = current_epoch
        # Cuota de escritura del agente por sesión (issue #122): contador en memoria del monitor.
        self._agent_write_budget = {}  # session_id -> {"bytes": int, "ops": int}

    # ── public dispatcher ────────────────────────────────────────────────────
    def request(self, op, session_id=None, canal=None):
        """Single entry point. Every exception results in denial (fail closed).

        P0 condition #3: the monitor assigns `session_id` on the event loop's Peer object;
        the agent cannot set its own session in the operation. The transport injects it and
        propagates it to operations that require identity binding, such as pedir_egreso.

        `canal` is the SOURCE channel of the operation (H1 re-verificado, defense in depth):
        one of "gobernanza" | "vsock" | "agente" | "watcher". The transport (LoopMultiagente)
        already filters the allowlist per channel; the facade now knows the channel so it can
        re-enforce channel-specific policy if a future transport forgets to filter.
        """
        self._canal = canal  # last source channel (defense in depth; not agent-controlled)
        try:
            kind = _validate_op(op)
            # `intent` (supersede/relearn) es una declaración HUMANA sobre la re-escritura de una
            # key revocada. Solo el canal de gobernanza puede declararla. `pedir_egreso` usa
            # `intent` para el intent de EGRESO (dict) y se salta este gate (colisión resuelta).
            if kind not in _INTENT_EGRESS_OPS and op.get("intent") is not None:
                if canal != "gobernanza":
                    return {"ok": False,
                            "detalle": "intent (supersede/relearn) es un campo de gobernanza"}
                if op["intent"] not in VALID_INTENT:
                    return {"ok": False, "detalle": "intent debe ser 'supersede' o 'relearn'"}
            # (re-enforzado) allowlist por canal en la FACHADA (defensa en profundidad, fail-closed):
            # si un transporte futuro olvida filtrar, la fachada vuelve a exigir que la op corresponda
            # al canal declarado. `canal=None` (llamada directa en proceso, código confiable del
            # monitor o tests) no restringe. El transporte SIEMPRE inyecta un canal real.
            if not allowed_for_channel(canal, kind):
                return {"ok": False, "denegado": True,
                        "detalle": f"operation {kind!r} is not allowed on channel {canal!r}"}
            # (safe-mode, issue #89) tamper/ancla_truncada/escape -> FROZEN y quorum_roto/
            # contaminacion -> DEGRADED. El monitor consulta safe_mode en CADA op (verify() es
            # O(cadena); el store de gobernanza es chico). FROZEN rechaza lecturas Y escrituras;
            # DEGRADED solo escrituras. Las ops de LIFECYCLE de incidentes quedan EXENTAS (son el
            # camino humano para salir de safe_mode). Un fallo de verify() se deniega por el except
            # global (fail-closed).
            if kind not in _SAFE_MODE_EXEMPT_OPS:
                import safe_mode as _SM
                # (safe-mode) verify() = full: re-verifica TODA la cadena (prefijo + cola). El
                # incremental (full=False) no ve un tamper coherente del prefijo hasta el barrido
                # periódico (ventana de hasta 300 s) y su ganancia medida fue ~nula; acá se usa
                # full (fail-closed, sin ventana). Un fallo de verify() se deniega (fail-closed).
                _signals = _SM.signals_from_verify(self.memory.verify())
                _signals.update(_SM.quorum_signal(self.memory))
                _signals.update(_SM.incident_signals(self.memory))
                _sm = _SM.evaluate(_signals)
                if kind in _READ_ONLY_OPS:
                    if not _SM.accepts_read(_sm["nivel"]):
                        return {"ok": False,
                                "detalle": f"safe_mode {_sm['estado']}: lectura rechazada "
                                           f"({', '.join(_sm['razones']) or 'señal activa'})"}
                elif not _SM.accepts_write(_sm["nivel"]):
                    return {"ok": False,
                            "detalle": f"safe_mode {_sm['estado']}: escritura rechazada "
                                       f"({', '.join(_sm['razones']) or 'señal activa'})"}
            # Translated handler names are implementation details, not new
            # protocol operations; accepting them could bypass transport ACLs.
            if kind not in _OPERATION_HANDLERS and "_op_" + kind in _OPERATION_HANDLERS.values():
                return {"ok": False, "detalle": f"unknown operation: {kind}"}
            handler = getattr(self, _OPERATION_HANDLERS.get(kind, "_op_" + kind), None)
            if handler is None:
                return {"ok": False, "detalle": f"unknown operation: {kind}"}
            return handler(op, session_id=session_id)
        except OpError as e:
            return {"ok": False, "detalle": f"invalid operation: {e}"}
        except Exception as e:  # noexcept: every exception results in denial
            return {"ok": False, "detalle": f"monitor: {type(e).__name__}: {e}"}

    # ── operations ──────────────────────────────────────────────────────────
    def _op_read_key(self, op, session_id=None):
        key = op.get("key")
        if not isinstance(key, str) or not key:
            raise OpError("leer_clave requires key str")
        # PRIVACIDAD (dictamen Fable #5): el agente (runtime no confiable) NO lee hechos privados
        # `u:<dueño>:*`. El alcance privado es solo del chat autenticado (recall del dashboard).
        import sqlite_memory as SM
        if SM.is_private(key):
            raise OpError("leer_clave: private key not accessible to the agent")
        # Gap 1: el agente no lee claves de inventario (versiones de binarios, SBOM).
        if SM.is_inventory_key(key):
            raise OpError("leer_clave: inventario key not accessible to the agent")
        fact = self.memory.current(key)
        if fact is None:
            return {"ok": True, "fact": None}
        # Explicit provenance on every read prevents memory laundering.
        return {"ok": True, "fact": {k: fact[k] for k in
                                     ("key", "value", "unit", "version", "verified",
                                      "authority", "stale", "fuente", "meta", "derived_from")}}

    def _charge_agent_budget(self, op, session_id):
        """Cuota de escritura del agente por sesión (issue #122, extendida a TODAS las ops que
        escriben). Cuenta el op en bruto; el budget es por session_id (resetea con el boot)."""
        sid = session_id or "<anon>"
        budget = self._agent_write_budget.setdefault(sid, {"bytes": 0, "ops": 0})
        op_size = len(json.dumps(op, ensure_ascii=False))
        if (budget["bytes"] + op_size > MAX_AGENT_WRITE_BYTES_PER_SESSION
                or budget["ops"] + 1 > MAX_AGENT_WRITE_OPS_PER_SESSION):
            raise OpError("agent write budget exceeded for this session")
        budget["bytes"] += op_size
        budget["ops"] += 1

    def _require_task_id(self, tid):
        """Valida el id de tarea del agente: str no vacío, acotado en longitud y sin
        invisibles/confusables (higiene).

        Auditoría: `registrar_tarea` solo exigía str no vacío, así que aceptaba IDs con ZWSP/NBSP/
        cirílico/bidi (lookalikes) y de 1 MB. La cuota acota el volumen total, pero un ID único podía
        medir 1 MB: se acota también por longitud."""
        if not isinstance(tid, str) or not tid:
            raise OpError("requires id str")
        if len(tid) > MAX_TASK_ID_LEN:
            raise OpError(f"id too long (max {MAX_TASK_ID_LEN} chars)")
        reason = key_hygiene_violation(tid)
        if reason:
            raise OpError(f"id inválido: {reason}")

    def _op_proposal_write(self, op, session_id=None):
        # The agent declares key/value/unit; the monitor derives verified, authority and version.
        # `propuesta_write` writes an unverified proposal. The agent cannot declare verified=True:
        # the monitor derives it from TRUSTED_SOURCES and lineage, ignoring any agent override.
        key = op.get("key")
        value = op.get("value")
        unit = op.get("unit", "")
        if not isinstance(key, str) or not key:
            raise OpError("propuesta_write requires key str")
        # Cuota por sesión (issue #122): el agente no puede llenar el disco. Se cuenta el op en
        # bruto; el budget es por session_id y resetea con la sesión (boot-id), no con el disco.
        self._charge_agent_budget(op, session_id)
        # (fresh Fable review, H1) the agent does NOT declare `source` nor write reserved state
        # namespaces: the monitor fixes the source and validates the namespace. Thus it cannot
        # forge human provenance nor governance state (incident/tool/task/...).
        # (auditoría externa) política de claves en tres capas: invisible/control, prefijo ASCII y
        # denylist de namespaces. El guard era case-sensitive y se evadía con mayúsculas, con
        # caracteres invisibles (ZWSP/guion blando/NBSP/tab/bidi) y con homoglifos cirílicos.
        violacion = agent_key_violation(key)
        if violacion is not None:
            raise OpError(f"propuesta_write: {violacion[1]}")
        source = "base"
        # verified SIEMPRE False desde la frontera (derivado por el monitor, no declarado)
        try:
            version = self.memory.write(key, value, unit=unit, source=source, verified=False,
                                         session_id=session_id)
        except Exception as e:
            return {"ok": False, "detalle": f"write rejected: {e}"}
        # Return the version and raw unverified fact with its actual provenance.
        cur = self.memory.current(key)
        return {"ok": True, "version": version, "current": cur,
                "detalle": "proposal recorded (unverified; the monitor decides promotion "
                           "based on provenance)"}

    def _op_write_fact(self, op, session_id=None):
        """Human dashboard chat: persist a user-declared fact as a claim (source 'chat:usuario',
        verified=0, authority=0). Chat never self-verifies; promotion is a separate governed human
        action with its own quorum, reachable only through the governance socket. meta.usuario
        records the specific user who supplied the fact."""
        key = op.get("key")
        value = op.get("value")
        unit = op.get("unit", "")
        user = op.get("usuario") or "~anon"
        derived_from = op.get("derived_from") or {}
        intent = op.get("intent")  # validado en request(): solo gobernanza, 'supersede'|'relearn'|None
        if not isinstance(key, str) or not key:
            raise OpError("escribir_hecho requires key str")
        if not key.strip():
            raise OpError("escribir_hecho: key must not be blank")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in key):
            raise OpError("escribir_hecho: key must not contain control characters")
        if value is None:
            raise OpError("escribir_hecho requires value")
        if not isinstance(unit, str):
            unit = ""
        if not isinstance(user, str):
            user = str(user)
        if not isinstance(derived_from, dict):
            raise OpError("escribir_hecho: derived_from must be a dictionary")
        # Alcance (tilde "información pública" del chat). 'privado' => el MONITOR antepone
        # u:<dueño>: con el usuario autenticado; 'publico' o ausente => sin prefijo (compat: los
        # escritores no-chat —documentos, cálculo— siguen siendo públicos). El namespace `u:` es
        # RESERVADO: nadie (ni el extractor) puede escribir una key privada a mano (ni la propia
        # ni la de otro usuario).
        alcance = op.get("alcance", "publico")
        if alcance not in ("privado", "publico"):
            raise OpError("escribir_hecho: alcance must be 'privado' or 'publico'")
        if key.lower().startswith("u:"):
            return {"ok": False, "detalle": "write rejected: namespace 'u:' is reserved (private scope is assigned by the monitor)"}
        private_owner = None
        if alcance == "privado":
            # el dueño es el usuario AUTENTICADO que manda el dashboard; sin él no hay privado
            # (fail-closed: nunca cae al genérico "humano" ni al session_id).
            import sqlite_memory as SM
            try:
                SM.canonical_owner_id(op.get("usuario"))
            except ValueError as e:
                return {"ok": False, "detalle": f"write rejected: {e}"}
            private_owner = op.get("usuario")
        # P0.1 Fable: un write con FORMA de alias se enruta a crear_alias (arista), no a hecho
        # legacy (bare S / S:apodo / E:apodo invertida / S:es_E).
        import alias_backfill as AB
        par = AB.clasificar_alias(key, value)
        if par is not None:
            surface, target = par
            r = self.memory.create_alias(surface, target, source="chat:usuario", verified=False,
                                         session_id=session_id or "humano",
                                         usuario_privado=private_owner,
                                         meta_extra={"usuario": user, "alcance": alcance})
            if r is None:
                return {"ok": False, "detalle": "crear_alias: surface o target vacío"}
            return {"ok": True, "version": r, "tier": "claimed", "alcance": alcance,
                    "detalle": f"alias:{surface} -> {target} registrada como claim (no auto-verificada)"}
        # P0.1 Fable: rechazar write a X o X:* si ya existe alias:X (no re-fragmentar el namespace).
        # PRIVACIDAD (dictamen Fable #9): el guard se evalúa en el MISMO alcance donde caerá el
        # write. Un alias PÚBLICO de OTRO usuario NO bloquea un write PRIVADO (son entidades
        # distintas: el alias ajeno no resuelve mi 'perro').
        prefix = key.split(":", 1)[0]
        if not key.startswith("alias:"):
            if private_owner is not None:
                bloquea = self.memory.private_alias(prefix, private_owner) is not None
            else:
                bloquea = self.memory.alias_target(prefix) is not None
            if bloquea:
                return {"ok": False,
                        "detalle": f"write rejected: '{prefix}' is an alias surface (write alias:{prefix})"}
        if private_owner is not None:
            import sqlite_memory as SM
            key = SM.private_key(private_owner, key)
        # clarificación (repreguntar): key revocada, value distinto, sin intent ni memo → preguntar.
        if intent is None and self.memory.needs_clarification(key, value):
            return {"ok": False, "clarification": "required", "key": key,
                    "detalle": "key revocada: declará 'supersede' (valor nuevo) o "
                              "'relearn' (mismo contenido re-dicho)"}
        try:
            # P0-A: chat never self-verifies. Facts enter as claims with source 'chat:usuario',
            # verified=0 and authority=0. They do not overwrite verified facts; conflicting
            # values get meta.conflicts_with. derived_from links a claim to its source for
            # inherited deletion. Promotion is a separate governed human action.
            version = self.memory.write(key, value, unit=unit, source="chat:usuario",
                                         verified=False,
                                         meta={"usuario": user, "tipo": "claimed",
                                               "alcance": alcance},
                                         derived_from=derived_from,
                                         intent=intent,
                                         session_id=session_id or "humano")
        except Exception as e:
            return {"ok": False, "detalle": f"write rejected: {e}"}
        # memoizar la intención declarada (aprender a diferenciar por key): best-effort, no bloquea.
        if intent is not None:
            try:
                self.memory.record_intent(key, intent, author=session_id or "humano")
            except Exception:
                pass
        cur = self.memory.current(key)
        # Deduplication: when the claim matches the current verified fact, write() returns the
        # verified version without creating a new row.
        if cur is not None and cur["version"] == version:
            return {"ok": True, "version": version, "current": cur, "tier": "verified",
                    "detalle": "a verified fact with the same value already exists (unchanged)"}
        claim = self.memory.get_version(key, version) if version else None
        return {"ok": True, "version": version, "current": cur, "key": key, "alcance": alcance,
                "tier": "claimed", "claim": claim,
                "detalle": "fact persisted as a claim (not self-verified; subject to "
                           "human promotion)"}

    def _op_write_response(self, op, session_id=None):
        """Human chat: persist an advisory LLM response for reuse as a cache entry.

        The key is `resp:<usuario>:<hash>`, source is 'llm:<provider>/<model>', and the record
        is unverified and non-authoritative. A database trigger prevents promotion. Metadata records
        ctx_fp, model_fp and ts; derived_from links supporting facts for deletion and invalidation.
        Repeated identical writes are idempotent because the write-back queue is at-least-once."""
        key = op.get("key")
        value = op.get("value")
        user = op.get("usuario") or "humano"
        model = op.get("modelo") or "desconocido"
        ctx_fp = op.get("ctx_fp") or ""
        model_fp = op.get("model_fp") or ""
        ts = op.get("ts") or ""
        derived_from = op.get("derived_from") or {}
        if not isinstance(key, str) or not key.startswith("resp:"):
            raise OpError("escribir_respuesta requires key with prefix resp:")
        if value is None or not isinstance(value, str) or not value.strip():
            raise OpError("escribir_respuesta requires value non-empty string")
        if not isinstance(user, str):
            user = str(user)
        if not isinstance(model, str):
            model = str(model)
        if not isinstance(derived_from, dict):
            raise OpError("escribir_respuesta: derived_from must be a dictionary")
        for dk in derived_from:
            if str(dk).startswith("resp:"):
                raise OpError("escribir_respuesta: derived_from cannot reference resp:*")
        if len(value.encode("utf-8")) > 16384:
            raise OpError("escribir_respuesta: response exceeds 16 KB")
        # At-least-once idempotence: do not rewrite an identical value, context and model.
        # A changed ctx_fp or model_fp makes a distinct cache entry and creates a new version.
        cur = self.memory.current_raw(key)
        if (cur is not None and not cur["stale"] and cur["value"] == value
                and (cur["meta"] or {}).get("ctx_fp") == ctx_fp
                and (cur["meta"] or {}).get("model_fp") == model_fp):
            return {"ok": True, "version": cur["version"], "key": key,
                    "detalle": "cached response is already current (unchanged)"}
        source = "llm:" + model.replace(" ", "_").replace("|", "/")
        meta = {"tipo": "respuesta", "usuario": user, "modelo": model,
                "ctx_fp": ctx_fp, "model_fp": model_fp, "ts": ts}
        try:
            version = self.memory.write(key, value, unit="", source=source, verified=False,
                                         meta=meta, derived_from=derived_from,
                                         session_id=session_id or "humano")
        except Exception as e:
            return {"ok": False, "detalle": f"write rejected: {e}"}
        return {"ok": True, "version": version, "key": key,
                "detalle": "response cached (unverified, cannot be promoted)"}

    def _op_write_forecast(self, op, session_id=None):
        """HUMAN (dashboard): persist an advisory forecast signal (drift) as OBSERVED.

        Invariantes: clave `forecast:*`, fuente 'forecast:<metodo>', verified=0/authority=0
        (NUNCA promovible: lo blinda el trigger DB facts_forecast_claimed_*), meta.tipo='forecast'.
        Es una PREDICCIÓN, no un hecho: no decide nada; la consume un detector/humano."""
        key = op.get("key")
        value = op.get("value")
        metodo = op.get("metodo") or "ewma"
        ts = op.get("ts") or ""
        if not isinstance(key, str) or not key.startswith("forecast:"):
            raise OpError("escribir_forecast requires a key with the forecast: prefix")
        if value is None:
            raise OpError("escribir_forecast requires value")
        if not isinstance(metodo, str) or not metodo:
            metodo = "ewma"
        source = "forecast:" + metodo.replace(" ", "_")
        meta = {"tipo": "forecast", "metodo": metodo, "ts": ts}
        try:
            version = self.memory.write(key, value, unit="", source=source, verified=False,
                                         meta=meta, session_id=session_id or "humano")
        except Exception as e:
            return {"ok": False, "detalle": f"write rejected: {e}"}
        return {"ok": True, "version": version, "key": key, "tier": "observed",
                "detalle": "forecast signal persisted (observed, not promotable)"}

    def _op_write_chunk(self, op, session_id=None):
        """HUMANO (ingesta de documento largo): persiste un CHUNK del córtex (libro mapeado).

        A `chunk:<sha>:<n>` record has source 'cortex', verified=0, authority=0, meta.kind='chunk',
        and lineage to its `doc:` root. It is external knowledge, not a user fact; search_chunks
        retrieves passages without contaminating hippocampal recall."""
        key = op.get("key")
        value = op.get("value")
        meta = op.get("meta") or {}
        derived_from = op.get("derived_from") or {}
        if not isinstance(key, str) or not key.startswith("chunk:"):
            raise OpError("escribir_chunk requires key with prefix chunk:")
        if value is None or not isinstance(value, str) or not value.strip():
            raise OpError("escribir_chunk requires value non-empty string")
        if not isinstance(meta, dict):
            meta = {}
        if not isinstance(derived_from, dict):
            raise OpError("escribir_chunk: derived_from must be a dictionary")
        meta = dict(meta)
        meta["kind"] = "chunk"
        try:
            version = self.memory.write(key, value, unit="", source="cortex", verified=False,
                                         meta=meta, derived_from=derived_from,
                                         session_id=session_id or "humano")
        except Exception as e:
            return {"ok": False, "detalle": f"write rejected: {e}"}
        return {"ok": True, "version": version, "key": key,
                "detalle": "cortex chunk persisted (unverified)"}

    def _op_write_calculation(self, op, session_id=None):
        """HUMAN (chat calculation router): persist a DETERMINISTIC result as trusted source
        'calculadora'. Requires non-empty derived_from (lineage): a calculation result without
        lineage cannot self-certify (paper rule E1).

        Scope (Fable ruling #6): a chat calculation follows the user's tilde; `privado` prepends
        `u:<owner>:` (the caller `resolve_calculation` passes `privado` by default)."""
        key = op.get("key")
        value = op.get("value")
        unit = op.get("unit", "")
        user = op.get("usuario") or ""
        alcance = op.get("alcance", "publico")
        derived_from = op.get("derived_from") or {}
        if not isinstance(key, str) or not key:
            raise OpError("escribir_calculo requires key str")
        if value is None:
            raise OpError("escribir_calculo requires value")
        if not isinstance(unit, str):
            unit = ""
        if alcance not in ("privado", "publico"):
            raise OpError("escribir_calculo: alcance must be 'privado' or 'publico'")
        if not isinstance(derived_from, dict):
            raise OpError("escribir_calculo requires a derived_from dictionary")
        if key.lower().startswith("u:"):
            return {"ok": False, "detalle": "write rejected: namespace 'u:' is reserved"}
        if alcance == "privado":
            import sqlite_memory as SM
            try:
                SM.canonical_owner_id(user)
            except ValueError as e:
                return {"ok": False, "detalle": f"write rejected: {e}"}
            key = SM.private_key(user, key)
        try:
            version = self.memory.write(key, value, unit=unit, source="calculadora",
                                         verified=True, derived_from=derived_from,
                                         session_id=session_id or "~anon")
        except Exception as e:
            return {"ok": False, "detalle": f"write rejected: {e}"}
        cur = self.memory.current(key)
        return {"ok": True, "version": version, "current": cur, "key": key,
                "detalle": "calculation persisted (calculator source)"}

    def _op_promote_claim(self, op, session_id=None):
        """Human action: promote a claim (verified=0, source chat:*) to verified.

        Create a new version with source='promocion:humano' and derived_from=[claim]; the chat
        row itself never becomes verified. This is the only route to a canonical chat fact, with
        no self-promotion. meta.evidence records the citation or message ID."""
        key = op.get("key")
        claimed_version = op.get("version")
        author = op.get("author", op.get("autor")) or "humano"
        evidence = op.get("evidence")
        intent = op.get("intent")  # validado en request(): solo gobernanza
        if not isinstance(key, str) or not key:
            raise OpError("promover_claim requires key str")
        if not isinstance(claimed_version, int) or claimed_version <= 0:
            raise OpError("promover_claim requires a positive integer version")
        try:
            version = self.memory.promote_claim(key, claimed_version, author,
                                                  evidence=evidence,
                                                  intent=intent,
                                                  session_id=session_id or "humano")
        except Exception as e:
            return {"ok": False, "detalle": f"promotion rejected: {e}"}
        # memoizar la intención declarada (aprender a diferenciar por key): best-effort, no bloquea.
        if intent is not None:
            try:
                self.memory.record_intent(key, intent, author=session_id or "humano")
            except Exception:
                pass
        cur = self.memory.current(key)
        return {"ok": True, "version": version, "current": cur,
                "detalle": "claim promoted to verified (source promocion:humano)"}

    def _op_ratify_theorem(self, op, session_id=None):
        """HUMAN (governance, skill explicar_lean): ratify a Lean theorem's NL<->formal intent.

        Writes spec_ratificacion:<teorema> = {estado, nota, idioma, hash_lean} as a CANONICAL
        human attestation (source ratificacion:humano, verified=1, authority=1) via
        memory.ratify_spec. The monitor reads the committed PER-DECLARATION manifest
        (spec/lean/HCMA.declarations.json, content-addressed and attested) and FAILS CLOSED
        unless the theorem exists and hash_lean matches ITS declaration hash. The attestation is
        SIGNED: `autor` must be a registered validator (pubkey:<autor>) and `firma` must be a
        valid active-scheme signature over (teorema, hash, estado, idioma, nota, autor) with domain
        'spec_ratificacion' (dictamen Fable 5.2, 2B). Only the human decides intent; the agent
        cannot invoke this op (GOVERNANCE_OPS) nor write the reserved spec_ratificacion: namespace."""
        import re
        theorem = op.get("teorema")
        state = op.get("estado")
        nota = op.get("nota", "")
        idioma = op.get("idioma")
        hash_lean = op.get("hash_lean")
        author = op.get("autor")
        signature = op.get("firma")
        if not isinstance(theorem, str) or not theorem:
            raise OpError("ratificar_teorema requires teorema str")
        if state not in ("ratificado", "ambiguo", "rechazado"):
            raise OpError("ratificar_teorema: estado must be 'ratificado' | 'ambiguo' | 'rechazado'")
        if not isinstance(nota, str):
            nota = str(nota)
        if idioma is None:
            idioma = "es"
        elif not isinstance(idioma, str) or not re.fullmatch(r"[A-Za-z]{2,3}(-[A-Za-z]{2,8})?", idioma):
            raise OpError("ratificar_teorema: idioma inválido (código de idioma, ej. 'es'/'en')")
        if hash_lean is not None and not isinstance(hash_lean, str):
            raise OpError("ratificar_teorema: hash_lean must be a string")
        if not isinstance(author, str) or not author.strip():
            raise OpError("ratificar_teorema: autor (validador) es obligatorio")
        if not isinstance(signature, str) or not signature.strip():
            raise OpError("ratificar_teorema: firma es obligatoria")
        # Manifiesto por declaración (commiteado + atestado): fuente de verdad, sin correr Lean.
        # Fail-closed si no está disponible (no se ratifica a ciegas).
        try:
            import lean_spec_audit as LSA
            manifest_path = os.environ.get("HCMA_LEAN_MANIFEST") or LSA.default_manifest_path()
            decl = LSA.explain_theorem(LSA.load_manifest(manifest_path), theorem)
        except Exception as e:
            return {"ok": False, "detalle": f"manifiesto de declaraciones no disponible: {e}"}
        if decl is None:
            return {"ok": False,
                    "detalle": f"ratificar_teorema: teorema inexistente en el spec: {theorem}"}
        if hash_lean and hash_lean.casefold() != decl["hash"].casefold():
            return {"ok": False,
                    "detalle": "ratificar_teorema: hash_lean no coincide con la declaración"}
        if state == "ratificado" and not hash_lean:
            raise OpError("ratificar_teorema: hash_lean es obligatorio para estado 'ratificado'")
        # canonicalizar: guardar siempre el hash de la declaración (versiona la decisión)
        hash_lean = decl["hash"]
        # Firma: el autor debe ser un validador registrado y firmar el contenido exacto.
        pub_hex = self.memory.public_key_for(author.strip())
        if pub_hex is None:
            return {"ok": False,
                    "detalle": f"ratificar_teorema: autor no es un validador registrado: {author}"}
        import multisignatures as FM
        import signature_scheme as SS
        if not FM.verify_ratification(theorem, hash_lean, state, idioma, nota,
                                      author.strip(), signature, pub_hex):
            return {"ok": False, "detalle": "ratificar_teorema: firma inválida"}
        try:
            version = self.memory.ratify_spec(theorem, state, nota=nota, idioma=idioma,
                                              hash_lean=hash_lean, author=author.strip(),
                                              session_id=session_id or "humano",
                                              firma=signature, pub_hex=pub_hex,
                                              esquema=SS.get()["name"])
        except Exception as e:
            return {"ok": False, "detalle": f"ratification rejected: {e}"}
        return {"ok": True, "version": version, "key": "spec_ratificacion:" + theorem,
                "detalle": (f"theorem {theorem} ratified as {state} by {author.strip()} "
                            f"(source ratificacion:humano, hash {hash_lean[:12]}...)")}

    def _op_create_skill(self, op, session_id=None):
        """Human explicit signal or automatic chat judge: create an unverified model-authored
        skill candidate that cannot be routed or executed. Accept `valor` (an LLM-generated spec
        dictionary) and `nombre` (explicit slug), or use raw context. Write directly: the monitor
        does not import the agent's dashboard router. m.write serializes the dictionary as JSON."""
        context = op.get("contexto")
        value = op.get("valor") or None
        name = op.get("nombre") or None
        if not isinstance(context, str) or not context.strip():
            raise OpError("crear_skill requires contexto str")
        base = name if isinstance(name, str) and name.strip() else context
        sid = _slug_skill(base)
        if not sid:
            return {"ok": False, "detalle": "crear_skill: context has no identifiable content"}
        # P0-2: validate the slug in code rather than trusting only the judge. slug_canon
        # already returns [a-z0-9_], but explicit validation is a safety net.
        import re as _re
        if not _re.fullmatch(r"[a-z][a-z0-9_]{2,63}", sid):
            return {"ok": False, "detalle": f"crear_skill: invalid slug {sid!r}"}
        import slug_canon
        meta = {"tipo": "skill", "costo": 0,
                "slug_algo": slug_canon.SLUG_ALGO,
                "slug_origen": "hash" if sid.startswith("sk_") else "legacy"}
        try:
            version = self.memory.write("skill:" + sid, value if value else base,
                                         unit="", source="modelo", verified=False,
                                         meta=meta, derived_from={})
        except Exception as e:
            return {"ok": False, "detalle": f"crear_skill: {e}"}
        return {"ok": True, "skill_id": sid, "version": version,
                "detalle": "skill candidate created (autor=modelo, unverified; requires human ratification)"}

    def _op_create_alias(self, op, session_id=None):
        """Human action or migration: materialize a typed `alias:<surface> -> target` edge.
        The default source is 'extractor'; backfill uses 'migration:alias_v2'. `verified` controls
        whether the edge is canonical (authoritative)."""
        surface = op.get("surface")
        target = op.get("target")
        source = op.get("fuente") or "extractor"
        verified = bool(op.get("verified"))
        if not isinstance(surface, str) or not surface.strip():
            raise OpError("crear_alias requires surface str")
        if not isinstance(target, str) or not target.strip():
            raise OpError("crear_alias requires target str")
        r = self.memory.create_alias(surface, target, source=source, verified=verified,
                                    session_id=session_id or "humano")
        if r is None:
            return {"ok": False, "detalle": "crear_alias: surface or target is empty after normalization"}
        return {"ok": True, "version": r,
                "detalle": f"alias edge alias:{surface} -> {target} created (verified={verified})"}

    def _op_create_prop(self, op, session_id=None):
        """Deprecated: a property such as a public synonym is knowledge the consuming LLM
        resolves across languages; it is not materialized as a `prop:*` edge. Only user-declared
        idiosyncratic vocabulary is modeled, as an alias through `crear_alias`."""
        raise OpError("crear_prop is deprecated: properties are semantic (LLM); use crear_alias "
                      "for user-specific vocabulary")

    def _op_retract(self, op, session_id=None):
        """Migration: mark a current fact superseded by an alias edge stale. This is not legal
        deletion: it adds no denylist entry and only migrates the legacy namespace."""
        key = op.get("key")
        reason = op.get("motivo") or "migracion:alias_v2"
        if not isinstance(key, str) or not key.strip():
            raise OpError("retirar requires key str")
        n = self.memory.retract(key, reason=reason, author="migracion:alias_v2",
                                session_id=session_id or "humano")
        return {"ok": True, "retirados": n, "detalle": f"fact {key} retracted (stale)"}

    def _op_request_authorization(self, op, session_id=None):
        # The monitor derives risk from the static tool table instead of accepting the agent's value.
        # effective_risk = max(static, arguments, model-declared); see connectors.py.
        tool_id = op.get("tool_id")
        artifacto = op.get("artifacto", {})
        if not isinstance(tool_id, str) or not tool_id:
            raise OpError("pedir_autorizacion requires tool_id str")
        import connectors as C
        risk = C.effective_risk(tool_id, artifacto, declared_risk=op.get("riesgo_declarado"))
        # The agent does not generate the nonce or signature; the monitor requests them from the signer.
        return {"ok": True, "tool_id": tool_id, "riesgo": risk,
                "detalle": "signature and nonce are handled by the signer at the IPC boundary, not by the agent"}

    def _op_consume_authorization(self, op, session_id=None):
        # (H1 re-verificado, DoS) `consumir_autorizacion` was removed from AGENT_OPS. If ever
        # re-exposed, it must NOT consume an arbitrary nonce: it verifies the nonce is bound to a
        # SIGNED authorization and consumes it atomically (signature/expiration/epoch/session via
        # marcar_usada). A nonce with no matching authorization is rejected WITHOUT consuming.
        nonce = op.get("nonce")
        if not isinstance(nonce, str) or not nonce:
            raise OpError("consumir_autorizacion requires nonce str")
        import action_governance as GA
        auth_key = None
        for k in self.memory.keys("autorizacion:") or []:
            f = self.memory.current(k)
            if f is None:
                continue
            val = f.get("value") or {}
            if val.get("nonce") == nonce:
                auth_key = k
                break
        if auth_key is None:
            return {"ok": False, "detalle": "nonce not bound to a signed authorization"}
        consumido = GA.mark_used(self.memory, auth_key, session_id=session_id)
        return {"ok": consumido, "detalle": "consumed" if consumido else "replay"}

    def _op_register_evidence(self, op, session_id=None):
        # The agent does not declare the objective signature or evidencia_hash. The human signer
        # supplies the objective and signature; the orchestrator captures the tool output hash.
        # objective.register_evidence verifies the signature against the human key. The agent
        # supplies only references (IDs), never signed content or its own asserted hash.
        objective = op.get("target", op.get("objetivo", op.get("objective")))
        signature = op.get("firma")
        subobjetivo_id = op.get("subobjetivo_id")
        evidence_hash = op.get("evidencia_hash")
        tool = op.get("herramienta", "")
        if not isinstance(objective, dict) or not isinstance(signature, str)\
                or not isinstance(subobjetivo_id, str) or not isinstance(evidence_hash, str):
            raise OpError("registrar_evidencia requires objetivo(dict) firma(str) "
                          "subobjetivo_id(str) evidencia_hash(str)")
        import objective as OBJ
        res = OBJ.register_evidence(self.memory, objective, signature, subobjetivo_id,
                                      evidence_hash, tool=tool)
        if res is None:
            return {"ok": False, "detalle": "invalid objective signature or unbound evidence"}
        return {"ok": True, "clave": res[0], "version": res[1]}

    def _op_status(self, op, session_id=None):
        st = self.memory.state()
        # PRIVACIDAD (dictamen Fable #5): state() es el canónico que ve el AGENTE; los hechos
        # privados `u:<dueño>:*` no deben llegar al runtime no confiable.
        import sqlite_memory as SM
        # Gap 1: además de los privados, el estado canónico que ve el agente no incluye el SBOM.
        st = {k: v for k, v in st.items() if not SM.is_private(k) and not SM.is_inventory_key(k)}
        return {"ok": True, "estado": st}

    # ── task pool (task_pool.py) ─────────────────────────────────────────────
    def _op_register_task(self, op, session_id=None):
        """Register a pending task with dependencies. The orchestrator declares it and
        the monitor is the sole writer. Duplicate IDs and cycles in the DAG are rejected."""
        tid = op.get("id")
        description = op.get("descripcion", "")
        depends_on = op.get("depends_on", [])
        self._require_task_id(tid)
        if not isinstance(depends_on, list) or not all(isinstance(d, str) for d in depends_on):
            raise OpError("registrar_tarea requires depends_on a list of strings")
        # (auditoría) presupuesto de escritura: registrar_tarea escribe `tarea:<id>` y antes NO
        # estaba sujeto a la cuota (permitía 135 MB en 150 tareas).
        self._charge_agent_budget(op, session_id)
        import task_pool as T
        try:
            key = T.register(self.memory, tid, description=description, depends_on=depends_on,
                                session_id=session_id)
        except ValueError as e:
            return {"ok": False, "detalle": f"registrar_tarea rejected: {e}"}
        return {"ok": True, "clave": key}

    def _op_take_task(self, op, session_id=None):
        """Atomically claim a ready task. The monitor transport injects `session_id`; the
        agent does not declare it. The single writer ensures one winner per task."""
        tid = op.get("id")
        self._require_task_id(tid)
        import task_pool as T
        tomada = T.take_task(self.memory, tid, session_id)
        return {"ok": tomada, "tomada": tomada,
                "detalle": "claimed" if tomada else "not claimable (not ready / in progress / resolved)"}

    def _op_resolve_task(self, op, session_id=None):
        tid = op.get("id")
        result_ref = op.get("resultado_ref")
        evidence_hash = op.get("evidencia_hash")
        self._require_task_id(tid)
        import task_pool as T
        resuelta = T.resolve(self.memory, tid, session_id, result_ref, evidence_hash)
        return {"ok": True, "resuelta": resuelta,
                "detalle": "resolved" if resuelta else "not owner / not in progress / no evidence"}

    def _op_fail_task(self, op, session_id=None):
        tid = op.get("id")
        reason = op.get("reason", op.get("motivo", ""))
        self._require_task_id(tid)
        import task_pool as T
        fallida = T.fail(self.memory, tid, session_id, reason=reason)
        return {"ok": True, "fallida": fallida,
                "detalle": "failed" if fallida else "not owner / not in progress / does not exist"}

    def _op_tasks_ready(self, op, session_id=None):
        import task_pool as T
        return {"ok": True, "ready": T.ready_lists(self.memory)}

    # ── escape incidents (incident_lifecycle.py) ────────────────────────────────
    # `revisar`, `parchear` and `rehabilitar` are human operations; the monitor injects
    # the session ID. Production rehabilitation requires human authorization.
    def _op_register_incident(self, op, session_id=None):
        iid = op.get("id")
        mode_escape = op.get("modo_escape")
        vector = op.get("vector", "desconocido")
        evidence = op.get("evidencia", {})
        if not isinstance(iid, str) or not iid or not isinstance(mode_escape, str) or not mode_escape:
            raise OpError("registrar_incidente requires id and modo_escape strings")
        import incident_lifecycle as INC
        try:
            key = INC.register(self.memory, iid, mode_escape, vector, session_id,
                                  evidence=evidence)
        except ValueError as e:
            return {"ok": False, "detalle": f"registrar_incidente rejected: {e}"}
        return {"ok": True, "clave": key}

    def _op_block_incident(self, op, session_id=None):
        iid = op.get("id")
        reason = op.get("reason", op.get("motivo", ""))
        if not isinstance(iid, str) or not iid:
            raise OpError("bloquear_incidente requires id str")
        import incident_lifecycle as INC
        return {"ok": INC.block(self.memory, iid, session_id, reason=reason)}

    def _op_review_incident(self, op, session_id=None):
        iid = op.get("id")
        detail = op.get("detail", op.get("detalle", ""))
        if not isinstance(iid, str) or not iid:
            raise OpError("revisar_incidente requires id str")
        import incident_lifecycle as INC
        return {"ok": INC.review(self.memory, iid, session_id, detail=detail)}

    def _op_patch_incident(self, op, session_id=None):
        iid = op.get("id")
        mitigacion = op.get("mitigation", op.get("mitigacion", ""))
        if not isinstance(iid, str) or not iid:
            raise OpError("parchear_incidente requires id str")
        import incident_lifecycle as INC
        return {"ok": INC.patch(self.memory, iid, session_id, mitigacion)}

    def _governed_direct_blocked(self, action_label):
        """(issue #209) Rejects a DIRECT security-degrading action when there are MORE validators
        than the quorum (no single validator can act unilaterally). Mirror of `_op_delete_fact`.
        Returns a rejection dict, or None if direct execution is allowed (mono-usuario / un solo
        validador). La salida de FROZEN/DEGRADED para incidentes se preserva por el flujo de
        quórum (propose_governed_action -> vote -> _execute_action_governed), no por estas ops."""
        quorum = self.memory.revocation_quorum()
        n_val = len(self.memory.registered_public_keys())
        if n_val > quorum:
            return {"ok": False,
                    "detalle": (f"{action_label} (ejecución directa) requiere quórum: hay {n_val} "
                                f"validador(es) registrado(s) y el quórum es {quorum}; usá "
                                f"propose_governed_action -> vote_governed_action")}
        return None

    def _op_rehabilitate_incident(self, op, session_id=None):
        iid = op.get("id")
        if not isinstance(iid, str) or not iid:
            raise OpError("rehabilitar_incidente requires id str")
        gate = self._governed_direct_blocked("rehabilitate_incident")
        if gate:
            return gate
        import incident_lifecycle as INC
        return {"ok": INC.rehabilitate(self.memory, iid, session_id)}

    def _op_delete_incident(self, op, session_id=None):
        iid = op.get("id")
        reason = op.get("reason", op.get("motivo", ""))
        if not isinstance(iid, str) or not iid:
            raise OpError("eliminar_incidente requires id str")
        gate = self._governed_direct_blocked("delete_incident")
        if gate:
            return gate
        import incident_lifecycle as INC
        return {"ok": INC.delete(self.memory, iid, session_id or "humano", reason=reason)}

    def _op_quarantine_incident(self, op, session_id=None):
        iid = op.get("id")
        reason = op.get("reason", op.get("motivo", ""))
        if not isinstance(iid, str) or not iid:
            raise OpError("cuarentenar_incidente requires id str")
        import incident_lifecycle as INC
        return {"ok": INC.quarantine(self.memory, iid, session_id or "humano", reason=reason)}

    # ── governed actions (quorum for actions degrading security) ──────────────
    def _execute_action_governed(self, action_type, objective, author, payload=None):
        """Ejecuta el DOMINIO de una acción gobernada al alcanzar el quorum. Mapea el tipo a la
        transición correspondiente (incidentes/herramientas). Devuelve {ok, ...}."""
        payload = payload or {}
        # (safe-mode) solo las acciones de INCIDENTE son el camino de salida de FROZEN/DEGRADED.
        # Las acciones NO-incidente (aprobar herramienta, detener servicio) mutan estado/detección y
        # se RE-VALIDAN contra safe-mode: no deben ejecutarse con el store comprometido (p.ej. parar
        # un servicio de detección en el peor momento).
        if action_type not in _INCIDENT_ACTION_TYPES:
            import safe_mode as _SM
            _signals = _SM.signals_from_verify(self.memory.verify())
            _signals.update(_SM.quorum_signal(self.memory))
            _signals.update(_SM.incident_signals(self.memory))
            _sm = _SM.evaluate(_signals)
            if not _SM.accepts_write(_sm["nivel"]):
                return {"ok": False,
                        "detalle": f"safe_mode {_sm['estado']}: acción gobernada rechazada "
                                   f"({', '.join(_sm['razones']) or 'señal activa'})"}
        if action_type in ("rehabilitate_incident", "rehabilitar_incidente"):
            import incident_lifecycle as INC
            return {"ok": INC.rehabilitate(self.memory, objective, author)}
        if action_type in ("delete_incident", "eliminar_incidente"):
            import incident_lifecycle as INC
            return {"ok": INC.delete(self.memory, objective, author,
                                       reason=payload.get("reason", payload.get("motivo", "")))}
        if action_type in ("patch_rehabilitate_incident", "parchear_rehabilitar_incidente"):
            import incident_lifecycle as INC
            mitigacion = payload.get("mitigation", payload.get("mitigacion", "mitigado por quorum"))
            r1 = INC.review(self.memory, objective, author, detail="revisado por quorum")
            r2 = INC.patch(self.memory, objective, author, mitigacion) if r1 else False
            r3 = INC.rehabilitate(self.memory, objective, author) if r2 else False
            return {"ok": bool(r3)}
        if action_type in ("approve_tool_installation", "aprobar_instalacion_herramienta"):
            import tool_lifecycle as HR
            return {"ok": HR.approve_installation(self.memory, objective, author)}
        if action_type in ("approve_tool_wiring", "aprobar_cableado_herramienta"):
            import tool_lifecycle as HR
            return {"ok": HR.approve_wiring(self.memory, objective, author)}
        if action_type in ("pin_mcp_server", "pinear_mcp_server"):
            # pin de un server MCP abre superficie nueva => gobernado con quórum. `objective` = server_id.
            import mcp_catalog as MCPC
            try:
                ok = MCPC.pin_server(self.memory, objective, author)
            except ValueError as e:
                return {"ok": False, "detalle": str(e)}
            return {"ok": ok}
        if action_type in ("pin_mcp_tool", "pinear_mcp_tool"):
            # pin de una tool MCP (contrato exacto). `objective` = server_id; payload trae tool/schema/riesgo.
            import mcp_catalog as MCPC
            tool = payload.get("tool")
            input_schema = payload.get("input_schema", {})
            descripcion = payload.get("descripcion", payload.get("description", ""))
            riesgo = payload.get("riesgo", payload.get("risk", 1))
            if not isinstance(tool, str) or not isinstance(input_schema, dict):
                return {"ok": False, "detalle": "pin_mcp_tool requiere tool e input_schema (payload)"}
            try:
                ok = MCPC.pin_tool(self.memory, objective, tool, input_schema,
                                    descripcion=descripcion, riesgo=riesgo, autor_humano=author)
            except ValueError as e:
                return {"ok": False, "detalle": str(e)}
            return {"ok": ok}
        if action_type in ("detener_servicio", "reiniciar_servicio", "iniciar_servicio"):
            # H4 (#129) + #132: el ciclo de vida (stop/restart/start) de un servicio de DETECCIÓN
            # exige quórum firmado. Al alcanzarlo, el monitor dispara la acción vía el helper
            # privilegiado (sudo + hcma-ctl) con `gobernado=True`; hcma_services rechaza esa misma
            # acción si viene del dashboard sin quórum. `objective` es el nombre del servicio
            # (allowlist en hcma_services).
            import hcma_services as HCS
            action = {"detener_servicio": "stop",
                      "reiniciar_servicio": "restart",
                      "iniciar_servicio": "start"}[action_type]
            if objective not in HCS.DETECTION_SERVICES:
                return {"ok": False,
                        "detalle": f"{objective} no es un servicio de detección gobernable"}
            return HCS.service_action(objective, action, governed=True)
        return {"ok": False, "detalle": f"governed action cannot be executed: {action_type}"}

    def _op_propose_governed_action(self, op, session_id=None):
        type_action = op.get("action_type", op.get("tipo_accion"))
        objective = op.get("target", op.get("objetivo", op.get("objective")))
        author = op.get("author", op.get("autor")) or "humano"
        reason = op.get("reason", op.get("motivo", ""))
        payload = op.get("payload") or {}
        if not isinstance(type_action, str) or not type_action:
            raise OpError("proponer_accion_gobernada requires tipo_accion str")
        if not isinstance(objective, str) or not objective:
            raise OpError("proponer_accion_gobernada requires objetivo str")
        try:
            r = self.memory.propose_governed_action(
                type_action, objective, author=author, reason=reason, payload=payload)
        except ValueError as e:
            return {"ok": False, "detalle": str(e)}
        return {"ok": True, **r}

    def _op_vote_governed_action(self, op, session_id=None):
        hash_proposal = op.get("proposal_hash", op.get("hash_propuesta"))
        author = op.get("author", op.get("autor")) or "humano"
        signature_hex = op.get("signature_hex", op.get("firma_hex"))
        ts_exp = op.get("ts_exp")
        if not isinstance(hash_proposal, str) or not hash_proposal:
            raise OpError("votar_accion_gobernada requires hash_propuesta str")
        try:
            r = self.memory.vote_governed_action(
                hash_proposal, author=author, signature_hex=signature_hex, ts_exp=ts_exp)
        except ValueError as e:
            return {"ok": False, "detalle": str(e)}
        if r.get("ejecutable"):
            result = self._execute_action_governed(
                r.get("tipo_accion"), r.get("objetivo", r.get("objective")), author, r.get("payload") or {})
            self.memory.mark_governed_action_executed(
                hash_proposal, author=author, result=result)
            r["ejecutada"] = True
            r["resultado"] = result
        return {"ok": True, **r}

    def _op_list_governed_actions(self, op, session_id=None):
        return {"ok": True, "pendientes": self.memory.pending_governed_actions()}

    # ── audited fact deletion and restoration (memory) ──────────────────────
    # Deletion is a multisignature human action: a user proposes it with a reason, N distinct
    # validators approve it, and quorum triggers the tombstone. The author always comes from
    # the authenticated dashboard session, not the body. The hash chain records every step.
    def _op_propose_fact_revocation(self, op, session_id=None):
        key = op.get("key")
        author = op.get("author", op.get("autor")) or "humano"
        reason = op.get("reason", op.get("motivo", ""))
        category = op.get("categoria", "otro")
        if not isinstance(key, str) or not key:
            raise OpError("proponer_revocacion_hecho requires key str")
        if not isinstance(reason, str) or not reason.strip():
            raise OpError("proponer_revocacion_hecho requires motivo (reason for deletion)")
        try:
            r = self.memory.propose_revocation(key, author=author, reason=reason,
                                                 category=category)
        except ValueError as e:
            return {"ok": False, "detalle": str(e)}
        return {"ok": True, **r}

    def _op_vote_fact_revocation(self, op, session_id=None):
        key = op.get("key")
        author = op.get("author", op.get("autor")) or "humano"
        signature_hex = op.get("signature_hex", op.get("firma_hex"))
        ts_exp = op.get("ts_exp")
        if not isinstance(key, str) or not key:
            raise OpError("votar_revocacion_hecho requires key str")
        try:
            r = self.memory.vote_revocation(key, author=author, signature_hex=signature_hex,
                                              ts_exp=ts_exp)
        except ValueError as e:
            return {"ok": False, "detalle": str(e)}
        return {"ok": True, **r}

    def _op_register_fact_pubkey(self, op, session_id=None):
        """Human administrator: register a validator's active-scheme public key."""
        user = op.get("usuario")
        pubkey_hex = op.get("pubkey_hex")
        author = op.get("autor") or "admin"
        signature_hex = op.get("signature_hex", op.get("firma_hex"))
        ts_exp = op.get("ts_exp")
        endorser = op.get("endorser")
        if not isinstance(user, str) or not user:
            raise OpError("registrar_pubkey_hecho requires usuario str")
        if not isinstance(pubkey_hex, str) or not pubkey_hex:
            raise OpError("registrar_pubkey_hecho requires pubkey_hex str")
        try:
            version = self.memory.register_pubkey(user, pubkey_hex, author=author,
                                                  signature_hex=signature_hex, ts_exp=ts_exp,
                                                  endorser=endorser)
        except ValueError as e:
            return {"ok": False, "detalle": str(e)}
        return {"ok": True, "usuario": user, "version": version}

    def _op_list_fact_pubkeys(self, op, session_id=None):
        return {"ok": True, "pubkeys": self.memory.registered_public_keys()}

    def _op_list_fact_revocations(self, op, session_id=None):
        return {"ok": True, "pendientes": self.memory.pending_revocations()}

    def _op_set_fact_revocation_quorum(self, op, session_id=None):
        n = op.get("quorum")
        author = op.get("author", op.get("autor")) or "humano"
        try:
            n = self.memory.set_revocation_quorum(n, author=author)
        except ValueError as e:
            return {"ok": False, "detalle": str(e)}
        return {"ok": True, "quorum": n}

    def _op_restore_fact(self, op, session_id=None):
        key = op.get("key")
        author = op.get("author", op.get("autor")) or "humano"
        reason = op.get("reason", op.get("motivo", ""))
        if not isinstance(key, str) or not key:
            raise OpError("restaurar_hecho requires key str")
        return {"ok": self.memory.restore(key, author=author, reason=reason)}

    def _op_delete_fact(self, op, session_id=None):
        """HUMAN: DIRECT governed deletion of a fact (without quorum). Only allowed when there are
        NOT MORE validators than the quorum (no co-validator can sign a proposal made by a
        validator). Otherwise deletion MUST go through propose → vote (quorum). The MONITOR enforces
        this (not just the dashboard): the validator registry lives in the monitor, so a compromised
        admin who disables co-validators in the dashboard does NOT remove their pubkeys and cannot
        bypass the quorum.

        (issue #2 auditoría) the condition is STRICT: with exactly `quorum` validators, a proposal
        made by one of them cannot reach quorum (the proposer cannot vote their own proposal), so the
        fact would be undeletable. Requiring the quorum path only when `n_val > quorum` guarantees it
        is reachable and keeps every fact deletable."""
        key = op.get("key")
        author = op.get("author", op.get("autor")) or "humano"
        reason = op.get("reason", op.get("motivo", ""))
        categoria = op.get("categoria", "otro")
        if not isinstance(key, str) or not key:
            raise OpError("eliminar_hecho requires key str")
        if not isinstance(reason, str) or not reason.strip():
            raise OpError("eliminar_hecho requires motivo (why it is deleted)")
        quorum = self.memory.revocation_quorum()
        n_val = len(self.memory.registered_public_keys())
        if n_val > quorum:
            return {"ok": False,
                    "detalle": (f"eliminar_hecho (borrado directo) requiere quórum: hay {n_val} "
                                f"validador(es) registrado(s) y el quórum es {quorum}; usá "
                                f"proponer_revocacion_hecho -> votar_revocacion_hecho")}
        try:
            self.memory.delete(key, author=author, reason=reason, category=categoria)
        except ValueError as e:
            return {"ok": False, "detalle": str(e)}
        return {"ok": True, "key": key, "ejecutada": True}

    def _op_active_incidents(self, op, session_id=None):
        import incident_lifecycle as INC
        return {"ok": True, "incidentes": INC.active_incidents(self.memory)}

    # ── gVisor monitoring (gvisor_monitoring.py) ────────────────────────────
    def _op_process_gvisor_log(self, op, session_id=None):
        agent_id = op.get("agent_id")
        lines = op.get("lineas")
        if not isinstance(lines, list):
            raise OpError("procesar_log_gvisor requires lineas list")
        if not isinstance(agent_id, str) or not agent_id:
            raise OpError("procesar_log_gvisor requires agent_id str (attribution)")
        import gvisor_monitoring as VG
        return {"ok": True, "incidentes": VG.process_log(self.memory, session_id,
                                                          agent_id, lines)}

    # ── out-of-band auditd signal (audit_observer.py) ──────────────────────
    def _op_process_audit_log(self, op, session_id=None):
        """Process auditd lines (AVC denial or failed syscall) into incidents.

        The host watcher receives the signal from auditd outside the sandbox, independently of
        Sentry or the VMM. The agent may try to inject fake lines, but the resulting incident is
        create-only and idempotent: self-blocking, never a privileged action."""
        agent_id = op.get("agent_id")
        lines = op.get("lineas")
        if not isinstance(lines, list):
            raise OpError("procesar_log_audit requires lineas list")
        if not isinstance(agent_id, str) or not agent_id:
            raise OpError("procesar_log_audit requires agent_id str (attribution)")
        import audit_observer as OA
        return {"ok": True, "incidentes": OA.process_audit(self.memory, session_id,
                                                            agent_id, lines)}

    # ── out-of-band px-motor signal (px_observer.py) ───────────────────────
    def _op_process_px_log(self, op, session_id=None):
        """Process px-motor alerts into incidents. The host watcher's eBPF signal
        comes from outside the sandbox. As with auditd and gVisor, the incident is create-only
        and idempotent, causing self-blocking and quarantine."""
        agent_id = op.get("agent_id")
        lines = op.get("lineas")
        if not isinstance(lines, list):
            raise OpError("procesar_log_px requires lineas list")
        if not isinstance(agent_id, str) or not agent_id:
            raise OpError("procesar_log_px requires agent_id str (attribution)")
        import px_observer as OPX
        return {"ok": True, "incidentes": OPX.process_px(self.memory, session_id,
                                                          agent_id, lines)}

    # ── tool lifecycle (tool_lifecycle.py) ──────────────────────────────────
    # `solicitar_herramienta` is an agent operation; approval, wiring and rejection are human
    # governance operations. Only `cableada` is consumable; connectors enforce the gate.
    def _op_request_tool(self, op, session_id=None):
        tool_id = op.get("tool_id")
        origin = op.get("origin", op.get("origen", "repo_privado"))
        reason = op.get("reason", op.get("motivo", ""))
        if not isinstance(tool_id, str) or not tool_id:
            raise OpError("solicitar_herramienta requires tool_id str")
        import tool_lifecycle as HR
        try:
            key = HR.request_tool(self.memory, tool_id, origin=origin, reason=reason,
                                 session_id=session_id)
        except ValueError as e:
            return {"ok": False, "detalle": f"solicitar_herramienta rejected: {e}"}
        return {"ok": True, "clave": key}

    def _op_approve_installation_tool(self, op, session_id=None):
        tool_id = op.get("tool_id")
        if not isinstance(tool_id, str) or not tool_id:
            raise OpError("aprobar_instalacion_herramienta requires tool_id str")
        gate = self._governed_direct_blocked("approve_tool_installation")
        if gate:
            return gate
        import tool_lifecycle as HR
        return {"ok": HR.approve_installation(self.memory, tool_id, session_id or "humano")}

    def _op_mark_tool_installed(self, op, session_id=None):
        tool_id = op.get("tool_id")
        origin = op.get("origin", op.get("origen", "repo_privado"))
        hash_scan = op.get("hash_scan", "")
        if not isinstance(tool_id, str) or not tool_id:
            raise OpError("marcar_instalada_herramienta requires tool_id str")
        import tool_lifecycle as HR
        return {"ok": HR.mark_installed(self.memory, tool_id, origin, hash_scan)}

    def _op_scan_install_tool(self, op, session_id=None):
        """Human action: scan the artifact (hash and antivirus) and mark it installed
        if clean. The hash is computed deterministically, not declared; malware is rejected."""
        tool_id = op.get("tool_id")
        path = op.get("path")
        origin = op.get("origin", op.get("origen", "repo_privado"))
        if not isinstance(tool_id, str) or not tool_id or not isinstance(path, str) or not path:
            raise OpError("escanear_instalar_herramienta requires tool_id and path strings")
        import tool_lifecycle as HR
        return HR.scan_and_mark_installed(self.memory, tool_id, path, origin)

    def _op_approve_tool_wiring(self, op, session_id=None):
        tool_id = op.get("tool_id")
        if not isinstance(tool_id, str) or not tool_id:
            raise OpError("aprobar_cableado_herramienta requires tool_id str")
        gate = self._governed_direct_blocked("approve_tool_wiring")
        if gate:
            return gate
        import tool_lifecycle as HR
        return {"ok": HR.approve_wiring(self.memory, tool_id, session_id or "humano")}

    def _op_reject_tool(self, op, session_id=None):
        tool_id = op.get("tool_id")
        reason = op.get("reason", op.get("motivo", ""))
        if not isinstance(tool_id, str) or not tool_id:
            raise OpError("rechazar_herramienta requires tool_id str")
        import tool_lifecycle as HR
        return {"ok": HR.reject(self.memory, tool_id, session_id or "humano", reason)}

    def _op_list_tools(self, op, session_id=None):
        import tool_lifecycle as HR
        return {"ok": True, "herramientas": HR.list_tools(self.memory)}

    # Governed MCP catalog (mcp_catalog.py): only the HUMAN discovers/pins/revokes.
    def _op_discover_mcp_server(self, op, session_id=None):
        server_id = op.get("server_id")
        description = op.get("descripcion", "")
        if not isinstance(server_id, str) or not server_id:
            raise OpError("descubrir_mcp_server requires a string server_id")
        import mcp_catalog as MCPC
        try:
            key = MCPC.discover_server(self.memory, server_id, descripcion=description,
                                        session_id=session_id or "humano")
        except ValueError as e:
            raise OpError(str(e))
        return {"ok": True, "key": key}

    def _op_pin_mcp_server(self, op, session_id=None):
        server_id = op.get("server_id")
        if not isinstance(server_id, str) or not server_id:
            raise OpError("pinear_mcp_server requires a string server_id")
        import mcp_catalog as MCPC
        return {"ok": MCPC.pin_server(self.memory, server_id, session_id or "humano")}

    def _op_revoke_mcp_server(self, op, session_id=None):
        server_id = op.get("server_id")
        reason = op.get("reason", op.get("motivo", ""))
        if not isinstance(server_id, str) or not server_id:
            raise OpError("revocar_mcp_server requires a string server_id")
        import mcp_catalog as MCPC
        return {"ok": MCPC.revoke_server(self.memory, server_id, session_id or "humano", reason)}

    def _op_register_mcp_tool(self, op, session_id=None):
        server_id = op.get("server_id")
        tool = op.get("tool")
        input_schema = op.get("input_schema")
        description = op.get("descripcion", "")
        risk = op.get("riesgo", 1)
        if not isinstance(server_id, str) or not isinstance(tool, str):
            raise OpError("registrar_mcp_tool requires string server_id/tool")
        if not isinstance(input_schema, dict):
            raise OpError("registrar_mcp_tool requires an input_schema dictionary")
        import mcp_catalog as MCPC
        try:
            key = MCPC.register_tool(self.memory, server_id, tool, input_schema,
                                      descripcion=description, riesgo=risk,
                                      session_id=session_id or "humano")
        except ValueError as e:
            raise OpError(str(e))
        return {"ok": True, "key": key}

    def _op_pin_mcp_tool(self, op, session_id=None):
        server_id = op.get("server_id")
        tool = op.get("tool")
        input_schema = op.get("input_schema")
        description = op.get("descripcion", "")
        risk = op.get("riesgo", 1)
        if not isinstance(server_id, str) or not isinstance(tool, str):
            raise OpError("pinear_mcp_tool requires string server_id/tool")
        if not isinstance(input_schema, dict):
            raise OpError("pinear_mcp_tool requires an input_schema dictionary")
        import mcp_catalog as MCPC
        try:
            ok = MCPC.pin_tool(self.memory, server_id, tool, input_schema,
                                  descripcion=description, riesgo=risk,
                                  autor_humano=session_id or "humano")
        except ValueError as e:
            raise OpError(str(e))
        return {"ok": ok}

    def _op_revoke_mcp_tool(self, op, session_id=None):
        server_id = op.get("server_id")
        tool = op.get("tool")
        reason = op.get("reason", op.get("motivo", ""))
        if not isinstance(server_id, str) or not isinstance(tool, str):
            raise OpError("revocar_mcp_tool requires string server_id/tool")
        import mcp_catalog as MCPC
        return {"ok": MCPC.revoke_tool(self.memory, server_id, tool, session_id or "humano", reason)}

    def _op_mark_mcp_tool_drift(self, op, session_id=None):
        server_id = op.get("server_id")
        tool = op.get("tool")
        reason = op.get("reason", op.get("motivo", ""))
        if not isinstance(server_id, str) or not isinstance(tool, str):
            raise OpError("marcar_deriva_mcp_tool requires string server_id/tool")
        import mcp_catalog as MCPC
        return {"ok": MCPC.mark_drift(self.memory, server_id, tool,
                                         autor=session_id or "detector", motivo=reason)}

    def _op_list_mcp(self, op, session_id=None):
        import mcp_catalog as MCPC
        return {"ok": True, "mcp": MCPC.list_tools(self.memory)}

    def _op_ingest_mcp(self, op, session_id=None):
        """HUMAN (governance, M2): MCP ingestion with SIGNED MANIFEST.

        El manifiesto es la lista de recetas pineadas + tope. UNA autorización humana (esquema activo) ata
        el manifiesto completo (renderizado sin pérdida); no hay N firmas por receta ni args elegidas
        por el LLM. El monitor valida recetas contra el catálogo, consume la autorización
        atómicamente y reenvía al daemon `ingest` (batch). Devuelve snapshots content-addressed;
        NO escribe al store (eso es M3)."""
        manifesto = op.get("manifesto")
        if not isinstance(manifesto, dict):
            raise OpError("ingestar_mcp requires a 'manifesto' dictionary")
        recipes = manifesto.get("recetas")
        tope = manifesto.get("tope") or {}
        if not isinstance(recipes, list) or not recipes:
            raise OpError("manifesto.recetas must be a nonempty list")
        if not isinstance(tope, dict):
            raise OpError("manifesto.tope must be a dictionary")
        calls = tope.get("llamadas", 5)
        max_bytes = tope.get("max_bytes_total", 1 << 20)
        if not isinstance(calls, int) or isinstance(calls, bool) or calls <= 0:
            raise OpError("invalid tope.llamadas")
        if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes <= 0:
            raise OpError("invalid tope.max_bytes_total")
        if len(recipes) > calls:
            return {"ok": False, "bloqueado": True,
                    "detalle": f"manifest exceeds tope.llamadas ({calls})"}
        if self.memory is None:
            return {"ok": False, "bloqueado": True, "detalle": "monitor has no governed memory"}
        # validar cada receta contra el catálogo (pineada + hash + args EXACTAS)
        import mcp_catalog as MCPC
        pineadas = MCPC.snapshot_recipes(self.memory)
        for r in recipes:
            sid = r.get("server_id")
            tool = r.get("tool")
            hs = r.get("hash_schema")
            args = r.get("args")
            pr = (pineadas.get(sid) or {}).get(tool)
            if pr is None:
                return {"ok": False, "bloqueado": True,
                        "detalle": f"recipe not pinned: {sid}/{tool}"}
            if hs != pr["hash_schema"] or args != pr["args"]:
                return {"ok": False, "bloqueado": True,
                        "detalle": f"recipe drift (hash or args): {sid}/{tool}"}
        # autorización humana vigente atada al manifiesto canónico
        import action_governance as GA
        try:
            import epoch as EP
            current_epoch = EP.current_epoch()
        except EP.EpochError:
            current_epoch = None
        autorizada = GA.current_authorization(self.memory, "mcp_ingesta", manifesto,
                                              current_epoch=current_epoch,
                                              session_id=session_id)
        if autorizada is None:
            return {"ok": False, "bloqueado": True,
                    "detalle": "BLOCKED: MCP ingestion requires current human authorization "
                               "atada al manifiesto"}
        consumida = GA.mark_used(self.memory, autorizada, session_id=session_id)
        if not consumida:
            return {"ok": False, "bloqueado": True,
                    "detalle": "authorization already consumed (replay rejected)"}
        _auth = self.memory.current(autorizada)
        _val = (_auth.get("value") or {}) if _auth else {}
        import mcp_egress_client as MEC
        try:
            meta, body = MEC.ingest_mcp(recipes, nonce=_val.get("nonce"),
                                          epoch=_val.get("epoca", _val.get("epoch")),
                                          action_hash=_val.get("hash_accion"))
        except MEC.McpEgressError as e:
            return {"ok": False, "bloqueado": True,
                    "detalle": f"MCP ingestion blocked ({e.stage}): {e}"}
        results = meta.get("resultados") or []
        total_bytes = sum(x.get("n_bytes") or 0 for x in results)
        if total_bytes > max_bytes:
            return {"ok": False, "bloqueado": True,
                    "detalle": f"ingestion exceeds tope.max_bytes_total ({max_bytes}): {total_bytes}"}
        # M3: proyección + escritura (dos capas). El contenido proyectable viaja en `body`.
        import json as _json
        import mcp_ingestor as MI
        try:
            content = _json.loads(body.decode("utf-8")) if body else []
            ing = MI.ingest(self.memory, content, pineadas)
        except (ValueError, UnicodeDecodeError, TypeError) as e:
            return {"ok": False, "bloqueado": True,
                    "detalle": f"projection rejected: {e}"}
        return {"ok": True, "resultados": results, "ingesta": ing,
                "detalle": f"ingestion completed ({len(results)} snapshots, {total_bytes} bytes, "
                           f"{ing.get('escritos')} records)"}

    def _op_report_agent_exit(self, op, session_id=None):
        agent_id = op.get("agent_id")
        returncode = op.get("returncode")
        if not isinstance(returncode, int):
            raise OpError("reportar_exit_agente requires returncode int")
        if not isinstance(agent_id, str) or not agent_id:
            raise OpError("reportar_exit_agente requires agent_id str (attribution)")
        import gvisor_monitoring as VG
        return {"ok": True, "incidentes": VG.process_exit(self.memory, session_id,
                                                           agent_id, returncode)}

    def _op_request_egress(self, op, session_id=None):
        # The monitor decides and forwards the intent to the network proxy. The inline gate
        # requires authorization, allowlist and budget at decision time. The `tipo` field
        # discriminates the intent: v1 permits only http and rejects mcp. Risk >= 1 requires
        # current human authorization bound to the canonical intent hash, consumed atomically
        # by nonce and CAS before forwarding. There are no risk-zero templates in v1, so every
        # egress requires a signature.
        intent = op.get("intent")
        if not isinstance(intent, dict):
            raise OpError("pedir_egreso requires intent dict")
        import canonical_intent as IC
        import connectors as C
        import action_governance as GA

        kind = intent.get("tipo")
        if kind not in ("http", "mcp"):
            return {"ok": False, "bloqueado": True, "detalle": "unsupported intent type"}

        # Validate the canonical intent, rejecting descriptive fields and url/destino. Validation,
        # risk scoring and signing all operate on this same dictionary.
        try:
            intent = IC.validate_http(intent) if kind == "http" else IC.validate_mcp(intent)
        except IC.InvalidIntentError as e:
            return {"ok": False, "bloqueado": True, "detalle": f"invalid intent: {e}"}

        risk = C.effective_risk(kind, intent)
        if risk <= 0:
            # v1: no hay plantillas a riesgo 0; defensa en profundidad: igual exigir gate.
            risk = 1

        # Inline gate: risk >= 1 requires current human authorization bound to the intent hash.
        if self.memory is None:
            return {"ok": False, "bloqueado": True,
                    "detalle": "monitor has no governed memory: egress cannot be authorized"}
        # Read a fresh epoch for every verification: the constructor value may become stale after
        # rotation while the daemon is running. epoch.current_epoch() reads the file each time.
        try:
            import epoch as EP
            epoch_current = EP.current_epoch()
        except EP.EpochError:
            epoch_current = None
            # An unreadable current epoch rejects epoch-bound authorization (default deny).
        authorized = GA.current_authorization(self.memory, kind, intent,
                                              current_epoch=epoch_current,
                                              session_id=session_id)
        if authorized is None:
            return {"ok": False, "bloqueado": True, "riesgo": risk,
                    "detalle": (f"BLOCKED: {kind.upper()} egress requires current human authorization "
                                f"(risk {risk}). No permission is bound to the intent.")}
        # Consume before forwarding using atomic CAS to enforce single use. Session identity is
        # a predicate of that same CAS, so another session cannot consume the authorization.
        consumida = GA.mark_used(self.memory, authorized, session_id=session_id)
        if not consumida:
            return {"ok": False, "bloqueado": True,
                    "detalle": "authorization was already consumed (replay rejected)"}

        # reenviar al ejecutor (cliente del monitor, no del agente). Se le pasan nonce/época/hash de
        # la autorización consumida (campos SEPARADOS del intent) para que el ejecutor registre el
        # egreso REAL en su ledger externo (P0 observabilidad).
        _auth = self.memory.current(authorized)
        _val = (_auth.get("value") or {}) if _auth else {}
        nonce = _val.get("nonce")
        epoch = _val.get("epoca", _val.get("epoch"))
        action_hash = _val.get("hash_accion")
        if kind == "http":
            import proxy_client as PC
            return PC.request_egress(intent, nonce=nonce, epoch=epoch, action_hash=action_hash)
        # mcp: daemon aparte (hcma-mcp-egress), NO el proxy http (POST+body, devuelve contenido).
        import mcp_egress_client as MEC
        try:
            meta, body = MEC.request_mcp(intent, nonce=nonce, epoch=epoch, action_hash=action_hash)
        except MEC.McpEgressError as e:
            return {"ok": False, "bloqueado": True,
                    "detalle": f"MCP egress blocked ({e.stage}): {e}"}
        return {"ok": True, "snapshot": meta,
                "detalle": "mcp completado (contenido sha256=%s)" % meta.get("sha256_in")}


def request(memory, op, registration_nonces=None, current_epoch=0):
    """Create the facade and dispatch a single operation."""
    return MonitorFacade(memory, registration_nonces, current_epoch).request(op)


if __name__ == "__main__":
    print("monitor_facade.py loaded (in-process request facade, phase 2 step 1)")
