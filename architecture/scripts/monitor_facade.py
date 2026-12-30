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
import time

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
from hcma._core.agent_policy import AGENT_RESERVED_NAMESPACES, _norm_key_guard, agent_key_violation, key_hygiene_violation  # noqa: E402, F401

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

# (anti-oracle I13) umbral global de sondeos del agente contra una key revocada antes de escalar
# a incidente vector='contaminacion' (safe_mode DEGRADED). Independiente de rotación de session_id.
REVOKED_PROBE_INCIDENT_THRESHOLD = int(os.environ.get("HCMA_REVOKED_PROBE_THRESHOLD", "5"))

# (perf/DoS) intervalo máximo entre barridos completos verify(full=True) cuando el tráfico pasa
# exclusivamente por MonitorFacade. Cualquier mutación SQL fuera de banda (conn.total_changes o
# PRAGMA data_version) o acción de alto riesgo fuerza full=True de inmediato.
FULL_VERIFY_INTERVAL_S = float(os.environ.get("HCMA_MONITOR_FULL_VERIFY_INTERVAL_S", "300"))
_HIGH_RISK_FULL_VERIFY_OPS = frozenset({
    "eliminar_hecho", "votar_revocacion_hecho",
    "restaurar_hecho", "set_quorum_revocacion_hecho",
    "registrar_pubkey_hecho",
})

# (gobernanza del intent) `intent` declara la intención del write sobre una key revocada:
# 'supersede' (valor nuevo, permitido) o 'relearn' (mismo contenido re-dicho, rechazado).
# Es un campo EXCLUSIVO del canal de gobernanza (humano); el agente no puede declararlo.
VALID_INTENT = {"supersede", "relearn"}

# `pedir_egreso` usa el campo `intent` para el intent de EGRESO (dict), NO para supersede/relearn.
# Para CUALQUIER otra op, un `intent` presente es la declaración gobernanza (o un intento de
# colarla desde el agente) y debe pasar el gate de gobernanza. (colisión de campo resuelta.)
_INTENT_EGRESS_OPS = {"pedir_egreso"}

from _monitor_ops_base import (  # noqa: E402, F401
    _INCIDENT_ACTION_TYPES,
    OpError,
    _slug_skill,
)
from _monitor_ops_incidents import _MonitorIncidentOpsMixin  # noqa: E402
from _monitor_ops_memory_gov import _MonitorMemoryGovOpsMixin  # noqa: E402
from _monitor_ops_quarantine import _MonitorQuarantineOpsMixin  # noqa: E402
from _monitor_ops_tools_mcp import _MonitorToolsMcpOpsMixin  # noqa: E402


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
    'ratificar_skill': '_op_ratify_skill',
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
    'registrar_verificador': '_op_register_verifier',
    'rotar_verificador': '_op_rotate_verifier',
    'revocar_verificador': '_op_revoke_verifier',
    'register_verifier': '_op_register_verifier',
    'rotate_verifier': '_op_rotate_verifier',
    'revoke_verifier': '_op_revoke_verifier',
    'registrar_fuente': '_op_register_source',
    'revocar_fuente': '_op_revoke_source',
    'register_source': '_op_register_source',
    'revoke_source': '_op_revoke_source',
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
    # verificadores del Carril determinista (aliases canónicos en inglés; legados en español mapean
    # al MISMO handler). La spec Lean modela el conjunto legado (español): registrar_verificador, etc.
    "registrar_verificador": "register_verifier",
    "rotar_verificador": "rotate_verifier",
    "revocar_verificador": "revoke_verifier",
    # Carril 2: fuentes preregistradas (independence_class 'source:<id>')
    "registrar_fuente": "register_source",
    "revocar_fuente": "revoke_source",
    # Gobernanza de skills (#295): ratificación humana de skill candidata
    "ratificar_skill": "ratify_skill",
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



class MonitorFacade(
    _MonitorMemoryGovOpsMixin,
    _MonitorIncidentOpsMixin,
    _MonitorToolsMcpOpsMixin,
    _MonitorQuarantineOpsMixin,
):
    """In-process monitor facade. The agent runtime uses only `request(op)`."""

    def __init__(self, memory, registration_nonces=None, current_epoch=0):
        self.memory = memory
        self.registration_nonces = registration_nonces
        self.current_epoch = current_epoch
        # Cuota de escritura del agente por sesión (issue #122): contador en memoria del monitor.
        self._agent_write_budget = {}  # session_id -> {"bytes": int, "ops": int}
        # Sondeos del agente contra claves revocadas (I13): global por key para cubrir rotación de sesión.
        self._revoked_key_probes = {}  # key -> int
        # Watermark de verificación incremental O(delta) por operación.
        self._verify_wm = None
        self._last_full_verify_ts = 0.0
        self._expected_conn_markers = None

    def _conn_markers(self):
        c = getattr(self.memory, "conn", None)
        if c is None:
            return None
        dv = c.execute("PRAGMA data_version").fetchone()[0]
        return (c.total_changes, dv)

    def _sync_conn_markers(self):
        self._expected_conn_markers = self._conn_markers()

    def _verify_for_request(self, kind):
        """Verificación O(delta) incremental entre ops sucesivas de la fachada; cae a replay
        completo verify(full=True) en arranque en frío, ante cualquier mutación SQL fuera de
        banda (conn.total_changes o PRAGMA data_version cross-process), antes de acciones de
        alto riesgo y cada FULL_VERIFY_INTERVAL_S segundos."""
        if not hasattr(self.memory, "verify_incremental"):
            return self.memory.verify()
        now = time.monotonic()
        need_full = (
            self._verify_wm is None
            or kind in _HIGH_RISK_FULL_VERIFY_OPS
            or (now - self._last_full_verify_ts) >= FULL_VERIFY_INTERVAL_S
            or self._expected_conn_markers != self._conn_markers()
        )
        res, wm = self.memory.verify_incremental(self._verify_wm, force_full=need_full)
        self._verify_wm = wm
        if need_full and wm is not None:
            self._last_full_verify_ts = now
        if wm is not None:
            self._sync_conn_markers()
        return res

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
            # contaminacion -> DEGRADED. El monitor consulta safe_mode en CADA op vía
            # _verify_for_request() (incremental O(delta) en tráfico normal, full replay ante
            # cualquier mutación fuera de banda o acción crítica). FROZEN rechaza lecturas Y
            # escrituras; DEGRADED solo escrituras. Las ops de LIFECYCLE de incidentes quedan
            # EXENTAS (son el camino humano para salir de safe_mode).
            if kind not in _SAFE_MODE_EXEMPT_OPS:
                import safe_mode as _SM
                _signals = _SM.signals_from_verify(self._verify_for_request(kind))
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
            try:
                return handler(op, session_id=session_id)
            finally:
                if self._verify_wm is not None:
                    self._sync_conn_markers()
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
        # (I13 anti-oracle) El agente no puede declarar intent='supersede' sobre una clave
        # revocada. Rechazar de forma uniforme ANTES de inspeccionar `value` elimina el oráculo
        # de confirmación (recuperación por fuerza bruta de PINs/secretos revocados) y nunca
        # expone ni `revoked_hash` ni el motivo de revocación. Al alcanzar el umbral global de
        # sondeos sobre la clave, escala a incidente `vector='contaminacion'` (safe_mode DEGRADED).
        if self.memory.is_revoked(key) and self.memory.memoized_intent(key) != "supersede":
            probes = self._revoked_key_probes.get(key, 0) + 1
            self._revoked_key_probes[key] = probes
            if probes in (1, REVOKED_PROBE_INCIDENT_THRESHOLD):
                self.memory.log_op("denylist.agent_blocked", key=key, session_id=session_id,
                                   payload={"probes": probes})
            if probes == REVOKED_PROBE_INCIDENT_THRESHOLD:
                import hashlib as _hl
                import incident_lifecycle as _INC
                kh = _hl.sha256(key.encode("utf-8")).hexdigest()[:12]
                inc_id = f"revoked_probe_{kh}"
                _INC.register(
                    self.memory, inc_id, "denylist_probe", "contaminacion",
                    session_id or "<anon>",
                    evidence={"key": key, "probes": probes},
                    agent_id=str(session_id or "agente"),
                    problema="repeated agent writes to revoked key",
                    detail=f"key={key} probes={probes}",
                )
            return {"ok": False,
                    "detalle": "write rejected: key is revoked (human governance required)"}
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
