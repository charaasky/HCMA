#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""In-process monitor facade for typed `request(op)` operations.

Fable's phase 2 decision calls for the runtime to use a single facade before the IPC cutover.
This in-process refactor is not a security boundary; it prepares the cutover while retaining
coverage from existing tests.

The facade implements the protocol contract: the agent declares intent and parameters, the
monitor derives critical fields, operations are typed, and JSON input is size-limited before
parsing. The facade imports the real modules while it runs in-process; an IPC client communicates
through its inherited file descriptor instead. The agent sees `request(op)`, not internal classes.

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

# Limit size before parsing to prevent denial of service from untrusted input.
MAX_OP_BYTES = 1 << 20  # 1 MiB

# (revisión Fable fresca, H1) namespaces de ESTADO reservados que el agente NO puede escribir por
# `propuesta_write`. Si pudiera, forjaría estado de gobernanza (incidente:<id>=rehabilitado para
# auto-desbloquearse, herramienta:<id>:estado=cableada para auto-cablear, tarea:<id> para robar un
# claim) o procedencia humana (fuente=chat:usuario). Además la fuente se fija en "base".
RESERVADOS_AGENTE = (
    "incidente:", "herramienta:", "tarea:", "sesion:",
    "pubkey:", "accion_gobernada:", "autorizacion:", "necesidad:",
    "revocacion_pendiente:", "resp:", "quorum_cambio_pendiente", "alias:",
    "u:",
)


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
    kind = op.get("tipo")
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
    'reportar_exit_agente': '_op_report_agent_exit',
    'pedir_egreso': '_op_request_egress',
    'promover_claim': '_op_promote_claim',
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


class MonitorFacade:
    """In-process monitor facade. The agent runtime uses only `request(op)`."""

    def __init__(self, memory, registration_nonces=None, current_epoch=0):
        self.memory = memory
        self.registration_nonces = registration_nonces
        self.current_epoch = current_epoch

    # ── public dispatcher ────────────────────────────────────────────────────
    def request(self, op, session_id=None):
        """Single entry point. Every exception results in denial (fail closed).

        P0 condition #3: the monitor assigns `session_id` on the event loop's Peer object;
        the agent cannot set its own session in the operation. The transport injects it and
        propagates it to operations that require identity binding, such as pedir_egreso.
        """
        try:
            kind = _validate_op(op)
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
<<<<<<< HEAD
            raise OpError("leer_clave requires key str")
        fact = self.memory.current(key)
=======
            raise OpError("leer_clave requiere key str")
        # PRIVACIDAD (dictamen Fable #5): el agente (runtime no confiable) NO lee hechos privados
        # `u:<dueño>:*`. El alcance privado es solo del chat autenticado (recall del dashboard).
        import sqlite_memory as SM
        if SM.es_privada(key):
            raise OpError("leer_clave: clave privada no accesible para el agente")
        fact = self.memoria.current(key)
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
        if fact is None:
            return {"ok": True, "fact": None}
        # Explicit provenance on every read prevents memory laundering.
        return {"ok": True, "fact": {k: fact[k] for k in
                                     ("key", "value", "unit", "version", "verified",
                                      "authority", "stale", "fuente", "meta", "derived_from")}}

    def _op_proposal_write(self, op, session_id=None):
        # The agent declares key/value/unit; the monitor derives verified, authority and version.
        # `propuesta_write` writes an unverified proposal. The agent cannot declare verified=True:
        # the monitor derives it from TRUSTED_SOURCES and lineage, ignoring any agent override.
        key = op.get("key")
        value = op.get("value")
        unit = op.get("unit", "")
<<<<<<< HEAD
        source = op.get("fuente", "base")
        if not isinstance(key, str) or not key:
            raise OpError("propuesta_write requires key str")
        # verified is always False at the boundary; the monitor derives it rather than trusting a claim.
=======
        if not isinstance(key, str) or not key:
            raise OpError("propuesta_write requiere key str")
        # (revisión Fable fresca, H1) el agente NO declara `fuente` ni escribe namespaces de estado
        # reservados: la fuente la fija el monitor y el namespace lo valida el monitor. Así no puede
        # forjar procedencia humana ni estado de gobernanza (incidente/herramienta/tarea/...).
        if key.startswith(RESERVADOS_AGENTE):
            raise OpError(f"propuesta_write: namespace reservado: {key.split(':', 1)[0]}")
        fuente = "base"
        # verified SIEMPRE False desde la frontera (derivado por el monitor, no declarado)
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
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
<<<<<<< HEAD
        user = op.get("usuario") or session_id or "humano"
=======
        usuario = op.get("usuario") or session_id or "~anon"
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
        derived_from = op.get("derived_from") or {}
        if not isinstance(key, str) or not key:
            raise OpError("escribir_hecho requires key str")
        if value is None:
            raise OpError("escribir_hecho requires value")
        if not isinstance(unit, str):
            unit = ""
        if not isinstance(user, str):
            user = str(user)
        if not isinstance(derived_from, dict):
<<<<<<< HEAD
            raise OpError("escribir_hecho: derived_from must be a dictionary")
        # P0.1: route a write shaped like an alias to crear_alias (an edge), not to a legacy
        # fact (bare S / S:apodo / inverted E:apodo / S:es_E).
=======
            raise OpError("escribir_hecho: derived_from debe ser dict")
        # Alcance (tilde "información pública" del chat). 'privado' => el MONITOR antepone
        # u:<dueño>: con el usuario autenticado; 'publico' o ausente => sin prefijo (compat: los
        # escritores no-chat —documentos, cálculo— siguen siendo públicos). El namespace `u:` es
        # RESERVADO: nadie (ni el extractor) puede escribir una key privada a mano (ni la propia
        # ni la de otro usuario).
        alcance = op.get("alcance", "publico")
        if alcance not in ("privado", "publico"):
            raise OpError("escribir_hecho: alcance debe ser 'privado' o 'publico'")
        if key.lower().startswith("u:"):
            return {"ok": False, "detalle": "write rechazado: namespace 'u:' reservado (alcance privado lo asigna el monitor)"}
        privado_de = None
        if alcance == "privado":
            # el dueño es el usuario AUTENTICADO que manda el dashboard; sin él no hay privado
            # (fail-closed: nunca cae al genérico "humano" ni al session_id).
            import sqlite_memory as SM
            try:
                SM.dueno_id(op.get("usuario"))
            except ValueError as e:
                return {"ok": False, "detalle": f"write rechazado: {e}"}
            privado_de = op.get("usuario")
        # P0.1 Fable: un write con FORMA de alias se enruta a crear_alias (arista), no a hecho
        # legacy (bare S / S:apodo / E:apodo invertida / S:es_E).
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
        import alias_backfill as AB
        par = AB.clasificar_alias(key, value)
        if par is not None:
            surface, target = par
<<<<<<< HEAD
            r = self.memory.create_alias(surface, target, source="chat:usuario", verified=False,
                                         session_id=session_id or "humano")
            if r is None:
                return {"ok": False, "detalle": "crear_alias: surface or target is empty"}
            return {"ok": True, "version": r, "tier": "claimed",
                    "detalle": f"alias:{surface} -> {target} registered as a claim (not self-verified)"}
        # P0.1: reject writes to X or X:* when alias:X already exists to avoid namespace fragmentation.
        prefijo = key.split(":", 1)[0]
        if not key.startswith("alias:") and self.memory.alias_target(prefijo) is not None:
            return {"ok": False,
                    "detalle": f"write rejected: '{prefijo}' is an alias surface (write alias:{prefijo})"}
=======
            r = self.memoria.crear_alias(surface, target, fuente="chat:usuario", verified=False,
                                         session_id=session_id or "humano",
                                         usuario_privado=privado_de,
                                         meta_extra={"usuario": usuario, "alcance": alcance})
            if r is None:
                return {"ok": False, "detalle": "crear_alias: surface o target vacío"}
            return {"ok": True, "version": r, "tier": "claimed", "alcance": alcance,
                    "detalle": f"alias:{surface} -> {target} registrada como claim (no auto-verificada)"}
        # P0.1 Fable: rechazar write a X o X:* si ya existe alias:X (no re-fragmentar el namespace).
        # PRIVACIDAD (dictamen Fable #9): el guard se evalúa en el MISMO alcance donde caerá el
        # write. Un alias PÚBLICO de OTRO usuario NO bloquea un write PRIVADO (son entidades
        # distintas: el alias ajeno no resuelve mi 'perro').
        prefijo = key.split(":", 1)[0]
        if not key.startswith("alias:"):
            if privado_de is not None:
                bloquea = self.memoria.alias_privado(prefijo, privado_de) is not None
            else:
                bloquea = self.memoria.alias_target(prefijo) is not None
            if bloquea:
                return {"ok": False,
                        "detalle": f"write rechazado: '{prefijo}' es una surface de alias (escribí alias:{prefijo})"}
        if privado_de is not None:
            import sqlite_memory as SM
            key = SM.clave_privada(privado_de, key)
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
        try:
            # P0-A: chat never self-verifies. Facts enter as claims with source 'chat:usuario',
            # verified=0 and authority=0. They do not overwrite verified facts; conflicting
            # values get meta.conflicts_with. derived_from links a claim to its source for
            # inherited deletion. Promotion is a separate governed human action.
            version = self.memory.write(key, value, unit=unit, source="chat:usuario",
                                         verified=False,
<<<<<<< HEAD
                                         meta={"usuario": user, "tipo": "claimed"},
=======
                                         meta={"usuario": usuario, "tipo": "claimed",
                                               "alcance": alcance},
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
                                         derived_from=derived_from,
                                         session_id=session_id or "humano")
        except Exception as e:
            return {"ok": False, "detalle": f"write rejected: {e}"}
        cur = self.memory.current(key)
        # Deduplication: when the claim matches the current verified fact, write() returns the
        # verified version without creating a new row.
        if cur is not None and cur["version"] == version:
            return {"ok": True, "version": version, "current": cur, "tier": "verified",
<<<<<<< HEAD
                    "detalle": "a verified fact with the same value already exists (unchanged)"}
        claim = self.memory.get_version(key, version) if version else None
        return {"ok": True, "version": version, "current": cur,
=======
                    "detalle": "ya existía un hecho verified con el mismo valor (sin cambios)"}
        claim = self.memoria.get_version(key, version) if version else None
        return {"ok": True, "version": version, "current": cur, "key": key, "alcance": alcance,
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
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
<<<<<<< HEAD
        user = op.get("usuario") or session_id or "humano"
        model = op.get("modelo") or "desconocido"
=======
        usuario = op.get("usuario") or session_id or "~anon"
        modelo = op.get("modelo") or "desconocido"
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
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

<<<<<<< HEAD
    def _op_write_chunk(self, op, session_id=None):
        """Human long-document ingestion: persist a cortex chunk from a mapped book.
=======
    def _op_escribir_forecast(self, op, session_id=None):
        """HUMANO (dashboard): persiste una SEÑAL advisory de forecast (drift) como OBSERVED.

        Invariantes: clave `forecast:*`, fuente 'forecast:<metodo>', verified=0/authority=0
        (NUNCA promovible: lo blinda el trigger DB facts_forecast_claimed_*), meta.tipo='forecast'.
        Es una PREDICCIÓN, no un hecho: no decide nada; la consume un detector/humano."""
        key = op.get("key")
        value = op.get("value")
        metodo = op.get("metodo") or "ewma"
        ts = op.get("ts") or ""
        if not isinstance(key, str) or not key.startswith("forecast:"):
            raise OpError("escribir_forecast requiere key con prefijo forecast:")
        if value is None:
            raise OpError("escribir_forecast requiere value")
        if not isinstance(metodo, str) or not metodo:
            metodo = "ewma"
        fuente = "forecast:" + metodo.replace(" ", "_")
        meta = {"tipo": "forecast", "metodo": metodo, "ts": ts}
        try:
            version = self.memoria.write(key, value, unit="", fuente=fuente, verified=False,
                                         meta=meta, session_id=session_id or "humano")
        except Exception as e:
            return {"ok": False, "detalle": f"write rechazado: {e}"}
        return {"ok": True, "version": version, "key": key, "tier": "observed",
                "detalle": "señal de forecast persistida (observed, no promovible)"}

    def _op_escribir_chunk(self, op, session_id=None):
        """HUMANO (ingesta de documento largo): persiste un CHUNK del córtex (libro mapeado).
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d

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

<<<<<<< HEAD
    def _op_write_calculation(self, op, session_id=None):
        """Human chat calculation router: persist a deterministic result from the trusted
        'calculadora' source. Non-empty derived_from lineage is required: a calculation cannot
        certify itself without lineage (paper rule E1)."""
=======
    def _op_escribir_calculo(self, op, session_id=None):
        """HUMANO (router de cálculo del chat): persiste un resultado DETERMINISTA como fuente
        confiable 'calculadora'. Exige derived_from (linaje) no vacío: un resultado de cálculo sin
        linaje no puede auto-certificarse (regla E1 del paper).

        Alcance (dictamen Fable #6): un cálculo del chat sigue la tilde del usuario; `privado`
        antepone `u:<dueño>:` (el caller `resolver_calculo` pasa `privado` por default)."""
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
        key = op.get("key")
        value = op.get("value")
        unit = op.get("unit", "")
        usuario = op.get("usuario") or ""
        alcance = op.get("alcance", "publico")
        derived_from = op.get("derived_from") or {}
        if not isinstance(key, str) or not key:
            raise OpError("escribir_calculo requires key str")
        if value is None:
            raise OpError("escribir_calculo requires value")
        if not isinstance(unit, str):
            unit = ""
        if alcance not in ("privado", "publico"):
            raise OpError("escribir_calculo: alcance debe ser 'privado' o 'publico'")
        if not isinstance(derived_from, dict):
<<<<<<< HEAD
            raise OpError("escribir_calculo requires derived_from dict")
=======
            raise OpError("escribir_calculo requiere derived_from dict")
        if key.lower().startswith("u:"):
            return {"ok": False, "detalle": "write rechazado: namespace 'u:' reservado"}
        if alcance == "privado":
            import sqlite_memory as SM
            try:
                SM.dueno_id(usuario)
            except ValueError as e:
                return {"ok": False, "detalle": f"write rechazado: {e}"}
            key = SM.clave_privada(usuario, key)
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
        try:
            version = self.memory.write(key, value, unit=unit, source="calculadora",
                                         verified=True, derived_from=derived_from,
                                         session_id=session_id or "~anon")
        except Exception as e:
<<<<<<< HEAD
            return {"ok": False, "detalle": f"write rejected: {e}"}
        cur = self.memory.current(key)
        return {"ok": True, "version": version, "current": cur,
                "detalle": "calculation persisted (source calculadora)"}
=======
            return {"ok": False, "detalle": f"write rechazado: {e}"}
        cur = self.memoria.current(key)
        return {"ok": True, "version": version, "current": cur, "key": key,
                "detalle": "cálculo persistido (fuente calculadora)"}
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d

    def _op_promote_claim(self, op, session_id=None):
        """Human action: promote a claim (verified=0, source chat:*) to verified.

        Create a new version with source='promocion:humano' and derived_from=[claim]; the chat
        row itself never becomes verified. This is the only route to a canonical chat fact, with
        no self-promotion. meta.evidence records the citation or message ID."""
        key = op.get("key")
        claimed_version = op.get("version")
        author = op.get("autor") or session_id or "humano"
        evidence = op.get("evidence")
        if not isinstance(key, str) or not key:
            raise OpError("promover_claim requires key str")
        if not isinstance(claimed_version, int) or claimed_version <= 0:
            raise OpError("promover_claim requires a positive integer version")
        try:
            version = self.memory.promote_claim(key, claimed_version, author,
                                                  evidence=evidence,
                                                  session_id=session_id or "humano")
        except Exception as e:
            return {"ok": False, "detalle": f"promotion rejected: {e}"}
        cur = self.memory.current(key)
        return {"ok": True, "version": version, "current": cur,
                "detalle": "claim promoted to verified (source promocion:humano)"}

<<<<<<< HEAD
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
=======
    def _op_crear_skill(self, op, session_id=None):
        """HUMANO (señal explícita, HITL): crea una CANDIDATA de skill (ya NO hay auto-creación por juez)
        (autor=modelo, unverified, no ruteable ni ejecutable). Acepta `valor` (spec generada por
        el LLM, dict) y `nombre` (slug explícito); si no, usa el contexto crudo. Escribe DIRECTA:
        el monitor NO importa el router del agente (router_skills vive en dashboard/, fuera de su
        cierre de dependencias). El `valor` dict se serializa a JSON vía m.write (_enc)."""
        contexto = op.get("contexto")
        valor = op.get("valor") or None
        nombre = op.get("nombre") or None
        if not isinstance(contexto, str) or not contexto.strip():
            raise OpError("crear_skill requiere contexto str")
        base = nombre if isinstance(nombre, str) and nombre.strip() else contexto
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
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
        # The signature must not come from the agent. The in-process facade only checks for a nonce
        # registry; the IPC cutover moves signature verification here.
        nonce = op.get("nonce")
        tool_id = op.get("tool_id")
        hash_action = op.get("hash_accion")
        if not isinstance(nonce, str) or not nonce:
            raise OpError("consumir_autorizacion requires nonce str")
        if self.registration_nonces is None:
            return {"ok": False, "detalle": "nonce registry unavailable"}
        consumido = self.registration_nonces.consumir(nonce, tool_id, hash_action)
        return {"ok": consumido, "detalle": "consumed" if consumido else "replay"}

    def _op_register_evidence(self, op, session_id=None):
        # The agent does not declare the objective signature or evidencia_hash. The human signer
        # supplies the objective and signature; the orchestrator captures the tool output hash.
        # objective.register_evidence verifies the signature against the human key. The agent
        # supplies only references (IDs), never signed content or its own asserted hash.
        objective = op.get("objetivo")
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

<<<<<<< HEAD
    def _op_status(self, op, session_id=None):
        st = self.memory.state()
=======
    def _op_estado(self, op, session_id=None):
        st = self.memoria.state()
        # PRIVACIDAD (dictamen Fable #5): state() es el canónico que ve el AGENTE; los hechos
        # privados `u:<dueño>:*` no deben llegar al runtime no confiable.
        import sqlite_memory as SM
        st = {k: v for k, v in st.items() if not SM.es_privada(k)}
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
        return {"ok": True, "estado": st}

    # ── task pool (task_pool.py) ─────────────────────────────────────────────
    def _op_register_task(self, op, session_id=None):
        """Register a pending task with dependencies. The orchestrator declares it and
        the monitor is the sole writer. Duplicate IDs and cycles in the DAG are rejected."""
        tid = op.get("id")
        description = op.get("descripcion", "")
        depends_on = op.get("depends_on", [])
        if not isinstance(tid, str) or not tid:
            raise OpError("registrar_tarea requires id str")
        if not isinstance(depends_on, list) or not all(isinstance(d, str) for d in depends_on):
            raise OpError("registrar_tarea requires depends_on a list of strings")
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
        if not isinstance(tid, str) or not tid:
            raise OpError("tomar_tarea requires id str")
        import task_pool as T
        tomada = T.take_task(self.memory, tid, session_id)
        return {"ok": tomada, "tomada": tomada,
                "detalle": "claimed" if tomada else "not claimable (not ready / in progress / resolved)"}

    def _op_resolve_task(self, op, session_id=None):
        tid = op.get("id")
        result_ref = op.get("resultado_ref")
        evidence_hash = op.get("evidencia_hash")
        if not isinstance(tid, str) or not tid:
            raise OpError("resolver_tarea requires id str")
        import task_pool as T
        resuelta = T.resolve(self.memory, tid, session_id, result_ref, evidence_hash)
        return {"ok": True, "resuelta": resuelta,
                "detalle": "resolved" if resuelta else "not owner / not in progress / no evidence"}

    def _op_fail_task(self, op, session_id=None):
        tid = op.get("id")
        reason = op.get("motivo", "")
        if not isinstance(tid, str) or not tid:
            raise OpError("fallar_tarea requires id str")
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
        reason = op.get("motivo", "")
        if not isinstance(iid, str) or not iid:
            raise OpError("bloquear_incidente requires id str")
        import incident_lifecycle as INC
        return {"ok": INC.block(self.memory, iid, session_id, reason=reason)}

    def _op_review_incident(self, op, session_id=None):
        iid = op.get("id")
        detail = op.get("detalle", "")
        if not isinstance(iid, str) or not iid:
            raise OpError("revisar_incidente requires id str")
        import incident_lifecycle as INC
        return {"ok": INC.review(self.memory, iid, session_id, detail=detail)}

    def _op_patch_incident(self, op, session_id=None):
        iid = op.get("id")
        mitigacion = op.get("mitigacion", "")
        if not isinstance(iid, str) or not iid:
            raise OpError("parchear_incidente requires id str")
        import incident_lifecycle as INC
        return {"ok": INC.patch(self.memory, iid, session_id, mitigacion)}

    def _op_rehabilitate_incident(self, op, session_id=None):
        iid = op.get("id")
        if not isinstance(iid, str) or not iid:
            raise OpError("rehabilitar_incidente requires id str")
        import incident_lifecycle as INC
        return {"ok": INC.rehabilitate(self.memory, iid, session_id)}

    def _op_delete_incident(self, op, session_id=None):
        iid = op.get("id")
        reason = op.get("motivo", "")
        if not isinstance(iid, str) or not iid:
            raise OpError("eliminar_incidente requires id str")
        import incident_lifecycle as INC
        return {"ok": INC.delete(self.memory, iid, session_id or "humano", reason=reason)}

    def _op_quarantine_incident(self, op, session_id=None):
        iid = op.get("id")
        reason = op.get("motivo", "")
        if not isinstance(iid, str) or not iid:
            raise OpError("cuarentenar_incidente requires id str")
        import incident_lifecycle as INC
        return {"ok": INC.quarantine(self.memory, iid, session_id or "humano", reason=reason)}

    # ── governed actions (quorum for actions degrading security) ──────────────
    def _execute_action_governed(self, action_type, objective, author, payload=None):
        """Ejecuta el DOMINIO de una acción gobernada al alcanzar el quorum. Mapea el tipo a la
        transición correspondiente (incidentes/herramientas). Devuelve {ok, ...}."""
        payload = payload or {}
        if action_type == "rehabilitar_incidente":
            import incident_lifecycle as INC
            return {"ok": INC.rehabilitate(self.memory, objective, author)}
        if action_type == "eliminar_incidente":
            import incident_lifecycle as INC
            return {"ok": INC.delete(self.memory, objective, author,
                                       reason=payload.get("motivo", ""))}
        if action_type == "parchear_rehabilitar_incidente":
            import incident_lifecycle as INC
            mitigacion = payload.get("mitigacion", "mitigado por quorum")
            r1 = INC.review(self.memory, objective, author, detail="revisado por quorum")
            r2 = INC.patch(self.memory, objective, author, mitigacion) if r1 else False
            r3 = INC.rehabilitate(self.memory, objective, author) if r2 else False
            return {"ok": bool(r3)}
        if action_type == "aprobar_instalacion_herramienta":
            import tool_lifecycle as HR
            return {"ok": HR.approve_installation(self.memory, objective, author)}
        if action_type == "aprobar_cableado_herramienta":
            import tool_lifecycle as HR
            return {"ok": HR.approve_wiring(self.memory, objective, author)}
        return {"ok": False, "detalle": f"governed action cannot be executed: {action_type}"}

    def _op_propose_governed_action(self, op, session_id=None):
        type_action = op.get("tipo_accion")
        objective = op.get("objetivo")
        author = op.get("autor") or session_id or "humano"
        reason = op.get("motivo", "")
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
        hash_proposal = op.get("hash_propuesta")
        author = op.get("autor") or session_id or "humano"
        signature_hex = op.get("firma_hex")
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
                r.get("tipo_accion"), r.get("objetivo"), author, r.get("payload") or {})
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
        author = op.get("autor") or session_id or "humano"
        reason = op.get("motivo", "")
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
        author = op.get("autor") or session_id or "humano"
        signature_hex = op.get("firma_hex")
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
        """Human administrator: register a validator's Ed25519 public key."""
        user = op.get("usuario")
        pubkey_hex = op.get("pubkey_hex")
        author = op.get("autor") or session_id or "admin"
        if not isinstance(user, str) or not user:
            raise OpError("registrar_pubkey_hecho requires usuario str")
        if not isinstance(pubkey_hex, str) or not pubkey_hex:
            raise OpError("registrar_pubkey_hecho requires pubkey_hex str")
        try:
            version = self.memory.register_pubkey(user, pubkey_hex, author=author)
        except ValueError as e:
            return {"ok": False, "detalle": str(e)}
        return {"ok": True, "usuario": user, "version": version}

    def _op_list_fact_pubkeys(self, op, session_id=None):
        return {"ok": True, "pubkeys": self.memory.registered_public_keys()}

    def _op_list_fact_revocations(self, op, session_id=None):
        return {"ok": True, "pendientes": self.memory.pending_revocations()}

    def _op_set_fact_revocation_quorum(self, op, session_id=None):
        n = op.get("quorum")
        author = op.get("autor") or session_id or "humano"
        try:
            n = self.memory.set_revocation_quorum(n, author=author)
        except ValueError as e:
            return {"ok": False, "detalle": str(e)}
        return {"ok": True, "quorum": n}

    def _op_restore_fact(self, op, session_id=None):
        key = op.get("key")
        author = op.get("autor") or session_id or "humano"
        reason = op.get("motivo", "")
        if not isinstance(key, str) or not key:
            raise OpError("restaurar_hecho requires key str")
        return {"ok": self.memory.restore(key, author=author, reason=reason)}

<<<<<<< HEAD
    def _op_active_incidents(self, op, session_id=None):
=======
    def _op_eliminar_hecho(self, op, session_id=None):
        """HUMANO (mono-usuario): borrado gobernado DIRECTO de un hecho (sin quorum). Lo invoca el
        dashboard SOLO cuando hay un único usuario activo (no existe co-validador para el quorum).
        Queda auditado: op=delete en la hash chain + tombstone `revocado:<key>` (denylist que
        bloquea la re-aparición por key/valor similar)."""
        key = op.get("key")
        autor = op.get("autor") or session_id or "humano"
        motivo = op.get("motivo", "")
        categoria = op.get("categoria", "otro")
        if not isinstance(key, str) or not key:
            raise OpError("eliminar_hecho requiere key str")
        if not isinstance(motivo, str) or not motivo.strip():
            raise OpError("eliminar_hecho requiere motivo (por qué se borra)")
        try:
            self.memoria.delete(key, autor=autor, motivo=motivo, categoria=categoria)
        except ValueError as e:
            return {"ok": False, "detalle": str(e)}
        return {"ok": True, "key": key, "ejecutada": True}

    def _op_incidentes_activos(self, op, session_id=None):
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
        import incident_lifecycle as INC
        return {"ok": True, "incidentes": INC.active_incidents(self.memory)}

    # ── gVisor monitoring (gvisor_monitoring.py) ────────────────────────────
    def _op_process_gvisor_log(self, op, session_id=None):
        agent_id = op.get("agent_id")
        lines = op.get("lineas")
        if not isinstance(lines, list):
            raise OpError("procesar_log_gvisor requires lineas list")
        import gvisor_monitoring as VG
        return {"ok": True, "incidentes": VG.procesar_log(self.memory, session_id,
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
        import audit_observer as OA
        return {"ok": True, "incidentes": OA.procesar_audit(self.memory, session_id,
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
        import px_observer as OPX
        return {"ok": True, "incidentes": OPX.procesar_px(self.memory, session_id,
                                                          agent_id, lines)}

    # ── tool lifecycle (tool_lifecycle.py) ──────────────────────────────────
    # `solicitar_herramienta` is an agent operation; approval, wiring and rejection are human
    # governance operations. Only `cableada` is consumable; connectors enforce the gate.
    def _op_request_tool(self, op, session_id=None):
        tool_id = op.get("tool_id")
        origin = op.get("origen", "repo_privado")
        reason = op.get("motivo", "")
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
        import tool_lifecycle as HR
        return {"ok": HR.approve_installation(self.memory, tool_id, session_id or "humano")}

    def _op_mark_tool_installed(self, op, session_id=None):
        tool_id = op.get("tool_id")
        origin = op.get("origen", "repo_privado")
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
        origin = op.get("origen", "repo_privado")
        if not isinstance(tool_id, str) or not tool_id or not isinstance(path, str) or not path:
            raise OpError("escanear_instalar_herramienta requires tool_id and path strings")
        import tool_lifecycle as HR
        return HR.scan_and_mark_installed(self.memory, tool_id, path, origin)

    def _op_approve_tool_wiring(self, op, session_id=None):
        tool_id = op.get("tool_id")
        if not isinstance(tool_id, str) or not tool_id:
            raise OpError("aprobar_cableado_herramienta requires tool_id str")
        import tool_lifecycle as HR
        return {"ok": HR.approve_wiring(self.memory, tool_id, session_id or "humano")}

    def _op_reject_tool(self, op, session_id=None):
        tool_id = op.get("tool_id")
        reason = op.get("motivo", "")
        if not isinstance(tool_id, str) or not tool_id:
            raise OpError("rechazar_herramienta requires tool_id str")
        import tool_lifecycle as HR
        return {"ok": HR.reject(self.memory, tool_id, session_id or "humano", reason)}

    def _op_list_tools(self, op, session_id=None):
        import tool_lifecycle as HR
        return {"ok": True, "herramientas": HR.list_tools(self.memory)}

<<<<<<< HEAD
    def _op_report_agent_exit(self, op, session_id=None):
=======
    # ── catálogo MCP gobernado (mcp_catalog.py): solo el HUMANO descubre/pinea/revoca. ──
    def _op_descubrir_mcp_server(self, op, session_id=None):
        server_id = op.get("server_id")
        descripcion = op.get("descripcion", "")
        if not isinstance(server_id, str) or not server_id:
            raise OpError("descubrir_mcp_server requiere server_id str")
        import mcp_catalog as MCPC
        try:
            key = MCPC.descubrir_server(self.memoria, server_id, descripcion=descripcion,
                                        session_id=session_id or "humano")
        except ValueError as e:
            raise OpError(str(e))
        return {"ok": True, "key": key}

    def _op_pinear_mcp_server(self, op, session_id=None):
        server_id = op.get("server_id")
        if not isinstance(server_id, str) or not server_id:
            raise OpError("pinear_mcp_server requiere server_id str")
        import mcp_catalog as MCPC
        return {"ok": MCPC.pinear_server(self.memoria, server_id, session_id or "humano")}

    def _op_revocar_mcp_server(self, op, session_id=None):
        server_id = op.get("server_id")
        motivo = op.get("motivo", "")
        if not isinstance(server_id, str) or not server_id:
            raise OpError("revocar_mcp_server requiere server_id str")
        import mcp_catalog as MCPC
        return {"ok": MCPC.revocar_server(self.memoria, server_id, session_id or "humano", motivo)}

    def _op_registrar_mcp_tool(self, op, session_id=None):
        server_id = op.get("server_id")
        tool = op.get("tool")
        input_schema = op.get("input_schema")
        descripcion = op.get("descripcion", "")
        riesgo = op.get("riesgo", 1)
        if not isinstance(server_id, str) or not isinstance(tool, str):
            raise OpError("registrar_mcp_tool requiere server_id/tool str")
        if not isinstance(input_schema, dict):
            raise OpError("registrar_mcp_tool requiere input_schema dict")
        import mcp_catalog as MCPC
        try:
            key = MCPC.registrar_tool(self.memoria, server_id, tool, input_schema,
                                      descripcion=descripcion, riesgo=riesgo,
                                      session_id=session_id or "humano")
        except ValueError as e:
            raise OpError(str(e))
        return {"ok": True, "key": key}

    def _op_pinear_mcp_tool(self, op, session_id=None):
        server_id = op.get("server_id")
        tool = op.get("tool")
        input_schema = op.get("input_schema")
        descripcion = op.get("descripcion", "")
        riesgo = op.get("riesgo", 1)
        if not isinstance(server_id, str) or not isinstance(tool, str):
            raise OpError("pinear_mcp_tool requiere server_id/tool str")
        if not isinstance(input_schema, dict):
            raise OpError("pinear_mcp_tool requiere input_schema dict")
        import mcp_catalog as MCPC
        try:
            ok = MCPC.pinear_tool(self.memoria, server_id, tool, input_schema,
                                  descripcion=descripcion, riesgo=riesgo,
                                  autor_humano=session_id or "humano")
        except ValueError as e:
            raise OpError(str(e))
        return {"ok": ok}

    def _op_revocar_mcp_tool(self, op, session_id=None):
        server_id = op.get("server_id")
        tool = op.get("tool")
        motivo = op.get("motivo", "")
        if not isinstance(server_id, str) or not isinstance(tool, str):
            raise OpError("revocar_mcp_tool requiere server_id/tool str")
        import mcp_catalog as MCPC
        return {"ok": MCPC.revocar_tool(self.memoria, server_id, tool, session_id or "humano", motivo)}

    def _op_marcar_deriva_mcp_tool(self, op, session_id=None):
        server_id = op.get("server_id")
        tool = op.get("tool")
        motivo = op.get("motivo", "")
        if not isinstance(server_id, str) or not isinstance(tool, str):
            raise OpError("marcar_deriva_mcp_tool requiere server_id/tool str")
        import mcp_catalog as MCPC
        return {"ok": MCPC.marcar_deriva(self.memoria, server_id, tool,
                                         autor=session_id or "detector", motivo=motivo)}

    def _op_listar_mcp(self, op, session_id=None):
        import mcp_catalog as MCPC
        return {"ok": True, "mcp": MCPC.listar(self.memoria)}

    def _op_ingestar_mcp(self, op, session_id=None):
        """HUMANO (gobernanza, M2): ingesta MCP con MANIFIESTO FIRMADO.

        El manifiesto es la lista de recetas pineadas + tope. UNA autorización humana (Ed25519) ata
        el manifiesto completo (renderizado sin pérdida); no hay N firmas por receta ni args elegidas
        por el LLM. El monitor valida recetas contra el catálogo, consume la autorización
        atómicamente y reenvía al daemon `ingest` (batch). Devuelve snapshots content-addressed;
        NO escribe al store (eso es M3)."""
        manifesto = op.get("manifesto")
        if not isinstance(manifesto, dict):
            raise OpError("ingestar_mcp requiere 'manifesto' dict")
        recetas = manifesto.get("recetas")
        tope = manifesto.get("tope") or {}
        if not isinstance(recetas, list) or not recetas:
            raise OpError("manifesto.recetas debe ser lista no vacía")
        if not isinstance(tope, dict):
            raise OpError("manifesto.tope debe ser dict")
        llamadas = tope.get("llamadas", 5)
        max_bytes = tope.get("max_bytes_total", 1 << 20)
        if not isinstance(llamadas, int) or isinstance(llamadas, bool) or llamadas <= 0:
            raise OpError("tope.llamadas inválido")
        if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes <= 0:
            raise OpError("tope.max_bytes_total inválido")
        if len(recetas) > llamadas:
            return {"ok": False, "bloqueado": True,
                    "detalle": f"manifiesto excede tope.llamadas ({llamadas})"}
        if self.memoria is None:
            return {"ok": False, "bloqueado": True, "detalle": "monitor sin memoria gobernada"}
        # validar cada receta contra el catálogo (pineada + hash + args EXACTAS)
        import mcp_catalog as MCPC
        pineadas = MCPC.snapshot_recetas(self.memoria)
        for r in recetas:
            sid = r.get("server_id")
            tool = r.get("tool")
            hs = r.get("hash_schema")
            args = r.get("args")
            pr = (pineadas.get(sid) or {}).get(tool)
            if pr is None:
                return {"ok": False, "bloqueado": True,
                        "detalle": f"receta no pineada: {sid}/{tool}"}
            if hs != pr["hash_schema"] or args != pr["args"]:
                return {"ok": False, "bloqueado": True,
                        "detalle": f"receta derivó (hash o args): {sid}/{tool}"}
        # autorización humana vigente atada al manifiesto canónico
        import action_governance as GA
        try:
            import epoch as EP
            epoca_vigente = EP.epoca_actual()
        except EP.EpocaError:
            epoca_vigente = None
        autorizada = GA.autorizacion_vigente(self.memoria, "mcp_ingesta", manifesto,
                                              epoca_vigente=epoca_vigente,
                                              session_id=session_id)
        if autorizada is None:
            return {"ok": False, "bloqueado": True,
                    "detalle": "BLOQUEADO: ingesta mcp requiere autorización humana vigente "
                               "atada al manifiesto"}
        consumida = GA.marcar_usada(self.memoria, autorizada, session_id=session_id)
        if not consumida:
            return {"ok": False, "bloqueado": True,
                    "detalle": "la autorización ya fue consumida (replay rechazado)"}
        _auth = self.memoria.current(autorizada)
        _val = (_auth.get("value") or {}) if _auth else {}
        import mcp_egress_client as MEC
        try:
            meta, body = MEC.ingestar_mcp(recetas, nonce=_val.get("nonce"),
                                          epoca=_val.get("epoca"),
                                          hash_accion=_val.get("hash_accion"))
        except MEC.McpEgressError as e:
            return {"ok": False, "bloqueado": True,
                    "detalle": f"mcp ingesta bloqueada ({e.stage}): {e}"}
        resultados = meta.get("resultados") or []
        total_bytes = sum(x.get("n_bytes") or 0 for x in resultados)
        if total_bytes > max_bytes:
            return {"ok": False, "bloqueado": True,
                    "detalle": f"ingesta excede tope.max_bytes_total ({max_bytes}): {total_bytes}"}
        # M3: proyección + escritura (dos capas). El contenido proyectable viaja en `body`.
        import json as _json
        import mcp_ingestor as MI
        try:
            contenido = _json.loads(body.decode("utf-8")) if body else []
            ing = MI.ingestar(self.memoria, contenido, pineadas)
        except (ValueError, UnicodeDecodeError, TypeError) as e:
            return {"ok": False, "bloqueado": True,
                    "detalle": f"proyección rechazada: {e}"}
        return {"ok": True, "resultados": resultados, "ingesta": ing,
                "detalle": f"ingesta completada ({len(resultados)} snapshots, {total_bytes} bytes, "
                           f"{ing.get('escritos')} registros)"}

    def _op_reportar_exit_agente(self, op, session_id=None):
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
        agent_id = op.get("agent_id")
        returncode = op.get("returncode")
        if not isinstance(returncode, int):
            raise OpError("reportar_exit_agente requires returncode int")
        import gvisor_monitoring as VG
        return {"ok": True, "incidentes": VG.procesar_exit(self.memory, session_id,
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

<<<<<<< HEAD
        kind = intent.get("tipo")
        if kind == "mcp":
            return {"ok": False, "bloqueado": True,
                    "detalle": "mcp is not wired into the proxy (v1); its own milestone is pending"}
        if kind != "http":
            return {"ok": False, "bloqueado": True, "detalle": "unsupported intent type"}
=======
        tipo = intent.get("tipo")
        if tipo not in ("http", "mcp"):
            return {"ok": False, "bloqueado": True, "detalle": "tipo de intent no soportado"}
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d

        # Validate the canonical intent, rejecting descriptive fields and url/destino. Validation,
        # risk scoring and signing all operate on this same dictionary.
        try:
<<<<<<< HEAD
            intent = IC.validate_http(intent)
        except IC.InvalidIntentError as e:
            return {"ok": False, "bloqueado": True, "detalle": f"invalid intent: {e}"}

        risk = C.effective_risk("http", intent)
        if risk <= 0:
            # v1 has no risk-zero templates; require the gate as defense in depth.
            risk = 1
=======
            intent = IC.validar_http(intent) if tipo == "http" else IC.validar_mcp(intent)
        except IC.IntentInvalido as e:
            return {"ok": False, "bloqueado": True, "detalle": f"intent inválido: {e}"}

        riesgo = C.riesgo_efectivo(tipo, intent)
        if riesgo <= 0:
            # v1: no hay plantillas a riesgo 0; defensa en profundidad: igual exigir gate.
            riesgo = 1
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d

        # Inline gate: risk >= 1 requires current human authorization bound to the intent hash.
        if self.memory is None:
            return {"ok": False, "bloqueado": True,
                    "detalle": "monitor has no governed memory: egress cannot be authorized"}
        # Read a fresh epoch for every verification: the constructor value may become stale after
        # rotation while the daemon is running. epoch.current_epoch() reads the file each time.
        try:
            import epoch as EP
<<<<<<< HEAD
            epoch_current = EP.current_epoch()
        except EP.EpochError:
            epoch_current = None
            # An unreadable current epoch rejects epoch-bound authorization (default deny).
        authorized = GA.current_authorization(self.memory, "http", intent,
                                              current_epoch=epoch_current,
                                              session_id=session_id)
        if authorized is None:
            return {"ok": False, "bloqueado": True, "riesgo": risk,
                    "detalle": (f"BLOCKED: HTTP egress requires current human authorization "
                                f"(risk {risk}). No permission is bound to the intent.")}
        # Consume before forwarding using atomic CAS to enforce single use. Session identity is
        # a predicate of that same CAS, so another session cannot consume the authorization.
        consumida = GA.marcar_usada(self.memory, authorized, session_id=session_id)
=======
            epoca_vigente = EP.epoca_actual()
        except EP.EpocaError:
            epoca_vigente = None
            # sin época vigente leyible => autorización con binding de época se rechaza (default-deny)
        autorizada = GA.autorizacion_vigente(self.memoria, tipo, intent,
                                              epoca_vigente=epoca_vigente,
                                              session_id=session_id)
        if autorizada is None:
            return {"ok": False, "bloqueado": True, "riesgo": riesgo,
                    "detalle": (f"BLOQUEADO: egreso {tipo} requiere autorización humana vigente "
                                f"(riesgo {riesgo}). Sin permiso atado al intent.")}
        # consumir ANTES de reenviar (CAS atómico; un solo uso, no ventana de doble gasto).
        # La sesión entra como PREDICADO del mismo CAS (Fable: intento desde sesión ajena no consume).
        consumida = GA.marcar_usada(self.memoria, autorizada, session_id=session_id)
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
        if not consumida:
            return {"ok": False, "bloqueado": True,
                    "detalle": "authorization was already consumed (replay rejected)"}

<<<<<<< HEAD
        # Forward to the monitor's proxy client with the consumed authorization's nonce, epoch and
        # hash separate from the intent, so the proxy records actual egress in its external ledger.
        _auth = self.memory.current(authorized)
        _val = (_auth.get("value") or {}) if _auth else {}
        import proxy_client as PC
        return PC.request_egress(intent, nonce=_val.get("nonce"),
                               epoch=_val.get("epoca"),
                               action_hash=_val.get("hash_accion"))
=======
        # reenviar al ejecutor (cliente del monitor, no del agente). Se le pasan nonce/época/hash de
        # la autorización consumida (campos SEPARADOS del intent) para que el ejecutor registre el
        # egreso REAL en su ledger externo (P0 observabilidad).
        _auth = self.memoria.current(autorizada)
        _val = (_auth.get("value") or {}) if _auth else {}
        nonce = _val.get("nonce")
        epoca = _val.get("epoca")
        hash_accion = _val.get("hash_accion")
        if tipo == "http":
            import proxy_client as PC
            return PC.pedir_egreso(intent, nonce=nonce, epoca=epoca, hash_accion=hash_accion)
        # mcp: daemon aparte (hcma-mcp-egress), NO el proxy http (POST+body, devuelve contenido).
        import mcp_egress_client as MEC
        try:
            meta, body = MEC.pedir_mcp(intent, nonce=nonce, epoca=epoca, hash_accion=hash_accion)
        except MEC.McpEgressError as e:
            return {"ok": False, "bloqueado": True,
                    "detalle": f"mcp egreso bloqueado ({e.stage}): {e}"}
        return {"ok": True, "snapshot": meta,
                "detalle": "mcp completado (contenido sha256=%s)" % meta.get("sha256_in")}
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d


def request(memory, op, registration_nonces=None, current_epoch=0):
    """Create the facade and dispatch a single operation."""
    return MonitorFacade(memory, registration_nonces, current_epoch).request(op)


if __name__ == "__main__":
    print("monitor_facade.py loaded (in-process request facade, phase 2 step 1)")
