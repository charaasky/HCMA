# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""SOC incident lifecycle, security-degrading governed actions, and host watcher handlers.

Mixin for MonitorFacade isolating `GOVERNANCE_OPS` incident recovery/quorum and host TCB
`WATCHER_OPS` (`procesar_log_gvisor`, `procesar_log_audit`, `procesar_log_px`, `reportar_exit_agente`).
"""
from _monitor_ops_base import _INCIDENT_ACTION_TYPES, OpError


class _MonitorIncidentOpsMixin:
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

