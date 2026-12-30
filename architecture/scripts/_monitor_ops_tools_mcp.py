# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Governance-channel tool lifecycle approval/wiring and governed MCP catalog & ingestion.

Mixin for MonitorFacade isolating human-only tool/MCP administration (`GOVERNANCE_OPS`).
Note: agent-reachable `_op_request_tool` and `_op_request_egress` remain in `monitor_facade.py`.
"""
from _monitor_ops_base import OpError


class _MonitorToolsMcpOpsMixin:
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
            raise OpError(str(e)) from e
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
            raise OpError(str(e)) from e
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
            raise OpError(str(e)) from e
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

