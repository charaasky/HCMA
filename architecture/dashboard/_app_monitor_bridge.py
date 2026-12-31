# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Dashboard client helpers over the monitor governance Unix socket (`gobernanza.sock`)."""
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import auth  # noqa: E402
from _app_cache import _ttl  # noqa: E402

_APP_MOD = None


def _bind_app(mod):
    global _APP_MOD
    _APP_MOD = mod


def _app():
    return _APP_MOD or sys.modules.get("app") or sys.modules[__name__]



def _delete_key(key):
    m = _app()._memory()
    if m is None:
        return {"ok": False, "error": "memory is not configured"}
    try:
        m.delete(key)
        return {"ok": True, "key": key}
    except Exception as e:
        return {"ok": False, "error": str(e)}
    finally:
        m.close()


def _rename_api_fields(record, names):
    """Translate schema fields without touching arbitrary nested user data."""
    return {names.get(key, key): value for key, value in record.items()}


def _incidentes():
    """Lists escape incidents (active + history) from governed memory, with the DERIVED agent state
    (not just the incident) for the dashboard."""
    m = _app()._memory()
    if m is None:
        return {"available": False, "active": [], "history": []}
    try:
        import incident_lifecycle as INC
        historia = []
        for i in INC.list_incidents(m):
            i = dict(i)
            i["estado_agente"] = INC.agent_status(m, i.get("agent_id"))
            historia.append(i)
        fields = {"estado_agente": "agent_status", "estado": "status", "problema": "problem",
                  "modo_escape": "escape_mode", "comando": "command", "detalle": "detail",
                  "mitigacion": "mitigation"}
        return {"available": True, "active": [_rename_api_fields(i, fields) for i in INC.active_incidents(m)],
                "history": [_rename_api_fields(i, fields) for i in historia]}
    finally:
        m.close()


def _incident_op_via_monitor(op):
    """Sends ONE incident op to the MONITOR over socket (single writer). Returns {ok, ...}."""
    import socket
    import monitor_ipc as IPC
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10.0)
    try:
        s.connect(_app().MONITOR_SOCK)
    except OSError as e:
        return {"ok": False, "error": f"could not connect to the monitor ({_app().MONITOR_SOCK}): {e}"}
    try:
        cli = IPC.MonitorClient(sock=s)
        return cli.request(op)
    finally:
        s.close()


def _rehabilitar_directo_via_monitor(iid):
    """HUMAN: QUARANTINE → REHABILITATED (return to production directly, without patch)."""
    return _app()._incident_op_via_monitor({"operation_type": "rehabilitate_incident", "id": iid})


def _delete_via_monitor(iid, reason):
    """HUMAN: QUARANTINE → DELETED (delete the agent, terminal)."""
    return _app()._incident_op_via_monitor({"operation_type": "delete_incident", "id": iid, "reason": reason})


def _write_fact_via_monitor(key, value, unit="", user="", scope="privado"):
    """HUMAN (chat): persists a fact told by the user into governed memory. Goes over the governance
    socket (single writer) as op `escribir_hecho` (source usuario). `user` is the AUTHENTICATED
    username (from the dashboard session), never read from the untrusted body."""
    return _app()._incident_op_via_monitor({"tipo": "escribir_hecho", "key": key,
                                      "value": value, "unit": unit,
                                      "usuario": user, "alcance": scope})


_ULTIMO_FORECAST = {}  # metrica -> value (último signal escrito, para no versionar en cada poll)


def _persist_forecast(signal):
    """Persiste la señal de forecast como observed SOLO si cambió (evita versionar cada poll).

    La clave es `forecast:drift:<metrica>`; el monitor la escribe con fuente 'forecast:<metodo>',
    verified=0/authority=0 (no promovible por el trigger DB)."""
    metrica = signal["metrica"]
    value = {"actual": signal["ultimo_valor"], "forecast": signal["forecast"],
             "drift": signal["drift"], "metodo": signal["metodo"]}
    if _ULTIMO_FORECAST.get(metrica) == value:
        return {"ok": True, "version": None, "detalle": "sin cambios (no re-versiona)"}
    r = _app()._incident_op_via_monitor({"tipo": "escribir_forecast",
                                   "key": "forecast:drift:" + metrica,
                                   "value": value, "metodo": signal["metodo"],
                                   "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
    if r.get("ok"):
        _ULTIMO_FORECAST[metrica] = value
    return r




def _propose_revocation_via_monitor(key, author, reason, category="otro"):
    """HUMAN: STEP 1 of multi-signature deletion (proposes; does NOT execute until quorum)."""
    return _app()._incident_op_via_monitor({"tipo": "proponer_revocacion_hecho", "key": key,
                                      "autor": author, "motivo": reason,
                                      "categoria": category})


def _register_pubkey_via_monitor(user, pubkey_hex):
    """HUMAN: registers the validator's active-scheme public key in memory (governed fact)."""
    return _app()._incident_op_via_monitor({"tipo": "registrar_pubkey_hecho",
                                      "usuario": user, "pubkey_hex": pubkey_hex})


def _vote_revocation_via_monitor(key, author):
    """HUMAN: STEP 2 (active-scheme SIGNED vote from a different validator; at quorum it executes the
    tombstone). The dashboard SIGNS the vote with the authenticated user's key and registers their
    public key in memory before voting (P0 A5, real multi-signature)."""
    # 1) hash of the pending proposal (read-only memory read)
    hash_proposal = None
    m = _app()._memory()
    if m is not None:
        try:
            pend = m.current_raw("revocacion_pendiente:" + key)
            if pend is not None:
                hash_proposal = (pend.get("value") or {}).get("hash_propuesta")
        finally:
            m.close()
    if not hash_proposal:
        return {"ok": False, "error": "no pending proposal with a hash to sign"}
    # 2) ensure the user's key + register their public key in memory (idempotent)
    try:
        pub = auth.ensure_ed25519(author)
    except ValueError as e:
        return {"ok": False, "error": str(e)}
    reg = _register_pubkey_via_monitor(author, pub)
    if not reg.get("ok"):
        return {"ok": False, "error": f"registrar pubkey: {reg.get('detalle') or reg.get('error')}"}
    # 3) sign and vote
    ts_exp = int(time.time()) + 300
    try:
        signature = auth.sign_vote(author, "voto_revocacion", hash_proposal, ts_exp)
    except ValueError as e:
        return {"ok": False, "error": str(e)}
    return _app()._incident_op_via_monitor({"tipo": "votar_revocacion_hecho", "key": key,
                                      "autor": author, "firma_hex": signature, "ts_exp": ts_exp})


def _set_quorum_revocation_via_monitor(n, author):
    """HUMAN (admin): configures how many distinct validators are required to delete."""
    return _app()._incident_op_via_monitor({"tipo": "set_quorum_revocacion_hecho",
                                      "quorum": n, "autor": author})


def _promote_claim_via_monitor(key, version, author, expected_value_hash, evidence=None,
                               intent=None, admin_override=False):
    """HUMAN (#293): promotes a `chat:*` claim to canonical via the Monitor single-writer socket,
    binding approval to `(version, expected_value_hash)` against TOCTOU (#281 / V4)."""
    op = {
        "operation_type": "promote_claim",
        "key": key,
        "version": version,
        "author": author,
        "expected_value_hash": expected_value_hash,
        "admin_override": bool(admin_override),
    }
    if evidence is not None:
        op["evidence"] = evidence
    if intent is not None:
        op["intent"] = intent
    return _app()._incident_op_via_monitor(op)


def _ratify_skill_via_monitor(skill_id, version, author, expected_value_hash, note=""):
    """HUMAN admin (#295 / #293): ratifies an unverified `skill:<id>` candidate via the Monitor
    single-writer socket, binding approval to `(version, expected_value_hash)` against TOCTOU."""
    op = {
        "operation_type": "ratify_skill",
        "skill_id": skill_id,
        "author": author,
        "expected_value_hash": expected_value_hash,
        "note": note or "",
    }
    if version is not None:
        op["version"] = version
    return _app()._incident_op_via_monitor(op)


def _restore_fact_via_monitor(key, author, reason):
    """HUMAN: removes a key's denylist (allows re-learning it)."""
    return _app()._incident_op_via_monitor({"tipo": "restaurar_hecho", "key": key,
                                      "autor": author, "motivo": reason})


def _delete_fact_via_monitor(key, author, reason, category="otro"):
    """HUMAN (mono-usuario): borrado gobernado DIRECTO (sin quorum). Solo cuando hay un único
    usuario activo; de lo contrario se usa el flujo multi-firma (proponer -> votar)."""
    return _app()._incident_op_via_monitor({"tipo": "eliminar_hecho", "key": key,
                                      "autor": author, "motivo": reason,
                                      "categoria": category})


def _patch_and_rehabilitate_via_monitor(iid, mitigation):
    """HUMAN: QUARANTINE → EN_REVISION → PATCHED → REHABILITATED (remove threat and re-enable).

    The dashboard does NOT write the store: forwards the transitions to the single writer (monitor).
    Each transition is recorded in the monitor's journal. Returns {ok, ...} to answer the HTTP."""
    import socket
    import monitor_ipc as IPC
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10.0)
    try:
        s.connect(_app().MONITOR_SOCK)
    except OSError as e:
        return {"ok": False, "error": f"could not connect to the monitor ({_app().MONITOR_SOCK}): {e}"}
    try:
        cli = IPC.MonitorClient(sock=s)
        r1 = cli.request({"operation_type": "review_incident", "id": iid, "detail": "revisado desde dashboard"})
        if not r1.get("ok"):
            return {"ok": False, "error": f"revisar: {r1.get('detalle')}"}
        r2 = cli.request({"operation_type": "patch_incident", "id": iid, "mitigation": mitigation})
        if not r2.get("ok"):
            return {"ok": False, "error": f"parchear: {r2.get('detalle')}"}
        r3 = cli.request({"operation_type": "rehabilitate_incident", "id": iid})
        return {"ok": bool(r3.get("ok")), "id": iid,
                "estado": "rehabilitado" if r3.get("ok") else None,
                "detalle": r3.get("detalle")}
    finally:
        s.close()


def _tools():
    """Tool CMDB: lists the `herramienta:<id>:estado` table (state/origin/hash)."""
    m = _app()._memory()
    if m is None:
        return {"available": False, "tools": []}
    try:
        import tool_lifecycle as HR
        return {"available": True, "tools": [_rename_api_fields(tool, {"estado": "status", "origen": "origin"}) for tool in HR.list_tools(m)]}
    finally:
        m.close()


def _mcp():
    """MCP CMDB (servers/tools/recipes del catálogo gobernado) + estado del daemon de egreso.

    Lectura pura: el dashboard NO gobierna acá (las transiciones descrubrir/pinear/revocar van por
    el monitor, single-writer, vía gobernanza). Expone el estado + un indicador de DRIFT: el catálogo
    PINEADO en el store vs lo que el daemon tiene activo (lee /etc/hcma/mcp.json, root-owned). Un pin
    recién hecho en la UI todavía requiere materializar /etc/hcma/mcp.json + restart del daemon para
    quedar activo; `drift.desincronizado` lo hace visible."""
    m = _app()._memory()
    tools, recipes = [], []
    pinned_servers, pinned_tools, pinned_recipes = [], 0, 0
    pinned_hashes = {}  # (server_id, tool) -> hash_schema pineado en el store
    available = m is not None
    if m is not None:
        try:
            import mcp_catalog as MC
            tools = [_rename_api_fields(t, {"estado": "status", "descripcion": "description",
                                            "riesgo": "risk"}) for t in MC.list_tools(m)]
            recipes = [_rename_api_fields(r, {"estado": "status", "descripcion": "description"})
                       for r in MC.list_recipes(m)]
            snap = MC.snapshot_pinned(m)
            pinned_servers = sorted((snap.get("servers") or {}).keys())
            pinned_tools = sum(len(t) for t in (snap.get("tools") or {}).values())
            for sid, tmap in (snap.get("tools") or {}).items():
                for tool, t in tmap.items():
                    pinned_hashes[(sid, tool)] = t.get("hash_schema")
            rsnap = MC.snapshot_recipes(m)
            pinned_recipes = sum(len(r) for r in rsnap.values())
        finally:
            m.close()
    daemon = {"ok": False, "error": "hcma-mcp-egress no consultable"}
    daemon_tools = []
    try:
        import mcp_egress_client as EC
        # TTL (single-flight): no golpear el socket del daemon en cada refresco del panel.
        daemon = _ttl("mcp_ping", 5.0, lambda: EC.ping())
    except Exception as e:
        daemon = {"ok": False, "error": str(e)}
    if daemon.get("ok"):
        try:
            import mcp_egress_client as EC
            _meta, _body = _ttl("mcp_tools_list", 30.0, lambda: EC.list_tools())
            daemon_tools = _meta.get("tools") or []
        except Exception:
            daemon_tools = []  # sin hash para comparar (best-effort; el conteo ya viajó en ping)
    drift = None
    if available and daemon.get("ok"):
        import mcp_catalog as MC
        daemon_servers = sorted(daemon.get("servers") or [])
        daemon_hashes = {}
        for dt in daemon_tools:
            sid, tool = dt.get("server_id"), dt.get("tool")
            if sid and tool:
                daemon_hashes[(sid, tool)] = MC.hash_tool(
                    tool, dt.get("descripcion", ""), dt.get("input_schema", {}) or {})
        hash_drift = pinned_hashes != daemon_hashes
        drift = {
            "catalogo_pineado": {"servers": pinned_servers, "tools": pinned_tools,
                                 "recipes": pinned_recipes},
            "daemon_activo": {"servers": daemon_servers,
                              "tools": daemon.get("tools", 0),
                              "recipes": daemon.get("recetas", 0)},
            "hash_desincronizado": hash_drift,
            "desincronizado": (pinned_servers != daemon_servers
                               or pinned_tools != daemon.get("tools", 0)
                               or hash_drift),
        }
    return {"available": available, "tools": tools, "recipes": recipes, "daemon": daemon,
            "drift": drift}


def _tool_action_via_monitor(tool_id, type_op, extra=None):
    """Sends a HUMAN tool-governance ACTION to the MONITOR over socket.

    The dashboard does NOT write the store: forwards the transition to the single writer (monitor). The
    ops are those of the GOBERNANZA_OPS allowlist (approve installation/cabling, mark installed,
    reject). The agent never triggers them (only the human operates the dashboard)."""
    import socket
    import monitor_ipc as IPC
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10.0)
    try:
        s.connect(_app().MONITOR_SOCK)
    except OSError as e:
        return {"ok": False, "error": f"could not connect to the monitor ({_app().MONITOR_SOCK}): {e}"}
    try:
        cli = IPC.MonitorClient(sock=s)
        op = {"operation_type": type_op, "tool_id": tool_id}
        if extra:
            op.update(extra)
        return cli.request(op)
    finally:
        s.close()


# ── governed action (quorum for security-degrading actions) ────────────────
# De-quarantine/rehabilitate, delete, patch-and-remove (incidents) and approve installation/cabling
# (tools) MUST require quorum (active-scheme multi-signature) unless there is a single user who can act.
# With a single user there is no co-validator: it executes directly (audited).


def _n_users_active():
    """Count enabled users who can execute actions."""
    return sum(1 for u in auth.list_users()
               if u.get("enabled") and auth.can_act(u.get("role")))


def _action_directa_via_monitor(action_type, objective, author, payload=None):
    """Executes a security action DIRECTLY (without quorum) over the monitor's already-audited channel.
    Only used in single-user mode (no co-validator possible)."""
    payload = payload or {}
    if action_type == "rehabilitate_incident":
        return _app()._incident_op_via_monitor({"operation_type": "rehabilitate_incident", "id": objective})
    if action_type == "delete_incident":
        return _app()._incident_op_via_monitor({"operation_type": "delete_incident", "id": objective,
                                          "motivo": payload.get("reason", "")})
    if action_type == "patch_rehabilitate_incident":
        return _patch_and_rehabilitate_via_monitor(objective, payload.get("mitigation", ""))
    if action_type == "approve_tool_installation":
        return _tool_action_via_monitor(objective, "approve_tool_installation")
    if action_type == "approve_tool_wiring":
        return _tool_action_via_monitor(objective, "approve_tool_wiring")
    if action_type in ("pin_mcp_server", "pinear_mcp_server"):
        return _app()._incident_op_via_monitor({"operation_type": "pin_mcp_server", "server_id": objective})
    if action_type in ("pin_mcp_tool", "pinear_mcp_tool"):
        return _app()._incident_op_via_monitor({"operation_type": "pin_mcp_tool", "server_id": objective,
                                         "tool": payload.get("tool"),
                                         "input_schema": payload.get("input_schema", {}),
                                         "descripcion": payload.get("descripcion", ""),
                                         "riesgo": payload.get("riesgo", 1)})
    return {"ok": False, "error": f"acción de seguridad desconocida: {action_type}"}


def _propose_action_governed_via_monitor(action_type, objective, author, reason, payload=None):
    """HUMAN: STEP 1 of a governed action (proposes; does NOT execute until quorum)."""
    return _app()._incident_op_via_monitor({"operation_type": "propose_governed_action",
                                      "action_type": action_type, "target": objective,
                                      "author": author, "reason": reason,
                                      "payload": payload or {}})


def _vote_action_governed_via_monitor(proposal_hash, author):
    """HUMAN: STEP 2 (active-scheme SIGNED vote; at quorum the monitor executes the domain)."""
    m = _app()._memory()
    if m is not None:
        try:
            pend = m.current_raw("accion_gobernada:" + proposal_hash)
            if pend is not None:
                hash_calc = (pend.get("value") or {}).get("hash_propuesta") or proposal_hash
            else:
                hash_calc = proposal_hash
        finally:
            m.close()
    else:
        hash_calc = proposal_hash
    try:
        pub = auth.ensure_ed25519(author)
    except ValueError as e:
        return {"ok": False, "error": str(e)}
    reg = _register_pubkey_via_monitor(author, pub)
    if not reg.get("ok"):
        return {"ok": False, "error": f"registrar pubkey: {reg.get('detalle') or reg.get('error')}"}
    ts_exp = int(time.time()) + 300
    try:
        signature = auth.sign_vote(author, "voto_accion_gobernada", hash_calc, ts_exp)
    except ValueError as e:
        return {"ok": False, "error": str(e)}
    return _app()._incident_op_via_monitor({"operation_type": "vote_governed_action",
                                      "proposal_hash": proposal_hash,
                                      "author": author, "signature_hex": signature, "ts_exp": ts_exp})


def _actions_gobernadas():
    """PURE READ: pending governed actions + quorum + number of users who can act."""
    m = _app()._memory()
    if m is None:
        return {"available": False, "quorum": 1, "user_count": _app()._n_users_active(),
                "pending": []}
    try:
        return {"available": True, "quorum": m.revocation_quorum(),
                "user_count": _app()._n_users_active(),
                "pending": [_rename_api_fields(action, {"hash_propuesta": "proposal_hash", "tipo_accion": "action_type", "objetivo": "target", "propuesta_por": "proposed_by", "motivo": "reason", "n_votos": "vote_count", "estado": "status"}) for action in m.pending_governed_actions()]}
    finally:
        m.close()


def _inventory():
    """System SBOM (binaries + versions + mathlib + python packages + vulnerabilities)."""
    import inventory as INV
    inv = INV.enumerate_inventory()
    return {"binaries": [_rename_api_fields(binary, {"nombre": "name", "disponible": "available"}) for binary in inv["binarios"]],
            "mathlib_version": inv["mathlib_version"],
            "python_package_count": inv["n_paquetes_python"],
            "vulnerabilities": _rename_api_fields(inv["vulnerabilidades"], {"pip_check_roto": "broken_dependencies"})}


def _inventory_manifest():
    """Generates the FROZEN manifest (JSON + hash) for separate replication/scanning."""
    import inventory as INV
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "resultados",
                        "inventario_manifest.json")
    doc = INV.create_manifest(path)
    return {"ok": True, "hash": doc["hash"], "path": path}

