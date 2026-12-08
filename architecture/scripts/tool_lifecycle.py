#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""tool_lifecycle.py — TOOL lifecycle (installation/wiring) with human approval.

Ruling (2026-11-22): every new tool that requires installation MUST be approved by the human
(dashboard) and then "wired" to become available to the agent. This keeps it audited and the agent
can NOT download malware on purpose (to bypass a rule) or by accident and end up compromised.

Two origin instances (with their trust precedence):
  1. `internet`      — first instance, for infrastructure reasons.
  2. `repo_privado`  — second instance: own repository PREVIOUSLY scanned with security tools.
                       The HASH of the scanned artifact is recorded.

Lifecycle (state machine, single-writer, legal transitions):
  solicitada → aprobada_instalacion → instalada → cableada  (terminal)
                └→ rechazada  (terminal)

Only `cableada` is CONSUMABLE by the agent. `request_tool` is the agent's only action; approving
installation and wiring are HUMAN ACTIONS (via governance socket / dashboard). The agent NEVER
self-approves.

Namespace `herramienta:<id>`:
  herramienta:<id>:estado -> {estado, origen, hash_scan, motivo, autor, ...}
"""
import os
import re
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

TOOL_PREFIX = "herramienta:"
STATUS_SUFFIX = ":estado"

# ── states ──────────────────────────────────────────────────────────────────
REQUESTED = "solicitada"
INSTALLATION_APPROVED = "aprobada_instalacion"
INSTALLED = "instalada"
WIRED = "cableada"
REJECTED = "rechazada"

# legal transitions (from → {to})
TRANSITIONS = {
    REQUESTED: {INSTALLATION_APPROVED, REJECTED},
    INSTALLATION_APPROVED: {INSTALLED},
    INSTALLED: {WIRED},
    WIRED: set(),       # terminal
    REJECTED: set(),      # terminal
}

# valid download origins (with their trust precedence)
ORIGINS = ("internet", "repo_privado")


def _make_key(tool_id):
    return TOOL_PREFIX + tool_id + STATUS_SUFFIX


def _fact(m, tool_id):
    return m.current_raw(_make_key(tool_id))


def _read_tool(m, tool_id):
    f = _fact(m, tool_id)
    return f.get("value") if f else None


def _transition(m, tool_id, target_state, author, extra, op):
    """LEGAL transition with version CAS + journal. Returns True if it advanced."""
    f = _fact(m, tool_id)
    if f is None:
        m.log_op(f"herramienta.{op}.rechazo", key=_make_key(tool_id), session_id=author,
                 payload={"razon": "inexistente"})
        return False
    t = f.get("value") or {}
    previous_state = t.get("estado")
    if previous_state not in TRANSITIONS or target_state not in TRANSITIONS.get(previous_state, set()):
        m.log_op(f"herramienta.{op}.rechazo", key=_make_key(tool_id), session_id=author,
                 payload={"razon": "transicion_ilegal", "desde": previous_state, "hacia": target_state})
        return False
    new_value = dict(t)
    new_value["estado"] = target_state
    new_value.update(extra)
    version = m.write_cas(_make_key(tool_id), new_value, f["version"], unit="", source="monitor",
                          verified=False, meta={"tipo": "herramienta"})
    if version is None:
        m.log_op(f"herramienta.{op}.rechazo", key=_make_key(tool_id), session_id=author,
                 payload={"razon": "carrera_version"})
        return False
    m.log_op(f"herramienta.{op}", key=_make_key(tool_id), session_id=author,
             payload={"hacia": target_state, "version": version, **extra})
    return True


def request_tool(m, tool_id, origin="repo_privado", reason="", session_id=""):
    """AGENT: requests a tool (create-only → REQUESTED). It cannot approve itself."""
    if not isinstance(tool_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:\-]{0,127}", tool_id):
        raise ValueError(f"invalid tool_id: {tool_id!r}")
    if origin not in ORIGINS:
        raise ValueError(f"invalid origin: {origin} (valid origins: {ORIGINS})")
    if _read_tool(m, tool_id) is not None:
        m.log_op("herramienta.solicitar.rechazo", key=_make_key(tool_id), session_id=session_id,
                 payload={"razon": "ya_registrada"})
        raise ValueError(f"tool '{tool_id}' is already registered")
    value = {
        "id": tool_id,
        "estado": REQUESTED,
        "origen": origin,
        "hash_scan": "",          # filled in when marking installed (repo_privado requires it)
        "motivo": reason or "",
        "solicitado_por": session_id or "agente",
    }
    version = m.write(_make_key(tool_id), value, unit="", source="monitor", verified=False,
                      meta={"tipo": "herramienta"})
    m.log_op("herramienta.solicitar", key=_make_key(tool_id), session_id=session_id,
             payload={"origen": origin, "version": version})
    return _make_key(tool_id)


def approve_installation(m, tool_id, author_human):
    """HUMAN: REQUESTED → INSTALLATION_APPROVED."""
    return _transition(m, tool_id, INSTALLATION_APPROVED, author_human,
                       {"aprobado_instalacion_por": author_human}, "aprobar_instalacion")


def mark_installed(m, tool_id, origin, hash_scan=""):
    """SYSTEM (post-installation): INSTALLATION_APPROVED → INSTALLED.

    The real download `origen` and the `hash_scan` of the scanned artifact are RECORDED
    (provenance audit). Integrity is FAIL-CLOSED: BOTH origins (`internet` and
    `repo_privado`) require a non-empty hash — an artifact whose contents were never
    verified cannot be marked installed. Use `scan_and_mark_installed` to COMPUTE the hash
    deterministically; the manual path must still declare the hash of the scanned artifact."""
    if origin not in ORIGINS:
        return False
    if not (isinstance(hash_scan, str) and hash_scan.strip()):
        m.log_op("herramienta.marcar_instalada.rechazo", key=_make_key(tool_id),
                 session_id="sistema",
                 payload={"razon": "origen_exige_hash_scan", "origen": origin})
        return False
    return _transition(m, tool_id, INSTALLED, "sistema",
                       {"origen": origin, "hash_scan": hash_scan.strip()}, "marcar_instalada")


def scan_and_mark_installed(m, tool_id, path, origin="repo_privado"):
    """Scans the installed artifact (hash + AV) and, if clean, marks INSTALLED.

    The hash is NOT declared by hand: it is COMPUTED deterministically
    (security_scan.scan). If the antivirus detects malware, it is NOT marked installed and
    the incident is recorded. Returns {ok, hash_sha256, av_disponible, detalle_av}."""
    import security_scan as ES
    res = ES.scan(path)
    if not res["ok"]:
        return {"ok": False, "detalle": res["detalle"]}
    if res["malware_encontrado"]:
        m.log_op("herramienta.escaneo.malware", key=_make_key(tool_id), session_id="sistema",
                 payload={"path": path, "detalle_av": res["detalle_av"]})
        return {"ok": False, "detalle": f"malware detected: {res['detalle_av']}"}
    ok = mark_installed(m, tool_id, origin, hash_scan=res["hash_sha256"])
    return {"ok": ok, "hash_sha256": res["hash_sha256"],
            "av_disponible": res["av_disponible"], "detalle_av": res["detalle_av"]}


def approve_wiring(m, tool_id, author_human):
    """HUMAN: INSTALLED → WIRED (becomes available to the agent)."""
    return _transition(m, tool_id, WIRED, author_human,
                       {"cableada_por": author_human}, "aprobar_cableado")


def reject(m, tool_id, author_human, reason=""):
    """HUMAN: REQUESTED → REJECTED."""
    return _transition(m, tool_id, REJECTED, author_human,
                       {"rechazada_por": author_human, "motivo_rechazo": reason}, "rechazar")


def status(m, tool_id):
    """Returns the current state ('cableada', 'instalada', ...) or None if not registered."""
    t = _read_tool(m, tool_id)
    return t.get("estado") if t else None


def is_wired(m, tool_id):
    """DERIVED (fail-closed predicate): True iff the tool is WIRED (consumable)."""
    return status(m, tool_id) == WIRED


def list_tools(m):
    """CMDB: lists all registered tools with their state/provenance."""
    out = []
    for k in m.raw_keys(TOOL_PREFIX):
        if not k.endswith(STATUS_SUFFIX):
            continue
        tool_id = k[len(TOOL_PREFIX):-len(STATUS_SUFFIX)]
        val = _read_tool(m, tool_id)
        if val:
            out.append(val)
    out.sort(key=lambda x: x.get("id", ""))
    return out


if __name__ == "__main__":
    from sqlite_memory import HCMAMemorySQLite
    m = HCMAMemorySQLite(":memory:")
    request_tool(m, "kicad", origin="internet", session_id="agente-1")
    print("initial status:", status(m, "kicad"))
    print("approve installation (human):", approve_installation(m, "kicad", "humano"))
    print("mark installed:", mark_installed(m, "kicad", "internet", "abc123def"))
    print("wired before approval:", is_wired(m, "kicad"))
    print("approve wiring (human):", approve_wiring(m, "kicad", "humano"))
    print("wired afterward:", is_wired(m, "kicad"))
    print("CMDB:", list_tools(m))
