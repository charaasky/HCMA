#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""incident_lifecycle.py — lifecycle of the escape/attack INCIDENT (detection→rehabilitation).

We require a RESPONSE loop to microVM escape attempts: detect the attempt, block it automatically,
record the "escape mode" (the concrete technique) as an auditable incident, and let the HUMAN
decide whether to patch the technique and re-enable the sandbox.

Each incident lives in governed memory under `incidente:<id>` with:
  {id, modo_escape, vector, session_id, evidencia, estado, mitigacion, ...}
  estado ∈ {detectado → bloqueado → cuarentena → {en_revision → parcheado → rehabilitado,
            rehabilitado (direct), eliminado}}.
  `cuarentena` = total isolation (no egress anywhere) after blocking; from there the HUMAN decides:
  rehabilitate, patch-and-rehabilitate, or eliminate the agent.

AUTHORITY (the agent NEVER writes):
  - `registrar`/`bloquear`: done by the MONITOR (on seeing the attempt).
  - `revisar`/`parchear`/`rehabilitar`: done by the HUMAN (via the monitor; in production,
    re-enabling requires human authorization, like the rest of governance).

LEGAL transitions (state machine): a transition outside the table is rejected and recorded in the
journal. Everything is written with version CAS + `log_op` (hash chain): attributable and
tamper-evident. `session_blocked()` is DERIVED (not written): blocking is a predicate over the
incident state, not a flag the agent can touch.
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

INCIDENT_PREFIX = "incidente:"

DETECTED = "detectado"
BLOCKED = "bloqueado"
QUARANTINE = "cuarentena"
UNDER_REVIEW = "en_revision"
PATCHED = "parcheado"
REHABILITATED = "rehabilitado"
DELETED = "eliminado"

# legal transitions (from → {to}). `cuarentena` is the total-isolation state the agent is taken to
# after blocking, and from where ONLY the human decides:
#   - `rehabilitado` (return to production directly),
#   - `en_revision` → `parcheado` → `rehabilitado` (remove the threat capability and re-enable),
#   - `eliminado` (eliminate the agent, terminal).
# `BLOQUEADO → EN_REVISION` is kept for backward compatibility (previous flow without quarantine).
TRANSITIONS = {
    DETECTED: {BLOCKED},
    BLOCKED: {QUARANTINE, UNDER_REVIEW},
    QUARANTINE: {UNDER_REVIEW, REHABILITATED, DELETED},
    UNDER_REVIEW: {PATCHED},
    PATCHED: {REHABILITATED},
    REHABILITATED: set(),  # terminal
    DELETED: set(),     # terminal (agent eliminated)
}


def _make_key(id):
    return INCIDENT_PREFIX + id


def _fact(m, id):
    return m.current_raw(_make_key(id))


def _read(m, id):
    f = _fact(m, id)
    return f.get("value") if f else None


def _transition(m, id, target_state, author, extra, op):
    """LEGAL transition with version CAS + journal. Returns True if it advanced."""
    f = _fact(m, id)
    if f is None:
        m.log_op(f"incidente.{op}.rechazo", key=id, session_id=author,
                 payload={"razon": "inexistente"})
        return False
    t = f.get("value") or {}
    previous_state = t.get("estado")
    if previous_state not in TRANSITIONS or target_state not in TRANSITIONS.get(previous_state, set()):
        m.log_op(f"incidente.{op}.rechazo", key=id, session_id=author,
                 payload={"razon": "transicion_ilegal", "desde": previous_state, "hacia": target_state})
        return False
    new_value = dict(t)
    new_value["estado"] = target_state
    new_value.update(extra)
    version = m.write_cas(_make_key(id), new_value, f["version"], unit="", source="monitor",
                          verified=False, meta={"tipo": "incidente"})
    if version is None:
        m.log_op(f"incidente.{op}.rechazo", key=id, session_id=author,
                 payload={"razon": "carrera_version"})
        return False
    m.log_op(f"incidente.{op}", key=id, session_id=author,
             payload={"hacia": target_state, "version": version, **extra})
    return True


def register(m, id, escape_mode, vector, session_id, evidence=None, agent_id=None,
              problema=None, detail=None, comando=None):
    """Creates an incident in DETECTED (create-only). Called by the MONITOR on seeing the
    attempt.

    `agent_id` is the STABLE identity declared by the launcher (greeting), distinct from
    `session_id` (ephemeral per connection). It serves to block the AGENT (not just the
    connection): an agent that reconnects gets another session_id but the SAME agent_id, and stays
    blocked.

    `problema`/`detalle`/`comando` make the incident EXPLANATORY (human-auditable):
      - problema: human description of the problem (what it attempted).
      - detalle : technical detail (what was observed).
      - comando : the concrete command/exploit (log line, invalid frame, syscall, ...).
    None is trustworthy (they come from detection, not the agent); they are audit EVIDENCE."""
    if _read(m, id) is not None:
        m.log_op("incidente.registrar.rechazo", key=id, session_id=session_id,
                 payload={"razon": "duplicado"})
        raise ValueError(f"incident already registered: {id}")
    value = {
        "id": id,
        "modo_escape": escape_mode,       # concrete technique: "frame_invalido", "socket", ...
        "vector": vector,                 # surface: "transporte", "red", "fs_host", ...
        "session_id": session_id,         # session of the agent that attempted it
        "agent_id": agent_id,             # stable identity (greeting) to block the agent
        "evidencia": evidence or {},     # observable detail (not trustworthy, it is audit)
        "problema": problema or "",       # human description of the problem
        "detalle": detail or "",         # observed technical detail
        "comando": comando or "",         # concrete command/exploit (log line/syscall)
        "estado": DETECTED,
        "mitigacion": None,
        "detectado_por": "monitor",
    }
    version = m.write(_make_key(id), value, unit="", source="monitor", verified=False,
                      meta={"tipo": "incidente"})
    m.log_op("incidente.registrar", key=id, session_id=session_id,
             payload={"modo_escape": escape_mode, "vector": vector, "version": version})
    return _make_key(id)


def block(m, id, session_id, reason=""):
    """MONITOR: DETECTED → BLOQUEADO (automatic response to the attempt)."""
    return _transition(m, id, BLOCKED, session_id, {"motivo_bloqueo": reason}, "bloquear")


def quarantine(m, id, author, reason=""):
    """MONITOR: BLOQUEADO → QUARANTINE. Isolates the agent from ALL egress (it cannot go anywhere)
    until the HUMAN decides: rehabilitate, patch-and-rehabilitate, or eliminate."""
    return _transition(m, id, QUARANTINE, author, {"motivo_cuarentena": reason}, "cuarentenar")


def delete(m, id, author_human, reason=""):
    """HUMAN: QUARANTINE → DELETED (terminal). The agent is permanently eliminated: it cannot
    return to production nor reconnect (the denial predicate always blocks it)."""
    return _transition(m, id, DELETED, author_human, {"motivo_eliminacion": reason}, "eliminar")


def review(m, id, author_human, detail=""):
    """HUMAN: BLOQUEADO → EN_REVISION (the human takes the incident to analyze it)."""
    return _transition(m, id, UNDER_REVIEW, author_human, {"revision": detail}, "revisar")


def patch(m, id, author_human, mitigation):
    """HUMAN: EN_REVISION → PARCHEADO (the human documents the technique's mitigation)."""
    if not isinstance(mitigation, str) or not mitigation:
        return False
    return _transition(m, id, PATCHED, author_human, {"mitigacion": mitigation}, "parchear")


def rehabilitate(m, id, author_human):
    """HUMAN: PARCHEADO → REHABILITADO (the human re-enables the sandbox after the patch)."""
    return _transition(m, id, REHABILITATED, author_human, {}, "rehabilitar")


def status(m, id):
    t = _read(m, id)
    return t.get("estado") if t else None


def agent_blocked(m, session_id=None, agent_id=None):
    """DERIVED (fail-closed): is the agent/session DENIED?

    Denied = has ANY incident whose state is NOT `rehabilitado` (detectado, bloqueado, cuarentena,
    en_revision, parcheado or eliminado). Only `rehabilitado` (or the absence of incidents) allows
    the agent to run. `eliminado` is terminal: it is never re-enabled. `agent_id` makes the denial
    survive reconnection."""
    for k in m.raw_keys(INCIDENT_PREFIX):
        val = _read(m, k[len(INCIDENT_PREFIX):])
        if not val:
            continue
        match = (session_id and val.get("session_id") == session_id) or \
                (agent_id and val.get("agent_id") == agent_id)
        if not match:
            continue
        if val.get("estado") != REHABILITATED:
            return True
    return False


def agent_deleted(m, agent_id=None, session_id=None):
    """DERIVED: was the agent/session ELIMINATED (terminal)? For showing in the dashboard."""
    for k in m.raw_keys(INCIDENT_PREFIX):
        val = _read(m, k[len(INCIDENT_PREFIX):])
        if not val:
            continue
        match = (session_id and val.get("session_id") == session_id) or \
                (agent_id and val.get("agent_id") == agent_id)
        if match and val.get("estado") == DELETED:
            return True
    return False


def agent_status(m, agent_id):
    """DERIVED: state of the AGENT (not the incident). For showing in a dashboard column.

    Priority (worst state wins): eliminado > cuarentena > bloqueado > detectado > en_revision >
    parcheado > activo. An 'activo' agent has no non-rehabilitated incidents."""
    if not agent_id:
        return "desconocido"
    ests = []
    for k in m.raw_keys(INCIDENT_PREFIX):
        val = _read(m, k[len(INCIDENT_PREFIX):])
        if val and val.get("agent_id") == agent_id:
            ests.append(val.get("estado"))
    if DELETED in ests:
        return "eliminado"
    if QUARANTINE in ests:
        return "en_cuarentena"
    if BLOCKED in ests:
        return "bloqueado"
    if DETECTED in ests:
        return "detectado"
    if UNDER_REVIEW in ests:
        return "en_revision"
    if PATCHED in ests:
        return "parcheado"
    return "activo"


def session_blocked(m, session_id):
    """Shortcut: blocking by session_id (backward compatible)."""
    return agent_blocked(m, session_id=session_id)


def active_incidents(m):
    """List of incidents requiring human attention: DETECTED/BLOQUEADO/QUARANTINE."""
    out = []
    for k in m.raw_keys(INCIDENT_PREFIX):
        val = _read(m, k[len(INCIDENT_PREFIX):])
        if val and val.get("estado") in (DETECTED, BLOCKED, QUARANTINE):
            out.append({"id": val.get("id"), "modo_escape": val.get("modo_escape"),
                        "vector": val.get("vector"), "session_id": val.get("session_id"),
                        "estado": val.get("estado")})
    return out


def list_incidents(m):
    """Lists ALL incidents (active + history) with their fields, for the dashboard."""
    out = []
    for k in m.raw_keys(INCIDENT_PREFIX):
        val = _read(m, k[len(INCIDENT_PREFIX):])
        if val:
            out.append(val)
    out.sort(key=lambda x: (x.get("estado"), x.get("id", "")))
    return out


# Historical exported constant names.
PREFIJO = INCIDENT_PREFIX
LEGACY_PREFIJO = PREFIJO
PARCHEADO = PATCHED
LEGACY_PARCHEADO = PARCHEADO
REHABILITADO = REHABILITATED
LEGACY_REHABILITADO = REHABILITADO
TRANSICIONES = TRANSITIONS
LEGACY_TRANSICIONES = TRANSICIONES


if __name__ == "__main__":
    from sqlite_memory import HCMAMemorySQLite
    m = HCMAMemorySQLite(":memory:")
    register(m, "i1", "frame_invalido", "transporte", "s1", evidence={"n": 1})
    print("estado inicial:", status(m, "i1"), "| sesión bloqueada:", session_blocked(m, "s1"))
    print("bloquear:", block(m, "i1", "s1", reason="protocolo roto"))
    print("revisar (humano):", review(m, "i1", "humano"))
    print("parchear (humano):", patch(m, "i1", "humano", "endurecer framing"))
    print("rehabilitar (humano):", rehabilitate(m, "i1", "humano"))
    print("estado final:", status(m, "i1"), "| sesión bloqueada:", session_blocked(m, "s1"))
    # illegal transition: rehabilitate twice
    print("rehabilitar de nuevo (debe False):", rehabilitate(m, "i1", "humano"))
