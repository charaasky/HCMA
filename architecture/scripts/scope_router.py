#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""scope_router.py — deterministic scope routing (SARSI, arXiv:2607.12254).

A scope router assigns every task to ONE accountable primary agent, and transfers out-of-scope work
through a structured handoff instead of silently routing it. Deterministic: the decision is a pure
function of (task, key, allowed prefixes), never an LLM guess.

  - assign_primary(m, task_id, agent): persist the accountable primary agent of a task.
  - get_primary(m, task_id): read it back (governed fact).
  - route(task_id, key, scope_prefixes, ...): in-scope -> accepted; out-of-scope -> handoff.

Does not touch the core; reads/writes via the governed store primitives.
"""


def assign_primary(m, task_id, agent):
    """Persist the ONE accountable primary agent for a task (source usuario = human assignment)."""
    return m.write(f"tarea:{task_id}:primario", agent, source="usuario", verified=True)


def get_primary(m, task_id):
    """Return the primary agent of a task, or None if not assigned."""
    f = m.current(f"tarea:{task_id}:primario")
    return f["value"] if f else None


def route(task_id, key, scope_prefixes, primary=None, m=None):
    """Deterministic scope decision.

    - If the task has no primary -> reject ("sin agente primario asignado").
    - If `key` starts with any of `scope_prefixes` -> in-scope, accepted for the primary.
    - Otherwise -> out-of-scope: structured handoff (reject + reason).

    Returns {"aceptado": bool, "agente_primario": str|None, "motivo": str}.
    """
    if primary is None and m is not None:
        primary = get_primary(m, task_id)
    if primary is None:
        return {"aceptado": False, "agente_primario": None,
                "motivo": f"tarea '{task_id}' sin agente primario asignado"}
    if any(key.startswith(p) for p in scope_prefixes):
        return {"aceptado": True, "agente_primario": primary, "motivo": "in-scope"}
    return {"aceptado": False, "agente_primario": primary,
            "motivo": f"fuera de scope (prefijos permitidos: {sorted(scope_prefixes)}); handoff"}
