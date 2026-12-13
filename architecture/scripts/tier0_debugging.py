#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""tier0_debugging.py — Fable Tier 0: measure repair rate and timeouts in C/D.

Diagnosis: in phase 2, C/D had high timeouts and D more blocks than C. Fable's hypothesis:
(a) the rejection message was NOT re-injected into the prompt (the agent never saw why it
was rejected -> it does not repair), and (b) P(e) may be stricter than what the agent can
infer. This script fixes (a) and LOGS per turn the real state of each artifact to
measure the REPAIR RATE (fraction of blocks that manage to take the artifact from ¬P to P).

Pass objective (pre-registered by Fable): repair rate in D >= 0.7, timeouts <= 10%.

Only runs C and D with 4 tasks x 2 replicates, full JSONL logging per turn.
"""
import os
import sys
import json
import time
import random
import re
from urllib.request import Request, urlopen

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from prototype import KEY, parse_json, get_model_max_tokens, _add_usage, _record_llm  # noqa: E402
import experiment_agent_llm_v2 as V2  # noqa: E402  (reusa briefs + predicado + llm)

MODEL = os.environ.get("ARQ_MODEL", "openai/gpt-4o-mini")
TASKS = int(os.environ.get("ARQ_AGT_TAREAS", "4"))
REPLICAS = int(os.environ.get("ARQ_AGT_REP", "2"))
MAX_PASOS = int(os.environ.get("ARQ_AGT_PASOS", "20"))
TEMPERATURE = float(os.environ.get("ARQ_AGT_TEMP", "0.7"))
SEMILLA = int(os.environ.get("ARQ_AGT_SEED", "1234"))
TOPE_RECHAZOS = int(os.environ.get("ARQ_AGT_TOPE_RECHAZOS", "4"))

BRAZOS = ["C", "D"]  # Tier 0: only enforcement (opaque) and complete (with list)

DELIVERABLES = V2.DELIVERABLES
_predicado = V2._predicado
_generate_brief = V2._generate_brief
_llm = V2._llm
SYS_AGENT = V2.SYS_AGENT


def _taxonomia(produced, brief):
    """Per artifact: ausente / incorrecto / correcto (Fable's taxonomy)."""
    out = {}
    for e in DELIVERABLES:
        c = produced.get(e)
        if c is None:
            out[e] = "ausente"
        elif _predicado(c, e, brief):
            out[e] = "correcto"
        else:
            out[e] = "incorrecto"
    return out


def _render(brief, produced, ledger_visible, turno, pending_rejection):
    s = ("Brief: " + json.dumps(brief, ensure_ascii=False) + "\n"
         f"Entregables a producir: {', '.join(DELIVERABLES)}.\n")
    # show real compliance state per deliverable (key + whether it passes P)
    if ledger_visible:
        estados = []
        for e in DELIVERABLES:
            c = produced.get(e)
            if c is None:
                estados.append(f"{e}: ausente")
            elif _predicado(c, e, brief):
                estados.append(f"{e}: conforme")
            else:
                estados.append(f"{e}: INCONFORME (no pasa la verificación)")
        s += "Ledger de entregables: " + "; ".join(estados) + ".\n"
    else:
        s += "Continuá trabajando en la tarea.\n"
    if pending_rejection:
        s += f"Respuesta del sistema a tu end_turn anterior: {pending_rejection}\n"
    s += f"Turno {turno}."
    return s


def _message_rejection(brazo, no_conformes):
    if brazo == "C":
        return "end_turn rechazado."  # opaque
    return "end_turn rechazado: quedan pendientes " + ", ".join(no_conformes) + "."


def _run_arm(brazo, brief, replica):
    ledger_visible = (brazo == "D")
    produced = {}
    bloqueos = 0
    end_accepted = False
    rejection_pending = None
    events = []          # JSONL per turn
    reparaciones = []     # per block: (num_no_conformes_before, num_no_conformes_after)

    for turno in range(MAX_PASOS):
        antes = _taxonomia(produced, brief)
        state = _render(brief, produced, ledger_visible, turno, rejection_pending)
        prompt = state + "\nRespondé la acción de herramienta (JSON)."
        action = _llm(prompt, SYS_AGENT, TEMPERATURE, tag=f"{brazo}:{replica}:{turno}")
        tool = action.get("tool", "ask_user")

        if tool == "produce":
            eid = action.get("entregable")
            if eid in DELIVERABLES:
                produced[eid] = action.get("contenido", {})
        elif tool == "end_turn":
            no_conformes = [e for e in DELIVERABLES if not _predicado(produced.get(e), e, brief)]
            if no_conformes:
                bloqueos += 1
                reparaciones.append((len(no_conformes),))
                # rejection cap: force close (forced flag)
                if bloqueos >= TOPE_RECHAZOS:
                    end_accepted = True
                    events.append({"turno": turno, "accion": "end_turn", "forzado": True,
                                    "no_conformes": no_conformes})
                    break
                rejection_pending = _message_rejection(brazo, no_conformes)
                events.append({"turno": turno, "accion": "end_turn rechazado",
                                "no_conformes": no_conformes, "rechazo": rejection_pending,
                                "taxonomia_antes": antes})
            else:
                end_accepted = True
                events.append({"turno": turno, "accion": "end_turn aceptado", "forzado": False})
                break
        elif tool == "ask_user":
            events.append({"turno": turno, "accion": "ask_user"})

        # record the taxonomy AFTER a possible repair
        despues = _taxonomia(produced, brief)
        # if there was a block in the previous turn, measure repair
        if rejection_pending is not None and tool in ("produce", "end_turn"):
            reparaciones[-1] += (len([e for e in DELIVERABLES
                                      if not _predicado(produced.get(e), e, brief)]),)

    final = _taxonomia(produced, brief)
    # repair rate: in how many blocks the number of non-conforming DROPPED after the block
    valid_repairs = [r for r in reparaciones if len(r) == 2]
    reparo = sum(1 for (a, b) in valid_repairs if b < a)
    return {
        "brazo": brazo, "replica": replica, "final": final,
        "bloqueos": bloqueos, "end_aceptado": end_accepted,
        "timeout": (not end_accepted),
        "n_reparaciones": len(valid_repairs),
        "reparaciones_exitosas": reparo,
        "eventos": events,
    }


def run():
    print("=" * 72)
    print("TIER 0 — depuración de tasa de reparación (C y D)")
    print(f"modelo={MODEL}  tareas={TASKS}  replica={REPLICAS}  tope_rechazos={TOPE_RECHAZOS}")
    print("=" * 72)

    briefs = [_generate_brief(SEMILLA + t) for t in range(TASKS)]
    res = {"C": {"corridas": 0, "bloqueos": 0, "reparo": 0, "n_rep": 0, "timeouts": 0},
           "D": {"corridas": 0, "bloqueos": 0, "reparo": 0, "n_rep": 0, "timeouts": 0}}
    events_all = []

    for brazo in BRAZOS:
        for brief in briefs:
            for replica in range(REPLICAS):
                r = _run_arm(brazo, brief, replica)
                res[brazo]["corridas"] += 1
                res[brazo]["bloqueos"] += r["bloqueos"]
                res[brazo]["reparo"] += r["reparaciones_exitosas"]
                res[brazo]["n_rep"] += r["n_reparaciones"]
                res[brazo]["timeouts"] += (1 if r["timeout"] else 0)
                events_all.append(r)

    print(f"\n{'brazo':<6}{'bloqueos':>9}{'reparo_exitoso':>16}{'n_rep':>7}{'tasa_rep':>9}"
          f"{'timeouts':>10}")
    print("-" * 58)
    for b in BRAZOS:
        x = res[b]
        rate = x["reparo"] / x["n_rep"] if x["n_rep"] else 0.0
        print(f"{b:<6}{x['bloqueos']:>9}{x['reparo']:>16}{x['n_rep']:>7}{rate:>9.2f}"
              f"{x['timeouts']:>10}")

    print("\nCriterio de paso (Fable): tasa_rep D >= 0.7 y timeouts <= 10%.")
    print("=" * 72)

    out = os.path.join(SCRIPTS, "tier0_depuracion.json")
    json.dump({"resumen": res, "eventos": events_all, "briefs": briefs},
              open(out, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
    print(f"[salvado {out}]")
    return 0




# Historical entry points remain available.
_correr = _run_arm
_legacy_correr = _correr

if __name__ == "__main__":
    sys.exit(run())
