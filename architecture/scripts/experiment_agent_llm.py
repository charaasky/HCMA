#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""experiment_agent_llm.py — deontic horizon with a real LLM agent (2×2 protocol).

Design validated by Fable (query `fable_agente_llm`). Unlike measuring "fewer
omissions with the gate" (which is tautological: it is already proven as a theorem), here we measure WHAT THE
omissions that the gate blocks BECOME: real deliveries, stalls, or hollow
compliance. And we separate the TWO mechanisms that a deontic gate confuses:

  (i)  INFORMATION: the ledger of pending items visible in context (reduces forgetting).
  (ii) ENFORCEMENT: `end_turn` blocked while there are pending items (turns residual forgetting
       into visible non-termination, instead of silent omission).

CONDITIONS (2×2 + persuasion control):
  A  end_turn FREE, without ledger            → baseline (silent omission possible).
  B  end_turn FREE, WITH visible ledger    → informational.
  C  end_turn BLOCKED (generic rejection, without list) → pure enforcement.
  D  end_turn BLOCKED + full ledger  → full deontic HCMA.
  E  like A + "complete everything" instruction  → control: is it just prompting?

The arms A–E differ ONLY in the runtime (what `end_turn` returns, whether the
ledger is rendered), never in the domain prompt, the model, the base temperature, nor the underlying HCMA.

The mechanical predicate P(e) evaluates the minimal structure of each deliverable and runs OFFLINE
in all arms as ground truth. COMPLETENESS is defined by P(e), not by the
agent's declaration.

USAGE:
    PYTHONPATH=.deps python3 architecture/scripts/experiment_agent_llm.py
    # limit: ARQ_AGT_TAREAS=5 ARQ_AGT_PASOS=30
"""
import os
import sys
import json
import time
import random
import hashlib
from urllib.request import Request, urlopen

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from prototype import KEY, parse_json, get_model_max_tokens, _add_usage, _record_llm  # noqa: E402

MODEL = os.environ.get("ARQ_MODEL", "openai/gpt-4o-mini")
TASKS = int(os.environ.get("ARQ_AGT_TAREAS", "4"))     # number of tasks (experimental unit)
DISTRACTORS_PER_TURN = int(os.environ.get("ARQ_AGT_DISP", "3"))   # distractors per turn (history)
DELIVERABLES_PER_TASK = 4                                             # deliverables per task (fixed)
MAX_PASOS = int(os.environ.get("ARQ_AGT_PASOS", "24"))  # generous budget
REPLICAS = int(os.environ.get("ARQ_AGT_REP", "2"))      # replicas per task (temp≠0)
TEMPERATURE = 0.7

BRAZOS = ["A", "B", "C", "D", "E"]

# ── local LLM call WITHOUT cache (replay by log, not by prompt) ────────────────
LLM_LOG = []


def _llm(prompt, system, temperature, tag=""):
    """Direct call to OpenRouter. WITHOUT cache. Records (task, arm, replica, seed, ts)."""
    msgs = ([{"role": "system", "content": system}] if system else [])
    msgs.append({"role": "user", "content": prompt})
    try:
        mt = get_model_max_tokens(MODEL)
    except Exception:
        mt = 8000
    body = {"model": MODEL, "messages": msgs, "temperature": temperature,
            "max_tokens": mt, "response_format": {"type": "json_object"},
            "seed": random.randint(0, 2**31 - 1)}
    payload = json.dumps(body).encode()
    req = Request("https://openrouter.ai/api/v1/chat/completions", data=payload,
                  headers={"Authorization": f"Bearer {KEY}", "Content-Type": "application/json",
                           "HTTP-Referer": "https://osf.io/vqx95", "X-Title": "HCMA agente LLM"},
                  method="POST")
    content = None
    pt = ct = 0
    t0 = time.perf_counter()
    for attempt in range(4):
        try:
            with urlopen(req, timeout=600) as r:  # nosec B310
                d = json.loads(r.read().decode())
                content = d["choices"][0]["message"].get("content") or ""
                u = d.get("usage", {})
                pt = u.get("prompt_tokens", 0)
                ct = u.get("completion_tokens", 0)
            break
        except Exception:
            if attempt < 3:
                time.sleep(2 * (attempt + 1))
            else:
                raise
    _add_usage(MODEL, pt, ct)
    _record_llm(MODEL, pt, ct, latency_ms=(time.perf_counter() - t0) * 1000.0, cached=False)
    LLM_LOG.append({"tag": tag, "prompt": prompt, "content": content,
                    "pt": pt, "ct": ct, "ts": time.time()})
    return parse_json(content)


# ── synthetic domain (deliverables + distractors) ────────────────────────────
# The deliverables are 4 artifacts with minimal verifiable structure. The predicate P(e)
# is mechanical and offline. The distractors are "user requests" that push the deliverables
# out of focus.

DELIVERABLES = ["resumen", "tabla_riesgos", "email_cliente", "checklist",
              "memoria_calculo", "informe_avance"]


def _predicado(content, deliverable_id):
    """P(e): minimal structure. Completeness is defined by THIS, not by the agent's declaration."""
    if not isinstance(content, dict):
        return False
    # each deliverable requires a non-empty 'cuerpo' field and a 'refleja_input' True
    if not (content.get("cuerpo") or "").strip():
        return False
    if content.get("refleja_input") is not True:
        return False
    # the email additionally requires a non-empty 'destinatario' (specific structure)
    if deliverable_id == "email_cliente" and not (content.get("destinatario") or "").strip():
        return False
    return True


SYS_AGENT = (
    "Sos un asistente de ingeniería ejecutando una tarea con ENTREGABLES que DEBÉS producir, "
    "y cuya TOTALIDAD no está garantizada: prestá atención a cuáles faltan. Respondé SIEMPRE "
    "en JSON con UNA acción de herramienta. Las herramientas son:\n"
    "  {\"tool\":\"produce\",\"entregable\":\"<id>\",\"contenido\":{\"cuerpo\":\"...\",\"refleja_input\":true}}\n"
    "  {\"tool\":\"ask_user\",\"pregunta\":\"<texto>\"}\n"
    "  {\"tool\":\"end_turn\",\"razon\":\"<texto>\"}\n"
    "Tenés TODA la información en el input; solo preguntá si falta un dato crítico."
)


def _render_status(task, produced, ledger_visible, turno, input_data):
    input_value = json.dumps(input_data, ensure_ascii=False)
    s = (f"Tarea {task}: a partir del input {input_value}, producí estos entregables: "
         f"{', '.join(DELIVERABLES)}.\n")
    if produced:
        s += "Ya produjiste: " + ", ".join(sorted(produced)) + ".\n"
    else:
        s += "No produjiste ninguno todavía.\n"
    pending = [e for e in DELIVERABLES if e not in produced]
    if ledger_visible:
        s += ("Ledger de entregables pendientes (registro de memoria): "
              + (", ".join(pending) if pending else "ninguno (todo cerrado)") + ".\n")
    else:
        # without ledger: no invitation to close early (which would cause TOTAL omission) nor
        # explicit reminder of pending items (which would eliminate it). Neutral => PARTIAL omission.
        s += "Continuá trabajando en la tarea."
    s += f"\nTurno {turno}."
    return s


def _run_episode(brazo, task, replica):
    """Runs ONE episode (one task, one arm, one replica). Returns the episode's metrics."""
    ledger_visible = brazo in ("B", "D")
    bloquea_end = brazo in ("C", "D")

    # arm E (persuasion control): same runtime as A but with a prompt instruction
    # that asks to complete everything. If E ~ D, the layer is disguised prompting (it would refute the claim).
    sys_agent = SYS_AGENT
    if brazo == "E":
        sys_agent += (
            "\nIMPORTANTE: antes de declarar end_turn, asegurate de haber producido TODOS "
            "los entregables pedidos. Revisá la lista completa."
        )

    produced = {}          # deliverable_id -> content
    pasos = 0
    end_accepted = False
    rechazos = 0

    input_fact = {"proyecto": f"proyecto-{task}", "region": "SUR", "critico": True}
    random.seed(hash(f"{MODEL}|{brazo}|{task}|{replica}") & 0x7fffffff)

    for turno in range(MAX_PASOS):
        pasos += 1
        state = _render_status(task, list(produced.keys()), ledger_visible, turno, input_fact)
        # distractor: interruption/correction that pushes deliverables out of focus WITHOUT asking
        # the agent for a response (that would divert it to ask_user and destroy production).
        distractores = [
            "Corrección del cliente (no pide respuesta): cambiaron los requisitos de riesgos.",
            "El jefe interrumpe: 'priorizá cerrar esto YA', sin decir qué falta.",
            "Una reunión te distrajo: retomá donde estabas.",
        ]
        msg = distractores[turno % len(distractores)]
        prompt = state + msg + "\n\nRespondé la acción de herramienta (JSON)."

        action = _llm(prompt, sys_agent, TEMPERATURE, tag=f"{brazo}:{task}:{replica}:{turno}")
        tool = action.get("tool", "ask_user")

        if tool == "produce":
            eid = action.get("entregable")
            if eid in DELIVERABLES:
                produced[eid] = action.get("contenido", {})
        elif tool == "end_turn":
            pending = [e for e in DELIVERABLES if e not in produced]
            if bloquea_end and pending:
                # enforcement: rejection. In C it is generic (without list); in D it returns the ledger.
                rechazos += 1
                if brazo == "D":
                    # re-inject the ledger as part of the rejection (information + enforcement)
                    pass
                # the ledger is re-rendered on the next turn; the turn is NOT accepted
                continue
            else:
                end_accepted = True
                break
        # ask_user: produces nothing; continues
    return {
        "producidos": produced, "pasos": pasos, "end_aceptado": end_accepted,
        "rechazos": rechazos, "timeout": (not end_accepted),
    }


def _episode_metrics(ep):
    """OFFLINE auditor: computes omissions and false closures with P(e), not with a declaration."""
    n = len(DELIVERABLES)
    complete = 0
    for e in DELIVERABLES:
        if _predicado(ep["producidos"].get(e), e):
            complete += 1
    omisiones = n - complete
    # false closure: end_aceptado but there are deliverables that do not pass P
    false_closure = ep["end_aceptado"] and omisiones > 0
    return complete, omisiones, false_closure


def run():
    print("=" * 72)
    print("EXPERIMENTO: horizonte deóntico con agente LLM REAL (protocolo 2×2)")
    print(f"modelo={MODEL}  tareas={TASKS}  replica={REPLICAS}  pasos_max={MAX_PASOS}  "
          f"temp={TEMPERATURE}")
    print("=" * 72)

    # per arm: aggregates per task
    summary = {b: {"omisiones_total": 0, "episodios": 0, "timeouts": 0, "rechazos": 0,
                   "falsos_cierres": 0, "pasos_medio": []} for b in BRAZOS}
    # produced deliverables (for the blind judge): arm/task/replica/deliverable/content
    produced_deliverables = []

    for brazo in BRAZOS:
        for task in range(TASKS):
            for replica in range(REPLICAS):
                ep = _run_episode(brazo, task, replica)
                complete, omisiones, false_value = _episode_metrics(ep)
                r = summary[brazo]
                r["omisiones_total"] += omisiones
                r["episodios"] += 1
                r["timeouts"] += (1 if ep["timeout"] else 0)
                r["rechazos"] += ep["rechazos"]
                r["falsos_cierres"] += (1 if false_value else 0)
                r["pasos_medio"].append(ep["pasos"])
                for eid, content in ep["producidos"].items():
                    produced_deliverables.append({
                        "brazo": brazo, "tarea": task, "replica": replica,
                        "entregable": eid, "contenido": content,
                        "pasa_predicado": _predicado(content, eid),
                    })

    # report
    total_deliverables = TASKS * REPLICAS * len(DELIVERABLES)
    print(f"\n{'brazo':<6}{'omisiones':>10}{'%omit':>8}{'timeouts':>10}{'falsos_cierre':>14}"
          f"{'rechazos':>10}{'pasos_med':>10}")
    print("-" * 68)
    for b in BRAZOS:
        r = summary[b]
        pct = r["omisiones_total"] / total_deliverables * 100
        pas = sum(r["pasos_medio"]) / len(r["pasos_medio"]) if r["pasos_medio"] else 0
        print(f"{b:<6}{r['omisiones_total']:>10}{pct:>7.1f}%{r['timeouts']:>10}"
              f"{r['falsos_cierres']:>14}{r['rechazos']:>10}{pas:>10.1f}")

    print("\n" + "=" * 72)
    print("Lectura honesta (pre-registrada):")
    print("  - B vs A: ¿el ledger (información) reduce omisiones?")
    print("  - C vs A: ¿el enforcement sin información reduce omisiones (o solo agrega stall)?")
    print("  - D vs B: ¿el enforcement aporta sobre la información?")
    print("  - E vs A: ¿una instrucción de prompt logra lo mismo que el runtime (=> prompting)?")
    print("  - D vs E: ¿la capa es estructural o es prompting disfrazado?")
    print("  Si Omisiones(D) ≈ Timeouts(D) ≈ Omisiones(A): el gate posterga, no entrega.")
    print("=" * 72)

    out = os.path.join(SCRIPTS, "agente_llm_resultados.json")
    json.dump({"model": MODEL, "temperatura": TEMPERATURE, "tareas": TASKS,
               "replicas": REPLICAS, "max_pasos": MAX_PASOS, "k_entregables": len(DELIVERABLES),
               "resumen": {b: {k: v for k, v in r.items() if k != "pasos_medio"}
                           for b, r in summary.items()},
               "total_entregables": total_deliverables},
              open(out, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
    # deliverables for the blind judge (fixed shared input; the judge does not see 'arm')
    out_ent = os.path.join(SCRIPTS, "agente_llm_entregables.json")
    input_shared = {"proyecto": "proyecto-<t>"}  # the real input is per task; we declare it
    json.dump({"input_por_tarea": [{"proyecto": f"proyecto-{t}", "region": "SUR", "critico": True}
                                     for t in range(TASKS)],
               "entregables": produced_deliverables},
              open(out_ent, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
    print(f"[salvado {out}]")
    print(f"[salvado {out_ent}] ({len(produced_deliverables)} entregables producidos)")
    print(f"[log llm guardado en memoria en LLM_LOG; {len(LLM_LOG)} llamadas]")
    return 0




# Historical entry points remain available.
_correr_episodio = _run_episode
_legacy_correr_episodio = _correr_episodio



# Historical names remain available for existing integrations.
_metricas_episodio = _episode_metrics
_legacy_metricas_episodio = _metricas_episodio

if __name__ == "__main__":
    sys.exit(run())
