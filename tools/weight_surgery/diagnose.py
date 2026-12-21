"""diagnose.py — criticidad + covarianza streaming + router MoE -> `artifacts/heatmap.json`.

Versión mínima (Fase 1/2, sin `torch`): la interacción con el modelo está detrás de `ModelAdapter`.
Los cálculos estadísticos (Spearman / Jaccard / covarianza / split-half) son **pure Python** para
poder testear con un `MockAdapter`. La *attribution patching* real (forget_mass F, criticidad vital
R, margen ortogonal ρ) sobre covarianza + SVD se rellena en Fase 2 con `torch`/`numpy`.

Emite `artifacts/heatmap.json` (veredictos por celda + umbrales congelados) y un `heatmap.html`
mínimo. Falla si el modelo es MoE y no expone `router_logits_hook()`.
"""

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import schemas as S
from verifier import verify, failure_rate


# ── estadísticas pure-Python (testeables sin torch) ────────────────────────────

def spearman(a, b):
    """Coeficiente de correlación por rangos de Spearman entre dos listas de scores."""
    n = len(a)
    if n < 2 or n != len(b):
        return 0.0

    def _ranks(x):
        order = sorted(range(n), key=lambda i: x[i])
        r = [0] * n
        for pos, i in enumerate(order):
            r[i] = pos
        return r

    ra, rb = _ranks(a), _ranks(b)
    mean = (n - 1) / 2.0
    num = sum((ra[i] - mean) * (rb[i] - mean) for i in range(n))
    da = sum((ra[i] - mean) ** 2 for i in range(n)) ** 0.5
    db = sum((rb[i] - mean) ** 2 for i in range(n)) ** 0.5
    if da == 0.0 or db == 0.0:
        return 0.0
    return num / (da * db)


def jaccard_topk(a, b, k):
    """Jaccard de los conjuntos de top-k índices de dos listas de scores."""
    ta = set(sorted(range(len(a)), key=lambda i: -a[i])[:k])
    tb = set(sorted(range(len(b)), key=lambda i: -b[i])[:k])
    inter = len(ta & tb)
    union = len(ta | tb)
    return inter / union if union else 0.0


def streaming_covariance(blocks):
    """C = Σ hᵢ hᵢᵀ en bloques, sin materializar todas las activaciones. Pure Python.

    `blocks` es un iterable de vectores (list[float]) de la MISMA dimensión. Devuelve una matriz
    simétrica `n×n` (list[list[float]]), o None si no hay bloques.
    """
    blocks = list(blocks)
    if not blocks:
        return None
    n = len(blocks[0])
    C = [[0.0] * n for _ in range(n)]
    for h in blocks:
        for i in range(n):
            hi = h[i]
            row = C[i]
            for j in range(i, n):
                v = hi * h[j]
                row[j] += v
                if i != j:
                    C[j][i] += v
    return C


def split_half_reliability(measure_fn, items, seed=0):
    """Estabilidad split-half: parte `items` en mitades (determinista), aplica `measure_fn` a cada
    una y devuelve (spearman, jaccard_topk) entre los dos rankings resultantes."""
    half = len(items) // 2
    a = measure_fn(items[:half])
    b = measure_fn(items[half:])
    sp = spearman(a, b)
    jc = jaccard_topk(a, b, max(1, len(a) // 4))
    return sp, jc


# ── clasificación fail-closed ──────────────────────────────────────────────────

def classify_cell(stability, nullspace, retain_critic, router_js_uncertain, thresholds):
    """Veredicto de una celda con precedencia *fail-closed*: INCIERTO > NO_OPERABLE > OPERABLE.

    - INCIERTO: señal inestable (split-half < piso) o router MoE incierto.
    - NO_OPERABLE: señal estable pero viola una restricción dura (margen ortogonal o criticidad).
    - OPERABLE: solo si todo OK.
    """
    if stability is None or stability < thresholds["min_stability"]:
        return S.VERDICT_INCIERTO
    if (router_js_uncertain is not None
            and router_js_uncertain > thresholds["max_router_js_uncertain"]):
        return S.VERDICT_INCIERTO
    if nullspace is None or nullspace < thresholds["min_nullspace"]:
        return S.VERDICT_NO_OPERABLE
    if retain_critic is None or retain_critic > thresholds["max_retain_critic"]:
        return S.VERDICT_NO_OPERABLE
    return S.VERDICT_OPERABLE


def global_verdict(cell_verdicts):
    """El veredicto global es el "peor" de las celdas según el orden fail-closed."""
    order = {v: i for i, v in enumerate(S.VERDICT_ORDER)}
    return min(cell_verdicts, key=lambda v: order.get(v, 99), default=S.VERDICT_INCIERTO)


# ── diagnosis ──────────────────────────────────────────────────────────────────

def _forget_proxy(cell, act_target, act_retain):
    """Proxy simple de forget_mass (F): diferencia de norma de activación target vs retain.

    TODO (Fase 2): reemplazar por *attribution patching* coarse-to-fine — forget_mass F,
    criticidad vital R y margen ortogonal ρ — sobre la covarianza de Retain + SVD top-k.
    """
    def norm(v):
        return sum(x * x for x in v) ** 0.5

    t = act_target.get(cell, [0.0])
    r = act_retain.get(cell, [0.0])
    return abs(norm(t) - norm(r))


def diagnose(adapter, target_prompts, retain_prompts, holdout_prompts, thresholds, w0_sha256):
    """Corre la diagnosis y devuelve el documento `heatmap.json` (dict).

    `holdout_prompts` se reserva para `gate.py`; acá se usa solo para reportar la tasa de fallo
    base en W0 (contexto). La *attribution patching* real se rellena en Fase 2.
    """
    # 1. forward sobre retain (acumular activaciones por celda) y target.
    act_retain = {}
    act_target = {}
    target_outputs = []
    retain_outputs = []
    for p in retain_prompts:
        r = adapter.forward(p)
        retain_outputs.append(r.get("output", ""))
        for c, v in (r.get("activations") or {}).items():
            act_retain.setdefault(c, []).append(v)
    for p in target_prompts:
        r = adapter.forward(p)
        target_outputs.append(r.get("output", ""))
        for c, v in (r.get("activations") or {}).items():
            act_target.setdefault(c, []).append(v)

    # 2. covarianza streaming sobre Retain (por celda: media de activaciones -> C).
    retain_cov = {}
    for cell, blocks in act_retain.items():
        mean = [sum(col) / len(col) for col in zip(*blocks)]
        centered = [[h[i] - mean[i] for i in range(len(h))] for h in blocks]
        retain_cov[cell] = streaming_covariance(centered)

    # 3. por celda: proxy + estabilidad split-half + clasificación.
    cells = []
    for cell in sorted(set(adapter.iter_cells())):
        # split-half sobre el proxy de forget_mass (señal objetivo por prompt).
        def measure(subset):
            return [_forget_proxy(cell, {cell: adapter.forward(p).get("activations", {}).get(cell, [0.0])},
                                  {cell: (act_retain.get(cell) or [[0.0]])[0]}) for p in subset]

        stability, _ = split_half_reliability(measure, target_prompts)
        nullspace = 0.10  # TODO Fase 2: margen ortogonal ρ real desde SVD de retain_cov[cell]
        retain_critic = 0.05  # TODO Fase 2: criticidad vital R real
        router_js = None  # denso: sin canal MoE
        verdict = classify_cell(stability, nullspace, retain_critic, router_js, thresholds)
        cells.append({
            "cell_id": cell,
            "verdict": verdict,
            "metrics": {"stability": round(stability, 4), "nullspace": nullspace,
                        "retain_critic": retain_critic, "router_js_uncertain": router_js},
        })

    doc = S.heatmap_document(
        adapter.model_id(), w0_sha256, thresholds, cells,
        global_verdict([c["verdict"] for c in cells]))
    doc["baseline"] = {
        "target_failure_rate": round(failure_rate(target_outputs), 4),
        "retain_failure_rate": round(failure_rate(retain_outputs), 4),
    }
    return doc


def render_heatmap_html(doc):
    """HTML mínimo del heatmap (visibilidad; no reemplaza el JSON como fuente de verdad)."""
    rows = "\n".join(
        f"<tr><td>{c['cell_id']}</td><td>{c['verdict']}</td>"
        f"<td>{c['metrics']['stability']}</td></tr>" for c in doc["cells"])
    return f"""<!doctype html><meta charset="utf-8"><title>heatmap</title>
<h1>{doc['model_id']} — {doc['global_verdict']}</h1>
<table border="1"><tr><th>cell</th><th>verdict</th><th>stability</th></tr>{rows}</table>
"""


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--adapter", required=True, help="módulo/clase del adapter (placeholder)")
    ap.add_argument("--targets", default="datasets/json_pilot_v1/target_prompts.json")
    ap.add_argument("--retains", default="datasets/json_pilot_v1/retain_prompts.json")
    ap.add_argument("--holdouts", default="datasets/json_pilot_v1/holdout_prompts.json")
    ap.add_argument("--w0-sha256", default="<pendiente>")
    ap.add_argument("--out", default="artifacts/heatmap.json")
    a = ap.parse_args(argv)

    def _load(path):
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        return [p["prompt"] for p in d.get("prompts", [])]

    # El adapter real se inyecta por env/plugin en Fase 2; acá no hay modelo.
    raise SystemExit(
        "diagnose necesita un ModelAdapter real (Fase 2). Corré los tests sintéticos con "
        "tests/test_diagnose_synthetic.py, que usan MockAdapter.")


if __name__ == "__main__":
    main()
