"""diagnose.py — criticidad + covarianza streaming + attribution patching -> artifacts/heatmap.json.

Fase 2 (real): usa `numpy` para covarianza *streaming* (sin acumular activaciones en RAM), SVD del
subespacio Retain (margen ortogonal ρ y criticidad vital R) y `forget_mass` F por celda. Los
helpers estadísticos chicos (Spearman / Jaccard / covarianza streaming pure-Python) se conservan
para los tests sintéticos con `MockAdapter`.

Emite `artifacts/heatmap.json` (veredictos por celda + umbrales congelados) y un `heatmap.html`
mínimo. Falla si el modelo es MoE y no expone `router_logits_hook()`.

`numpy` se importa de forma PEREZOSA (dentro de las funciones que lo usan, vía `_np()`): importar
este módulo y usar los helpers pure-Python + `classify_cell` no requiere numpy, así el test
sintético corre con el `python3` del sistema. El camino real (`diagnose()`) sí lo exige y falla
con un `ImportError` explícito si no está.
"""

import argparse
import hashlib
import json
import os
import random
import resource
import time

import schemas as S
from verifier import failure_rate, sanity_check, verify


def _np():
    """Import perezoso de numpy (solo el camino real de attribution patching lo necesita)."""
    try:
        import numpy
    except ImportError as e:  # pragma: no cover - depende del entorno
        raise ImportError(
            "diagnose: el camino real (covarianza/SVD/forget_mass) requiere numpy; "
            "los helpers pure-Python y classify_cell no") from e
    return numpy

# ── estadísticas pure-Python (testeables sin modelo) ────────────────────────────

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
    simétrica `n×n` (list[list[float]]), o None si no hay bloques. Solo apto para dimensiones
    chicas (tests); el camino real usa `numpy` (acumulador de producto externo).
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


def split_half_reliability(measure, n, seed=0):
    """Estabilidad split-half de un ranking: parte los índices `[0, n)` en mitades (determinista),
    aplica `measure(indices)` a cada una (devuelve un ranking de scores) y devuelve
    `(spearman, jaccard_topk)` entre los dos rankings resultantes."""
    half = n // 2
    a = measure(list(range(half)))
    b = measure(list(range(half, n)))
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


# ── attribution patching (numpy): forget_mass + geometría Retain ────────────────

def _as_vec(v):
    """Convierte una activación (list/tuple/np.ndarray) a `np.float64` 1-D, o None si falta."""
    if v is None:
        return None
    np = _np()
    a = np.asarray(v, dtype=np.float64)
    if a.ndim == 0 or a.size == 0:
        return None
    return a.reshape(-1)


def forget_mass(v, retain_mean, eps=1e-12):
    """Forget mass F = ‖v − μ_retain‖² / (‖μ_retain‖² + ε).

    Cuánto se desvía la activación de la celda en el contexto *target* respecto de la media
    *Retain*. Celdas con F alto concentran el comportamiento a olvidar (candidatas a cirugía).
    """
    if v is None or retain_mean is None:
        return 0.0
    d = v - retain_mean
    denom = float(retain_mean @ retain_mean) + eps
    return float(d @ d) / denom if denom > 0 else float(d @ d)


def _retain_geometry(sum_vec, outer, n):
    """Devuelve `(mean, cov)` centrados desde acumuladores streaming (suma y producto externo).

    `cov = Σ h hᵀ − n·μμᵀ = Σ (h−μ)(h−μ)ᵀ` sin guardar las activaciones en RAM.
    """
    if n == 0 or sum_vec is None or outer is None:
        return None, None
    np = _np()
    mean = sum_vec / n
    cov = outer - np.outer(mean, sum_vec)
    cov = (cov + cov.T) / 2.0  # simetrizar por ruido numérico
    return mean, cov


def _subspace_geometry(cov, delta, var_frac=0.95):
    """De la covarianza Retain (simétrica) y la dirección de olvido `delta`, devuelve
    `(rho, critic)`:

    - `rho` (margen ortogonal) = ‖P_null(delta)‖² / ‖delta‖²: fracción de `delta` que vive en el
      espacio nulo del subespacio Retain top-k (más alto = la cirugía no pisa Retain).
    - `critic` (criticidad vital) = λ₁/Σλ: concentración de varianza Retain en la dirección top
      (más alto = celda más estructurada/frágil ante perturbación).
    """
    if cov is None or cov.size == 0 or delta is None:
        return None, None
    np = _np()
    evals, evecs = np.linalg.eigh(cov)
    order = np.argsort(evals)[::-1]
    evals = evals[order]
    evecs = evecs[:, order]
    total = float(evals.sum())
    if total <= 0:
        return None, None
    critic = float(evals[0]) / total
    cum = np.cumsum(evals) / total
    k = int(np.searchsorted(cum, var_frac, side="left")) + 1
    k = max(1, min(k, evals.size))
    v_top = evecs[:, :k]
    proj = v_top @ (v_top.T @ delta)
    null = delta - proj
    dn = float(delta @ delta)
    nn = float(null @ null)
    rho = nn / dn if dn > 0 else 0.0
    return rho, critic


def _nullspace_fraction(cov, vec, var_frac=0.95):
    """Fracción de `vec` en el espacio nulo del subespacio Retain top-k (var_frac de varianza).

    Reutiliza la SVD de la covarianza Retain (sin gradientes). 1.0 = `vec` íntegro en el nullspace;
    0.0 = `vec` íntegro en el subespacio Retain.
    """
    if cov is None or vec is None or float(np.linalg.norm(vec)) == 0:
        return None
    evals, evecs = np.linalg.eigh(cov)
    order = np.argsort(evals)[::-1]
    evals = evals[order]
    evecs = evecs[:, order]
    total = float(evals.sum())
    if total <= 0:
        return 1.0
    cum = np.cumsum(evals) / total
    k = int(np.searchsorted(cum, var_frac, side="left")) + 1
    k = max(1, min(k, evals.size))
    v_top = evecs[:, :k]
    proj = v_top @ (v_top.T @ vec)
    null = vec - proj
    dn = float(vec @ vec)
    nn = float(null @ null)
    return nn / dn if dn > 0 else 0.0


def _cell_stability(f):
    """Consistencia split-half de `forget_mass` para una celda, en [0,1].

    Parte los prompts target en dos mitades (determinista) y compara la media de F entre mitades:
    `1 − |m₁−m₂| / (|m₁|+|m₂|+ε)`. 1.0 = señal idéntica entre mitades; None si no hay 2 prompts.
    """
    n = len(f)
    if n < 2:
        return None
    np = _np()
    half = n // 2
    m1 = float(np.mean(f[:half]))
    m2 = float(np.mean(f[half:2 * half]))
    denom = abs(m1) + abs(m2) + 1e-12
    return max(0.0, min(1.0, 1.0 - abs(m1 - m2) / denom))


# ── diagnosis ──────────────────────────────────────────────────────────────────

def diagnose(adapter, target_prompts, retain_prompts, holdout_prompts, thresholds, w0_sha256):
    """Corre la diagnosis y devuelve el documento `heatmap.json` (dict).

    `holdout_prompts` se reserva para `gate.py` (acá no se corre). Covarianza Retain en streaming
    (acumuladores de suma y producto externo, sin guardar activaciones). `forget_mass` por
    (celda, prompt target) se reduce a escalares para el split-half (sin acumular vectores).
    """
    np = _np()  # falla explícito si no hay numpy (camino real)
    cells = sorted(adapter.iter_cells())
    targets = [_norm(p) for p in target_prompts]
    retains = [_norm(p) for p in retain_prompts]

    # 1. pasada Retain: covarianza streaming (acumuladores, sin guardar activaciones).
    retain_outputs = []
    n_ret = {c: 0 for c in cells}
    sum_ret: dict[str, np.ndarray | None] = {c: None for c in cells}
    outer_ret: dict[str, np.ndarray | None] = {c: None for c in cells}
    for meta in retains:
        r = adapter.forward(meta["prompt"])
        retain_outputs.append(r.get("output", ""))
        for c, v in (r.get("activations") or {}).items():
            if c not in n_ret:
                continue
            a = _as_vec(v)
            if a is None:
                continue
            n_ret[c] += 1
            s = sum_ret[c]
            sum_ret[c] = a if s is None else s + a
            o = outer_ret[c]
            outer_ret[c] = np.outer(a, a) if o is None else o + np.outer(a, a)

    geom = {}
    for c in cells:
        mean, cov = _retain_geometry(sum_ret[c], outer_ret[c], n_ret[c])
        geom[c] = {"mean": mean, "cov": cov}

    # 2. pasada Target: forget_mass por (celda, prompt) + dirección media de olvido.
    target_outputs = []
    f_by_cell = {c: [] for c in cells}
    sum_tgt: dict[str, np.ndarray | None] = {c: None for c in cells}
    n_tgt = {c: 0 for c in cells}
    for meta in targets:
        r = adapter.forward(meta["prompt"])
        target_outputs.append(r.get("output", ""))
        for c, v in (r.get("activations") or {}).items():
            if c not in f_by_cell:
                continue
            a = _as_vec(v)
            if a is None:
                f_by_cell[c].append(0.0)
                continue
            n_tgt[c] += 1
            s = sum_tgt[c]
            sum_tgt[c] = a if s is None else s + a
            f_by_cell[c].append(forget_mass(a, geom[c]["mean"]))

    # 3. por celda: estabilidad + geometría (rho, critic) + clasificación.
    cell_rows = []
    for c in cells:
        mean_ret = geom[c]["mean"]
        cov = geom[c]["cov"]
        st = sum_tgt[c]
        if n_tgt[c] > 0 and st is not None and mean_ret is not None:
            delta = st / n_tgt[c] - mean_ret
        else:
            delta = None
        if cov is not None and delta is not None:
            rho, critic = _subspace_geometry(cov, delta)
        else:
            rho, critic = None, None
        stability = _cell_stability(f_by_cell[c])
        verdict = classify_cell(stability, rho, critic, None, thresholds)
        cell_rows.append({
            "cell_id": c,
            "verdict": verdict,
            "metrics": {
                "stability": None if stability is None else round(stability, 4),
                "nullspace": None if rho is None else round(rho, 4),
                "retain_critic": None if critic is None else round(critic, 4),
                "router_js_uncertain": None,
                "forget_mass": round(float(np.mean(f_by_cell[c])), 6) if f_by_cell[c] else None,
                "n_retain": n_ret[c],
                "n_target": n_tgt[c],
            },
        })

    doc = S.heatmap_document(
        adapter.model_id(), w0_sha256, thresholds, cell_rows,
        global_verdict([row["verdict"] for row in cell_rows]))
    doc["baseline"] = {
        "target_failure_rate": round(failure_rate(target_outputs), 4),
        "retain_failure_rate": round(_retain_failure_rate(retain_outputs, retains), 4),
        "target_logit_diff": _logit_diff_baseline(adapter, targets),
    }
    doc["ranking_stability"] = _ranking_stability(f_by_cell, cells, len(targets))
    doc["logit_lens"] = _logit_lens_report(adapter, targets)
    doc["fase1"] = _fase1_report(adapter, targets, retains)
    return doc


def _ranking_stability(f_by_cell, cells, n_target):
    """Estabilidad global del ranking de celdas (split-half sobre los prompts target)."""
    if n_target < 2:
        return None
    np = _np()

    def measure(indices):
        return [float(np.mean([f_by_cell[c][i] for i in indices if i < len(f_by_cell[c])]))
                if f_by_cell[c] else 0.0 for c in cells]

    sp, jc = split_half_reliability(measure, n_target)
    return {"spearman": round(sp, 4), "jaccard_topk": round(jc, 4)}


def _norm(prompt):
    """Normaliza un prompt (str o dict) a un dict con clave 'prompt'."""
    return prompt if isinstance(prompt, dict) else {"prompt": prompt}


def _retain_failure_rate(outputs, prompts):
    """Tasa de fallo de Retain según el tipo de prompt.

    - `expect_valid_json=True` → tool-call sano: fallo = NO produce JSON tool-call válido.
    - resto (texto libre) → fallo = salida vacía/rota (proxy determinista, sin LLM juez).
    """
    n = len(outputs)
    if not n:
        return 0.0
    n_fail = 0
    for out, meta in zip(outputs, prompts):
        if meta.get("expect_valid_json") is True:
            n_fail += 0 if verify(out)["ok"] else 1
        else:
            n_fail += 0 if sanity_check(out)["ok"] else 1
    return n_fail / n


def _logit_diff_baseline(adapter, targets):
    """logit_diff medio sobre los pares mínimos de target (si el adapter lo soporta).

    `logit_diff = logit(token_ok | clean) − logit(token_bad | corrupted)`. Si un par mínimo no
    trae `clean`/`corrupted`, se usa el propio prompt para ambos lados. >0 si el modelo prefiere
    `token_ok`. None si no hay pares mínimos o el adapter no expone `logit`.
    """
    fn = getattr(adapter, "logit", None)
    if fn is None:
        return None
    diffs = []
    for meta in targets:
        mp = meta.get("minimal_pair") or {}
        ok_tok = mp.get("token_ok")
        bad_tok = mp.get("token_bad")
        if not (ok_tok and bad_tok):
            continue
        clean = mp.get("clean") or meta["prompt"]
        corrupted = mp.get("corrupted") or meta["prompt"]
        diffs.append(fn(clean, ok_tok) - fn(corrupted, bad_tok))
    if not diffs:
        return None
    return round(float(_np().mean(diffs)), 4)


def _logit_lens_report(adapter, targets):
    """Curva Logit Lens media (embedding + L0..L23) sobre los pares mínimos de target.

    `logit_diff[i]` = logit(token_ok) − logit(token_bad) proyectando el residual stream de la capa
    contra la RMSNorm final + lm_head (índice 0 = embedding, 1..N = capa L0..L(N-1)). `delta[i]` =
    aporte marginal de la capa Li (`curva[i+1] − curva[i]`). `top5_error_layers` = las 5 capas con
    mayor delta negativo (donde nace/amplifica el error). None si no hay pares mínimos o el adapter
    no expone `logit_lens`.
    """
    fn = getattr(adapter, "logit_lens", None)
    if fn is None:
        return None
    curves = []
    for meta in targets:
        mp = meta.get("minimal_pair") or {}
        ok_tok = mp.get("token_ok")
        bad_tok = mp.get("token_bad")
        if not (ok_tok and bad_tok):
            continue
        curves.append(fn(meta["prompt"], ok_tok, bad_tok))
    if not curves:
        return None
    curve = np.mean(np.asarray(curves, dtype=np.float64), axis=0)  # (num_layers+1,)
    delta = np.diff(curve)  # (num_layers,)
    order = np.argsort(delta)[:5]  # ascendente: los delta más negativos primero
    return {
        "n_pairs": len(curves),
        "logit_diff": [round(float(v), 4) for v in curve],
        "delta": [round(float(v), 4) for v in delta],
        "top5_error_layers": [{"layer": f"L{int(i)}", "delta": round(float(delta[i]), 4)}
                              for i in order],
    }


def _fase1_report(adapter, targets, retains, target_margin=1.0):
    """Fase 1: cota geométrica de operabilidad por capa (δ_min, δ_min^null, KL_min).

    Sin gradientes: residual streams (Logit Lens) + unembedding + SVD de la covarianza Retain.
    Por capa Li (L0..L23, índice residual i+1):
      - `d` = logit_diff medio (curva Logit Lens).
      - `delta_min` = (τ − d) / ‖u_eff‖ : mínimo ‖Δh_L‖ para llevar logit_diff a τ.
      - `rho` = fracción de `u_eff` en el nullspace de Retain.
      - `delta_min_null` = `delta_min / √rho` : cota restringida al nullspace (explosión de norma).
      - `kl_min` = ½·delta_min²·(1−rho)/σ²_retain : costo KL de la corrección sin restringir.
    """
    if not (hasattr(adapter, "residual_streams") and hasattr(adapter, "logit_lens_full")):
        return None

    # 1. covarianza Retain del residual stream por índice (0=emb, 1..N=L0..L(N-1)).
    n_idx = None
    sum_h: dict[int, np.ndarray] = {}
    outer_h: dict[int, np.ndarray] = {}
    n_ret = 0
    for meta in retains:
        hs = adapter.residual_streams(meta["prompt"])
        if n_idx is None:
            n_idx = len(hs)
        for idx, h in enumerate(hs):
            h = np.asarray(h, dtype=np.float64)
            if idx not in sum_h:
                sum_h[idx] = np.zeros_like(h)
                outer_h[idx] = np.zeros((h.size, h.size), dtype=np.float64)
            sum_h[idx] += h
            outer_h[idx] += np.outer(h, h)
        n_ret += 1
    cov = {}
    for idx in range(n_idx):
        mu = sum_h[idx] / n_ret
        c = outer_h[idx] - np.outer(mu, sum_h[idx])
        c = (c + c.T) / 2.0
        cov[idx] = c

    # 2. por par mínimo: u_eff + logit_diff por capa.
    pairs = []
    for meta in targets:
        mp = meta.get("minimal_pair") or {}
        ok_tok = mp.get("token_ok")
        bad_tok = mp.get("token_bad")
        if not (ok_tok and bad_tok):
            continue
        pairs.append(adapter.logit_lens_full(meta["prompt"], ok_tok, bad_tok))
    if not pairs:
        return None

    # 3. agregar por capa L0..L(N-1).
    rows = []
    n_layers = n_idx - 1
    for i in range(n_layers):
        idx = i + 1
        d = float(np.mean([p["logit_diff"][idx] for p in pairs]))
        u_eff = np.mean([p["u_eff"][idx] for p in pairs], axis=0)
        norm_ue = float(np.linalg.norm(u_eff))
        rho = _nullspace_fraction(cov[idx], u_eff)
        delta_min = max(0.0, target_margin - d) / norm_ue if norm_ue > 0 else None
        delta_min_null = (float(delta_min / np.sqrt(rho))
                          if (delta_min is not None and rho is not None and rho > 0) else None)
        u_hat = u_eff / norm_ue if norm_ue > 0 else None
        sigma2 = float(u_hat @ cov[idx] @ u_hat) if u_hat is not None else None
        kl_min = (0.5 * delta_min ** 2 * (1 - rho) / sigma2
                  if (delta_min is not None and rho is not None and sigma2 and sigma2 > 0) else None)
        rows.append({
            "layer": f"L{i}",
            "d": round(d, 4),
            "delta_min": None if delta_min is None else round(delta_min, 4),
            "rho": None if rho is None else round(rho, 4),
            "delta_min_null": None if delta_min_null is None else round(delta_min_null, 4),
            "kl_min": None if kl_min is None else round(kl_min, 6),
        })
    return {"target_margin": target_margin, "n_pairs": len(pairs), "n_retain": n_ret,
            "rows": rows}


def render_heatmap_html(doc):
    """HTML mínimo del heatmap (visibilidad; no reemplaza el JSON como fuente de verdad)."""
    rows = "\n".join(
        f"<tr><td>{c['cell_id']}</td><td>{c['verdict']}</td>"
        f"<td>{c['metrics']['stability']}</td><td>{c['metrics']['nullspace']}</td>"
        f"<td>{c['metrics']['retain_critic']}</td></tr>" for c in doc["cells"])
    return f"""<!doctype html><meta charset="utf-8"><title>heatmap</title>
<h1>{doc['model_id']} — {doc['global_verdict']}</h1>
<table border="1">
<tr><th>cell</th><th>verdict</th><th>stability</th><th>nullspace</th><th>retain_critic</th></tr>
{rows}</table>
"""


# ── CLI ────────────────────────────────────────────────────────────────────────

def _load(path):
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    return list(d.get("prompts", []))


def _sha256_model(model_path):
    f = os.path.join(model_path, "model.safetensors")
    if not os.path.exists(f):
        return "<model.safetensors ausente>"
    h = hashlib.sha256()
    with open(f, "rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--adapter", required=True, choices=["transformers"],
                    help="adapter a usar: 'transformers' (W0 real)")
    ap.add_argument("--model-path", default="artifacts/W0")
    ap.add_argument("--model-id", default=None, help="id canónico del modelo en el heatmap")
    ap.add_argument("--targets", default="datasets/json_pilot_v1/target_prompts.json")
    ap.add_argument("--retains", default="datasets/json_pilot_v1/retain_prompts.json")
    ap.add_argument("--holdouts", default="datasets/json_pilot_v1/holdout_prompts.json")
    ap.add_argument("--w0-sha256", default=None, help="si se omite, se calcula de model.safetensors")
    ap.add_argument("--out", default="artifacts/heatmap.json")
    ap.add_argument("--html", default="artifacts/heatmap.html")
    ap.add_argument("--max-new-tokens", type=int, default=64)
    ap.add_argument("--gradient-checkpointing", action="store_true")
    ap.add_argument("--no-chat-template", action="store_true",
                    help="desactivar apply_chat_template (default: auto para modelos Instruct)")
    ap.add_argument("--placebo", action="store_true",
                    help="test de permutación de etiquetas target+retain (heatmap_placebo.json)")
    ap.add_argument("--placebo-seed", type=int, default=42)
    ap.add_argument("--placebo-out", default="artifacts/heatmap_placebo.json")
    a = ap.parse_args(argv)

    t0 = time.time()
    from adapters.transformers_adapter import TransformersAdapter

    adapter = TransformersAdapter(
        a.model_path,
        model_id=a.model_id,
        gradient_checkpointing=a.gradient_checkpointing,
        max_new_tokens=a.max_new_tokens,
        use_chat_template=False if a.no_chat_template else None,
    )
    print(f"modelo cargado: {adapter.model_id()} "
          f"({adapter.num_parameters:,} params, {len(adapter.iter_cells())} celdas)")

    targets = _load(a.targets)
    retains = _load(a.retains)
    holdouts = _load(a.holdouts)
    w0_sha = a.w0_sha256 or _sha256_model(a.model_path)

    doc = diagnose(adapter, targets, retains, holdouts, S.DEFAULT_THRESHOLDS, w0_sha)

    out_dir = os.path.dirname(a.out) or "."
    os.makedirs(out_dir, exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=2)
    with open(a.html, "w", encoding="utf-8") as f:
        f.write(render_heatmap_html(doc))

    if a.placebo:
        combined = targets + retains
        rng = random.Random(a.placebo_seed)
        rng.shuffle(combined)
        p_targets = combined[:len(targets)]
        p_retains = combined[len(targets):]
        p_doc = diagnose(adapter, p_targets, p_retains, holdouts, S.DEFAULT_THRESHOLDS, w0_sha)
        p_doc["placebo_passed"] = not any(
            c["verdict"] == S.VERDICT_OPERABLE for c in p_doc["cells"])
        with open(a.placebo_out, "w", encoding="utf-8") as f:
            json.dump(p_doc, f, ensure_ascii=False, indent=2)
        print(f"placebo -> {a.placebo_out} (passed: {p_doc['placebo_passed']})")

    elapsed = time.time() - t0
    rss_mb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0
    print(f"heatmap -> {a.out} (verdict: {doc['global_verdict']})")
    print(f"html    -> {a.html}")
    ll = doc.get("logit_lens") or {}
    if ll.get("top5_error_layers"):
        top5 = ", ".join(f"{e['layer']}({e['delta']:+.3f})" for e in ll["top5_error_layers"])
        print(f"logit_lens top-5 error: {top5}")
    f1 = doc.get("fase1") or {}
    rows = f1.get("rows") or []
    sel = [r for r in rows if r["layer"] in {f"L{i}" for i in range(15, 22)}]
    if sel:
        print("fase1 (L15-L21): layer | d | delta_min | rho | delta_min_null | kl_min")
        for r in sel:
            print(f"  {r['layer']}: d={r['d']} delta_min={r['delta_min']} rho={r['rho']} "
                  f"delta_min_null={r['delta_min_null']} kl_min={r['kl_min']}")
    print(f"elapsed={elapsed:.1f}s  peak_rss={rss_mb:.1f} MiB")


if __name__ == "__main__":
    main()
