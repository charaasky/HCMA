"""operate.py — cirugía de pesos (AlphaEdit) proyectada al nullspace de Retain -> W1.

Fase 3. Lee `artifacts/heatmap.json`, selecciona las capas OPERABLE (Fase 1: δ_min^null ≤ δ_budget),
computa una edición rank-1 por capa (`down_proj` del MLP) proyectada al nullspace de Retain, y la
aplica en dos modos comparables A/B:

  - `bf16-naive`: ΔW = Δh_null ⊗ k_target / ‖k_target‖² en bf16 (tipo AlphaEdit).
  - `q4-aware`: la misma ΔW cuantizada a Q4 simétrica por bloques (grupo 32) con proyección alternada
    al nullspace de Retain (o clip simple con `--q4-strategy clip`).

Evalúa ambos W1 sobre `holdout_prompts` (piso de mejora) + KL real en `retain_prompts` (vía
`gate.py`) y emite `delta_manifest.json` + la tabla A/B. Nunca pisa W0 (se restaura en memoria).
"""

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import gate as G
import schemas as S


def _np():
    try:
        import numpy
    except ImportError as e:  # pragma: no cover - depende del entorno
        raise ImportError("operate: el camino real requiere numpy") from e
    return numpy


def _torch():
    try:
        import torch
    except ImportError as e:  # pragma: no cover - depende del entorno
        raise ImportError("operate: el camino real requiere torch") from e
    return torch

# ── Q4 simétrica por bloques (grupo 32) ────────────────────────────────────────

GROUP_SIZE = 32


def _quantize_q4_block(w, group_size=GROUP_SIZE):
    """Cuantiza un tensor 1D a Q4 simétrica por bloques. Devuelve (q, scales)."""
    torch = _torch()
    w = w.reshape(-1).float()
    n = w.numel()
    qs, scales = [], []
    for start in range(0, n, group_size):
        block = w[start:start + group_size]
        s = float(block.abs().max()) / 7.0
        if s <= 0:
            s = 1.0
        qs.append(torch.round(block / s).clamp(-7, 7))
        scales.append(s)
    return torch.cat(qs), torch.tensor(scales, dtype=torch.float32)


def _dequantize_q4_block(q, scales, group_size=GROUP_SIZE):
    torch = _torch()
    return torch.cat([q[i * group_size:(i + 1) * group_size] * scales[i]
                      for i in range(scales.numel())])


def _q4_roundtrip(w, group_size=GROUP_SIZE):
    """Q4 simétrico por bloques ida y vuelta: w ↦ dequantize(quantize(w))."""
    flat = w.detach().reshape(-1).float()
    q, s = _quantize_q4_block(flat, group_size)
    return _dequantize_q4_block(q, s, group_size).reshape(w.shape)


def _q4_aware_clip(w0, dw, group_size=GROUP_SIZE):
    """W1_q = Q4(W0 + ΔW) con ΔW clipeado a la grilla de Q4(W0) (no dispara escalas de bloque)."""
    torch = _torch()
    w0_flat = w0.detach().reshape(-1).float()
    _, s0 = _quantize_q4_block(w0_flat, group_size)
    w1_flat = (w0_flat + dw.detach().reshape(-1).float()).clone()
    for i in range(s0.numel()):
        lo = -7.0 * s0[i]
        hi = 7.0 * s0[i]
        w1_flat[i * group_size:(i + 1) * group_size] = torch.clamp(
            w1_flat[i * group_size:(i + 1) * group_size], lo, hi)
    q1, s1 = _quantize_q4_block(w1_flat, group_size)
    return _dequantize_q4_block(q1, s1, group_size).reshape(w0.shape)


def _q4_aware_iter(w0, dw, Vt_ret, n_iter=5, group_size=GROUP_SIZE):
    """q4-aware por proyección alternada entre la grilla Q4 (fijada a W0) y el nullspace de Retain.

    Busca un ΔW tal que el salto discreto `ΔW_q = Q4(W0 + ΔW) − Q4(W0)` caiga en el nullspace de
    K_retain, cuantizando SIEMPRE con las escalas de bloque FIJAS de `Q4(W0)` (no se recalculan, para
    no inflar la norma del edit como hace un Q4 scale-adaptive):

        ΔW ← P_null( Q4_{s0}(W0 + ΔW) − Q4_{s0}(W0) ),   n_iter veces.

    `Vt_ret` (r × 4864) es la base del subespacio Retain; `P_null(X) = X − (X @ Vt_retᵀ) @ Vt_ret`.
    Devuelve el peso final ya cuantizado (on-grid, grilla de W0), igual que `_q4_aware_clip`.
    """
    torch = _torch()
    w0f = w0.detach().float()
    _, s0 = _quantize_q4_block(w0f.reshape(-1), group_size)  # escalas FIJAS de Q4(W0)

    def q4_fixed(x):
        flat = x.reshape(-1).float()
        qs = [torch.round(flat[i * group_size:(i + 1) * group_size] / s0[i]).clamp(-7, 7)
              for i in range(s0.numel())]
        return _dequantize_q4_block(torch.cat(qs), s0, group_size).reshape(x.shape)

    q0 = q4_fixed(w0f)                              # Q4(W0) en su propia grilla
    Vt = torch.tensor(Vt_ret, dtype=torch.float32)

    def p_null(x):
        return x - (x @ Vt.T) @ Vt

    dwf = p_null(dw.detach().float())
    for _ in range(n_iter):
        dwf = p_null(q4_fixed(w0f + dwf) - q0)      # ΔW_q (grilla de W0) al nullspace de Retain
    return q4_fixed(w0f + dwf).reshape(w0.shape)


# ── geometría (nullspace de la intermedia de Retain, thin SVD) ─────────────────

def _project_nullspace_thin(K, k, var_frac=0.95):
    """Proyecta `k` al nullspace de Retain vía thin SVD de `K` (n_ret × d_intermediate).

    `k_null = k − Vt_rᵀ (Vt_r k)`, donde `Vt_r` son los top-r vectores singulares derechos
    (base del subespacio Retain). No materializa la covarianza d² (≈1,5 MB con 72 prompts).
    """
    np = _np()
    _, S, Vt = np.linalg.svd(K, full_matrices=False)  # Vt: (n_ret, d)
    var = S ** 2
    cum = np.cumsum(var) / (var.sum() + 1e-30)
    r = int(np.searchsorted(cum, var_frac, side="left")) + 1
    r = max(1, min(r, len(S)))
    Vt_r = Vt[:r]  # (r, d)
    return k - Vt_r.T @ (Vt_r @ k)


# ── selección + edición ────────────────────────────────────────────────────────

def load_heatmap(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def assert_operable(heatmap, target_cells=None):
    """Fail-closed: si el veredicto global no es OPERABLE, o alguna celda objetivo no lo es, aborta.

    `target_cells` es la lista de `cell_id` a tocar; si es None, exige que TODAS sean OPERABLE.
    Lanza ValueError con el detalle (no opera con señal incierta/no operable).
    """
    if heatmap.get("global_verdict") != S.VERDICT_OPERABLE:
        raise ValueError(f"veredicto global {heatmap.get('global_verdict')!r} != OPERABLE")
    by_cell = {c["cell_id"]: c["verdict"] for c in heatmap.get("cells", [])}
    cells = target_cells if target_cells is not None else list(by_cell)
    for cid in cells:
        if by_cell.get(cid) != S.VERDICT_OPERABLE:
            raise ValueError(f"celda {cid!r} no OPERABLE ({by_cell.get(cid)!r})")


def _load_prompts(path):
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    return list(d.get("prompts", []))


def select_target_layers(heatmap, delta_budget, layer_range=(15, 20)):
    """Capas OPERABLE (Fase 1): δ_min^null ≤ δ_budget dentro de [15, 20)."""
    rows = (heatmap.get("fase1") or {}).get("rows") or []
    layers = []
    for r in rows:
        idx = int(r["layer"][1:])
        dmin_null = r.get("delta_min_null")
        if layer_range[0] <= idx < layer_range[1] and dmin_null is not None \
                and dmin_null <= delta_budget:
            layers.append(idx)
    return sorted(layers)


def compute_edits(adapter, targets, retains, layers, delta_budget, rank=8, target_margin=1.0):
    """Edición multi-clave (AlphaEdit) de rango `rank`: ΔW = ΔV @ K_target_null⁺.

    - K_target = intermedias de los prompts target (n_tgt×4864), proyectadas al nullspace de
      K_retain (thin SVD, sin covarianza 4864²).
    - ΔV_i = δ_min_i · ĝ_L_i: desplazamiento deseado del residual de cada target hacia JSON
      (gradiente real `g_L = ∂margin/∂h_L` por backprop, no Logit Lens).
    - ΔW resuelto por mínimos cuadrados (SVD truncada de K_target_null a rango `rank`).
    """
    # 1. intermedias de Retain por capa (K_retain).
    K_retain = {layer: [] for layer in layers}
    for meta in retains:
        im = adapter.mlp_intermediates(meta["prompt"])
        for layer in layers:
            K_retain[layer].append(im[layer])

    # 2. intermedias + gradiente real + margen de Target (un forward+backward por prompt).
    K_tgt = {layer: [] for layer in layers}
    G_tgt = {layer: [] for layer in layers}
    M_tgt = []
    for meta in targets:
        feat = adapter.capture_edit_gradients(meta["prompt"])
        M_tgt.append(feat["margin"])
        for layer in layers:
            K_tgt[layer].append(feat["intermediates"][layer])
            G_tgt[layer].append(feat["grads"][layer + 1])

    # 3. ediciones por capa.
    edits = []
    np = _np()
    M = np.asarray(M_tgt, dtype=np.float64)  # (n_tgt,)
    for layer in layers:
        Kr = np.stack(K_retain[layer]).astype(np.float64)  # (n_ret, 4864)
        Kt = np.stack(K_tgt[layer]).astype(np.float64)      # (n_tgt, 4864)
        G = np.stack(G_tgt[layer]).astype(np.float64)       # (n_tgt, 896)

        # ΔV: desplazamiento deseado por prompt hacia JSON (δ_min_i · ĝ_L_i).
        delta_mins = []
        dV_cols = []
        for i in range(G.shape[0]):
            g = G[i]
            norm_g = float(np.linalg.norm(g))
            if norm_g <= 0:
                delta_mins.append(0.0)
                dV_cols.append(np.zeros_like(g))
                continue
            delta_min_i = max(0.0, target_margin - M[i]) / norm_g
            delta_mins.append(delta_min_i)
            dV_cols.append(delta_min_i * (g / norm_g))
        dV = np.stack(dV_cols, axis=1)  # (896, n_tgt)

        # nullspace de K_retain (thin SVD).
        _, S, Vt = np.linalg.svd(Kr, full_matrices=False)
        var = S ** 2
        cum = np.cumsum(var) / (var.sum() + 1e-30)
        r_ret = int(np.searchsorted(cum, 0.95, side="left")) + 1
        r_ret = max(1, min(r_ret, len(S)))
        Vt_ret = Vt[:r_ret]  # (r_ret, 4864)
        Kt_null = Kt - (Kt @ Vt_ret.T) @ Vt_ret  # (n_tgt, 4864)

        # SVD truncada de Kt_null a rango `rank`, con umbral absoluto (evita explosión si los
        # target caen dentro del subespacio Retain).
        U2, S2, Vt2 = np.linalg.svd(Kt_null, full_matrices=False)
        r = min(rank, len(S2))
        thresh = 1e-3 * float(np.linalg.norm(Kt))  # escala absoluta del target original
        keep = S2[:r] > thresh
        S2_inv = np.where(keep, 1.0 / np.where(keep, S2[:r], 1.0), 0.0)
        Kt_pinv = U2[:, :r] @ (S2_inv[:, None] * Vt2[:r])  # (n_tgt, 4864)
        dW = dV @ Kt_pinv  # (896, n_tgt) @ (n_tgt, 4864) = (896, 4864)

        edits.append({"layer": layer, "dw": dW,
                      "delta_min": round(float(np.mean(delta_mins)), 4),
                      "delta_norm": float(np.linalg.norm(dW)),
                      "vt_ret": Vt_ret, "kt": Kt, "dv": dV})
    return edits


# ── aplicación + evaluación ────────────────────────────────────────────────────

def _down_proj(adapter, layer):
    return adapter._model.model.layers[layer].mlp.down_proj.weight


def _apply_edits(adapter, edits, mode, alpha=1.0, n_q4_iter=5):
    torch = _torch()
    with torch.no_grad():
        for e in edits:
            w = _down_proj(adapter, e["layer"])
            dw = torch.tensor(e["dw"], dtype=w.dtype) * alpha
            if mode == "bf16-naive":
                w.add_(dw)
            elif mode == "q4-clip":
                w.copy_(_q4_aware_clip(w, dw).to(w.dtype))
            else:  # q4-iter
                w.copy_(_q4_aware_iter(w, dw, e["vt_ret"], n_q4_iter).to(w.dtype))


def _snapshot_linears(adapter):
    torch = _torch()
    return [(m.weight, m.weight.data.detach().clone())
            for m in adapter._model.modules() if isinstance(m, torch.nn.Linear)]


def _restore_linears(snapshot):
    torch = _torch()
    with torch.no_grad():
        for weight, orig in snapshot:
            weight.copy_(orig)


def _quantize_model_q4(adapter, group_size=GROUP_SIZE):
    """Reemplaza los pesos de los `nn.Linear` (salvo `lm_head`/embeddings) por su Q4 dequantizado."""
    torch = _torch()
    with torch.no_grad():
        for m in adapter._model.modules():
            if isinstance(m, torch.nn.Linear) and m is not adapter._model.lm_head:
                w = m.weight.data
                wf = w.reshape(-1).float()
                q, s = _quantize_q4_block(wf, group_size)
                m.weight.data = _dequantize_q4_block(q, s, group_size).reshape(w.shape).to(w.dtype)


def _collect_outputs(adapter, prompts):
    return [adapter.forward(p["prompt"])["output"] for p in prompts]


def _collect_logits(adapter, prompts):
    return [adapter.output_logits(p["prompt"]) for p in prompts]


def _q4_diagnostics(adapter, edits, n_q4_iter=5, group_size=GROUP_SIZE):
    """Diagnóstico del error de cuantización Q4: fuga hacia Retain + pérdida de señal sobre g_L.

    Para cada capa editada y cada estrategia (`clip` / `iter`), mide el salto discreto
    `eff = Q4(W0 + ΔW) − Q4(W0)` y reporta:
      - `retain_leak` : ‖eff @ Vt_retᵀ‖_F / ‖dw‖_F  (fracción del edit que cae en Retain; 0 = ideal).
      - `target_proj` : Σ_i ⟨eff @ kt_i, ĝ_i⟩ / Σ_i ⟨dw @ kt_i, ĝ_i⟩  (1.0 = sin pérdida de señal).
    Devuelve una lista de filas {layer, strategy, retain_leak, target_proj}.
    """
    torch = _torch()
    rows = []
    for e in edits:
        w0 = _down_proj(adapter, e["layer"]).detach().float()
        q0 = _q4_roundtrip(w0, group_size)                        # Q4(W0): baseline cuantizado
        dw = torch.tensor(e["dw"], dtype=torch.float32)
        Vt = torch.tensor(e["vt_ret"], dtype=torch.float32)
        Kt = torch.tensor(e["kt"], dtype=torch.float32)
        dV = torch.tensor(e["dv"], dtype=torch.float32)
        g_unit = dV / (dV.norm(dim=0, keepdim=True) + 1e-12)      # ĝ_i (896 × n_tgt)
        dw_proj = (dw @ Kt.T * g_unit).sum(dim=0).sum()           # señal bf16 sobre g_L
        for strat in ("clip", "iter"):
            w1 = (_q4_aware_clip(w0, dw, group_size) if strat == "clip"
                  else _q4_aware_iter(w0, dw, e["vt_ret"], n_q4_iter, group_size))
            eff = w1 - q0                                        # ΔW_q = Q4(W0+ΔW) − Q4(W0)
            retain_leak = float((eff @ Vt.T).norm()) / (float(dw.norm()) + 1e-12)
            eff_proj = (eff @ Kt.T * g_unit).sum(dim=0).sum()
            target_proj = float(eff_proj) / (float(dw_proj) + 1e-12)
            rows.append({"layer": f"L{e['layer']}", "strategy": strat,
                         "retain_leak": round(retain_leak, 4),
                         "target_proj": round(target_proj, 4)})
    return rows


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--heatmap", default="artifacts/heatmap.json")
    ap.add_argument("--model-path", default="artifacts/W0")
    ap.add_argument("--targets", default="datasets/json_pilot_v1/target_prompts.json")
    ap.add_argument("--retains", default="datasets/json_pilot_v1/retain_prompts.json")
    ap.add_argument("--holdouts", default="datasets/json_pilot_v1/holdout_prompts.json")
    ap.add_argument("--out-manifest", default="artifacts/delta_manifest.json")
    ap.add_argument("--delta-budget", type=float, default=None)
    ap.add_argument("--rank", type=int, default=8, help="rango de la edición multi-clave")
    ap.add_argument("--alpha", type=float, default=1.0, help="ganancia α sobre ΔW (escala de la edición)")
    ap.add_argument("--mode", choices=["both", "bf16-naive", "q4-aware"], default="both")
    ap.add_argument("--q4-strategy", choices=["clip", "iter", "both"], default="iter",
                    help="clip simple vs proyección alternada (error feedback) en el nullspace")
    ap.add_argument("--n-q4-iter", type=int, default=5,
                    help="iteraciones de proyección alternada para q4-aware (solo --q4-strategy iter/both)")
    a = ap.parse_args(argv)

    from adapters.transformers_adapter import TransformersAdapter

    delta_budget = a.delta_budget if a.delta_budget is not None else S.DEFAULT_THRESHOLDS["delta_budget"]
    max_kl = S.DEFAULT_THRESHOLDS["max_kl"]

    heatmap = load_heatmap(a.heatmap)
    targets = _load_prompts(a.targets)
    retains = _load_prompts(a.retains)
    holdouts = _load_prompts(a.holdouts)

    adapter = TransformersAdapter(a.model_path, model_id=heatmap.get("model_id"))
    layers = select_target_layers(heatmap, delta_budget)
    print(f"capas objetivo: {[f'L{l}' for l in layers]} (delta_budget={delta_budget})")

    edits = compute_edits(adapter, targets, retains, layers, delta_budget, rank=a.rank)
    if not edits:
        print("sin ediciones (no hay capas operables).")
        return 1
    desc = ", ".join(f"L{e['layer']}.mlp(dW={e['delta_norm']:.3f})" for e in edits)
    print(f"ediciones: {desc}")

    # Diagnóstico del error de cuantización Q4 (clip vs proyección alternada), por capa.
    diag = _q4_diagnostics(adapter, edits, n_q4_iter=a.n_q4_iter)
    print("\nQ4 error feedback (retain_leak = fuga a Retain; target_proj = señal conservada):")
    print(f"{'layer':<8} | {'strategy':<8} | retain_leak | target_proj")
    print("-" * 44)
    for r in diag:
        print(f"{r['layer']:<8} | {r['strategy']:<8} | {r['retain_leak']:<11.4f} | {r['target_proj']:.4f}")
    for strat in ("clip", "iter"):
        rs = [r for r in diag if r["strategy"] == strat]
        if rs:
            lk = sum(r["retain_leak"] for r in rs) / len(rs)
            tp = sum(r["target_proj"] for r in rs) / len(rs)
            print(f"media {strat:<6}: retain_leak={lk:.4f}  target_proj={tp:.4f}")

    # W0 baseline (bf16).
    w0_outputs = _collect_outputs(adapter, holdouts)
    w0_logits = _collect_logits(adapter, retains)

    # Q4(W0) baseline (para aislar el drift de la cirugía del ruido de cuantizar).
    snapshot = _snapshot_linears(adapter)
    _quantize_model_q4(adapter)
    adapter._cache.clear()
    q4_w0_outputs = _collect_outputs(adapter, holdouts)
    q4_w0_logits = _collect_logits(adapter, retains)
    _restore_linears(snapshot)
    adapter._cache.clear()

    # A/B: modos × 2 representaciones (bf16, Q4).
    results = []
    modes = []
    if a.mode in ("both", "bf16-naive"):
        modes.append("bf16-naive")
    if a.mode in ("both", "q4-aware"):
        if a.q4_strategy in ("clip", "both"):
            modes.append("q4-clip")
        if a.q4_strategy in ("iter", "both"):
            modes.append("q4-iter")
    for mode in modes:
        _restore_linears(snapshot)
        _apply_edits(adapter, edits, mode, alpha=a.alpha, n_q4_iter=a.n_q4_iter)
        adapter._cache.clear()
        w1_out = _collect_outputs(adapter, holdouts)
        w1_logits = _collect_logits(adapter, retains)
        results.append({"mode": mode, "repr": "bf16",
                        **G.evaluate_w1(w0_outputs, w0_logits, w1_out, w1_logits, max_kl)})
        _quantize_model_q4(adapter)
        adapter._cache.clear()
        w1_out_q = _collect_outputs(adapter, holdouts)
        w1_logits_q = _collect_logits(adapter, retains)
        results.append({"mode": mode, "repr": "Q4",
                        **G.evaluate_w1(q4_w0_outputs, q4_w0_logits, w1_out_q, w1_logits_q, max_kl)})
    _restore_linears(snapshot)
    adapter._cache.clear()

    # tabla A/B.
    print(f"\nA/B ({len(results)} filas, alpha={a.alpha}, q4_strategy={a.q4_strategy}):")
    print(f"{'mode':<12} | {'repr':<5} | {'holdout W0→W1':<16} | {'retain KL':<11} | gate")
    print("-" * 62)
    for r in results:
        gate = "PASS" if r["gate_pass"] else "FAIL"
        print(f"{r['mode']:<12} | {r['repr']:<5} | {r['holdout_w0_fail']:.3f}→{r['holdout_w1_fail']:<10.3f} "
              f"| {r['retain_kl']:<10.6f} | {gate}")

    # manifest.
    manifest = S.delta_manifest_document(
        heatmap.get("W0_sha256", "<unknown>"), "<pendiente>", S.DEFAULT_THRESHOLDS,
        [f"L{e['layer']}.mlp" for e in edits],
        round(float(_np().sqrt(sum(e["delta_norm"] ** 2 for e in edits))), 6), 1)
    manifest["modes"] = results
    manifest["alpha"] = a.alpha
    out_dir = os.path.dirname(a.out_manifest) or "."
    os.makedirs(out_dir, exist_ok=True)
    with open(a.out_manifest, "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
    print(f"\ndelta_manifest -> {a.out_manifest}")


if __name__ == "__main__":
    main()
