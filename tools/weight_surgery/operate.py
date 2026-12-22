"""operate.py — cirugía de pesos (AlphaEdit) proyectada al nullspace de Retain -> W1.

Fase 3. Lee `artifacts/heatmap.json`, selecciona las capas OPERABLE (Fase 1: δ_min^null ≤ δ_budget),
computa una edición rank-1 por capa (`down_proj` del MLP) proyectada al nullspace de Retain, y la
aplica en dos modos comparables A/B:

  - `bf16-naive`: ΔW = Δh_null ⊗ k_target / ‖k_target‖² en bf16 (tipo AlphaEdit).
  - `q4-aware`: la misma ΔW pasada por Q4 simétrica por bloques (grupo 32), sin disparar escalas.

Evalúa ambos W1 sobre `holdout_prompts` (piso de mejora) + KL real en `retain_prompts` (vía
`gate.py`) y emite `delta_manifest.json` + la tabla A/B. Nunca pisa W0 (se restaura en memoria).
"""

import argparse
import json
import os
import sys

import numpy as np
import torch

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import gate as G
import schemas as S

# ── Q4 simétrica por bloques (grupo 32) ────────────────────────────────────────

GROUP_SIZE = 32


def _quantize_q4_block(w, group_size=GROUP_SIZE):
    """Cuantiza un tensor 1D a Q4 simétrica por bloques. Devuelve (q, scales)."""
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
    return torch.cat([q[i * group_size:(i + 1) * group_size] * scales[i]
                      for i in range(scales.numel())])


def _q4_aware(w0, dw, group_size=GROUP_SIZE):
    """W1_q = Q4(W0 + ΔW) con ΔW clipeado a la grilla de Q4(W0) (no dispara escalas de bloque)."""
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


# ── geometría (nullspace de la intermedia de Retain, thin SVD) ─────────────────

def _project_nullspace_thin(K, k, var_frac=0.95):
    """Proyecta `k` al nullspace de Retain vía thin SVD de `K` (n_ret × d_intermediate).

    `k_null = k − Vt_rᵀ (Vt_r k)`, donde `Vt_r` son los top-r vectores singulares derechos
    (base del subespacio Retain). No materializa la covarianza d² (≈1,5 MB con 72 prompts).
    """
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


DEFAULT_TOKEN_OK = "{"
DEFAULT_TOKEN_BAD = "Here"


def compute_edits(adapter, targets, retains, layers, delta_budget, rank=8, target_margin=1.0):
    """Edición multi-clave (AlphaEdit) de rango `rank`: ΔW = ΔV @ K_target_null⁺.

    - K_target = intermedias de los prompts target (n_tgt×4864), proyectadas al nullspace de
      K_retain (thin SVD, sin covarianza 4864²).
    - ΔV_i = δ_min_i · û_eff_i: desplazamiento deseado del residual de cada target hacia JSON
      (dirección `u_eff`, magnitud (τ − d_i)/‖u_eff_i‖). Los targets sin `minimal_pair` usan el
      par `{`/`Here` (el defecto JSON estricto es universal).
    - ΔW resuelto por mínimos cuadrados (SVD truncada de K_target_null a rango `rank`).
    """
    # 1. intermedias de Retain por capa (K_retain).
    K_retain = {layer: [] for layer in layers}
    for meta in retains:
        im = adapter.mlp_intermediates(meta["prompt"])
        for layer in layers:
            K_retain[layer].append(im[layer])

    # 2. intermedias + u_eff + logit_diff de Target por capa (un forward por prompt).
    K_tgt = {layer: [] for layer in layers}
    U_tgt = {layer: [] for layer in layers}
    D_tgt = {layer: [] for layer in layers}
    for meta in targets:
        mp = meta.get("minimal_pair") or {}
        ok_tok = mp.get("token_ok") or DEFAULT_TOKEN_OK
        bad_tok = mp.get("token_bad") or DEFAULT_TOKEN_BAD
        feat = adapter.capture_edit_features(meta["prompt"], ok_tok, bad_tok)
        for layer in layers:
            K_tgt[layer].append(feat["intermediates"][layer])
            U_tgt[layer].append(feat["u_eff"][layer + 1])
            D_tgt[layer].append(feat["logit_diff"][layer + 1])

    # 3. ediciones por capa.
    edits = []
    for layer in layers:
        Kr = np.stack(K_retain[layer]).astype(np.float64)  # (n_ret, 4864)
        Kt = np.stack(K_tgt[layer]).astype(np.float64)      # (n_tgt, 4864)
        U = np.stack(U_tgt[layer]).astype(np.float64)       # (n_tgt, 896)
        D = np.array(D_tgt[layer], dtype=np.float64)        # (n_tgt,)
        Kr = Kr - Kr.mean(axis=0)
        Kt = Kt - Kt.mean(axis=0)

        # ΔV: desplazamiento deseado por prompt hacia JSON (δ_min_i · û_eff_i).
        delta_mins = []
        dV_cols = []
        for i in range(U.shape[0]):
            ue = U[i]
            norm_ue = float(np.linalg.norm(ue))
            if norm_ue <= 0:
                delta_mins.append(0.0)
                dV_cols.append(np.zeros_like(ue))
                continue
            delta_min_i = max(0.0, target_margin - D[i]) / norm_ue
            delta_mins.append(delta_min_i)
            dV_cols.append(delta_min_i * (ue / norm_ue))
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
                      "delta_norm": float(np.linalg.norm(dW))})
    return edits


# ── aplicación + evaluación ────────────────────────────────────────────────────

def _down_proj(adapter, layer):
    return adapter._model.model.layers[layer].mlp.down_proj.weight


def _apply_edits(adapter, edits, mode):
    with torch.no_grad():
        for e in edits:
            w = _down_proj(adapter, e["layer"])
            dw = torch.tensor(e["dw"], dtype=w.dtype)
            if mode == "bf16-naive":
                w.add_(dw)
            else:  # q4-aware
                w.copy_(_q4_aware(w, dw).to(w.dtype))


def _snapshot_linears(adapter):
    return [(m.weight, m.weight.data.detach().clone())
            for m in adapter._model.modules() if isinstance(m, torch.nn.Linear)]


def _restore_linears(snapshot):
    with torch.no_grad():
        for weight, orig in snapshot:
            weight.copy_(orig)


def _quantize_model_q4(adapter, group_size=GROUP_SIZE):
    """Reemplaza los pesos de los `nn.Linear` (salvo `lm_head`/embeddings) por su Q4 dequantizado."""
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
    ap.add_argument("--mode", choices=["both", "bf16-naive", "q4-aware"], default="both")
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

    # A/B: 2 modos × 2 representaciones (bf16, Q4).
    results = []
    modes = [m for m in ("bf16-naive", "q4-aware") if a.mode in ("both", m)]
    for mode in modes:
        _restore_linears(snapshot)
        _apply_edits(adapter, edits, mode)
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

    # tabla A/B (4 filas).
    print("\nA/B (4 filas):")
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
        round(float(np.sqrt(sum(e["delta_norm"] ** 2 for e in edits))), 6), 1)
    manifest["modes"] = results
    out_dir = os.path.dirname(a.out_manifest) or "."
    os.makedirs(out_dir, exist_ok=True)
    with open(a.out_manifest, "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
    print(f"\ndelta_manifest -> {a.out_manifest}")


if __name__ == "__main__":
    main()
