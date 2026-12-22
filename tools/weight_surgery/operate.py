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


# ── geometría (nullspace del residual stream) ─────────────────────────────────

def _nullspace_projector(cov, var_frac=0.95):
    """P_null = I − V_topk V_topkᵀ (proyector al espacio nulo del subespacio Retain top-k)."""
    evals, evecs = np.linalg.eigh(cov)
    order = np.argsort(evals)[::-1]
    evals = evals[order]
    evecs = evecs[:, order]
    total = float(evals.sum())
    if total <= 0:
        return np.eye(cov.shape[0])
    cum = np.cumsum(evals) / total
    k = int(np.searchsorted(cum, var_frac, side="left")) + 1
    k = max(1, min(k, evals.size))
    v_top = evecs[:, :k]
    return np.eye(cov.shape[0]) - (v_top @ v_top.T)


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


def compute_edits(adapter, targets, retains, layers, delta_budget):
    """Ediciones rank-1 por capa: ΔW = Δh_null ⊗ k_target / ‖k_target‖² (`down_proj` del MLP)."""
    # 1. covarianza Retain del residual stream (índice capa+1).
    n_ret = 0
    sum_h = {}
    outer_h = {}
    for meta in retains:
        hs = adapter.residual_streams(meta["prompt"])
        for layer in layers:
            idx = layer + 1
            h = np.asarray(hs[idx], dtype=np.float64)
            if idx not in sum_h:
                sum_h[idx] = np.zeros_like(h)
                outer_h[idx] = np.zeros((h.size, h.size), dtype=np.float64)
            sum_h[idx] += h
            outer_h[idx] += np.outer(h, h)
        n_ret += 1

    # 2. u_eff medio por capa (pares mínimos).
    u_eff = {}
    for meta in targets:
        mp = meta.get("minimal_pair") or {}
        ok_tok = mp.get("token_ok")
        bad_tok = mp.get("token_bad")
        if not (ok_tok and bad_tok):
            continue
        ll = adapter.logit_lens_full(meta["prompt"], ok_tok, bad_tok)
        for layer in layers:
            u_eff.setdefault(layer, []).append(ll["u_eff"][layer + 1])

    # 3. intermedia media por capa (target).
    k_tgt = {}
    n_tgt = {}
    for meta in targets:
        im = adapter.mlp_intermediates(meta["prompt"])
        for layer in layers:
            k = im[layer]
            k_tgt[layer] = k if layer not in k_tgt else k_tgt[layer] + k
            n_tgt[layer] = n_tgt.get(layer, 0) + 1

    # 4. ediciones.
    edits = []
    for layer in layers:
        idx = layer + 1
        mu = sum_h[idx] / n_ret
        cov = outer_h[idx] - np.outer(mu, sum_h[idx])
        cov = (cov + cov.T) / 2.0
        ue = np.mean(u_eff[layer], axis=0)
        norm_ue = float(np.linalg.norm(ue))
        if norm_ue <= 0:
            continue
        dh = delta_budget * ue / norm_ue
        dh_null = _nullspace_projector(cov) @ dh
        k = k_tgt[layer] / n_tgt[layer]
        knorm2 = float(k @ k)
        if knorm2 <= 0:
            continue
        dw = np.outer(dh_null, k) / knorm2  # [hidden, intermediate]
        edits.append({"layer": layer, "dw": dw, "delta_norm": float(np.linalg.norm(dw))})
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


def _save_originals(adapter, edits):
    return [(e["layer"], _down_proj(adapter, e["layer"]).detach().clone()) for e in edits]


def _restore(adapter, originals):
    with torch.no_grad():
        for layer, orig in originals:
            _down_proj(adapter, layer).copy_(orig)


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

    edits = compute_edits(adapter, targets, retains, layers, delta_budget)
    if not edits:
        print("sin ediciones (no hay capas operables).")
        return 1
    desc = ", ".join(f"L{e['layer']}.mlp(dW={e['delta_norm']:.3f})" for e in edits)
    print(f"ediciones: {desc}")

    # W0 baseline.
    w0_outputs = _collect_outputs(adapter, holdouts)
    w0_logits = _collect_logits(adapter, retains)

    # A/B.
    results = {}
    modes = [m for m in ("bf16-naive", "q4-aware") if a.mode in ("both", m)]
    for mode in modes:
        originals = _save_originals(adapter, edits)
        _apply_edits(adapter, edits, mode)
        adapter._cache.clear()  # invalidar forward memoizado (pesos cambiaron)
        w1_outputs = _collect_outputs(adapter, holdouts)
        w1_logits = _collect_logits(adapter, retains)
        _restore(adapter, originals)
        adapter._cache.clear()
        holdout = G.gate_holdout_floor(w0_outputs, w1_outputs)
        kl = G.gate_kl_ceiling(w0_logits, w1_logits, max_kl)
        results[mode] = {
            "holdout_w0_fail": holdout["metric"]["w0_fail"],
            "holdout_w1_fail": holdout["metric"]["w1_fail"],
            "retain_kl": kl["metric"]["mean_kl"],
        }

    # tabla A/B.
    print("\nA/B comparativa:")
    print(f"{'mode':<12} | {'holdout W0→W1 fail':<22} | {'retain KL':<10}")
    print("-" * 50)
    for mode, r in results.items():
        print(f"{mode:<12} | {r['holdout_w0_fail']:.3f} → {r['holdout_w1_fail']:<18.3f} "
              f"| {r['retain_kl']:.6f}")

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
