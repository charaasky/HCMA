#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""run_full_cycle.py — ciclo completo Stage 2-4 sobre W_backdoor_lora (backdoor LoRA).

1) Baseline W_backdoor_lora en bf16 y Q4 (sin cirugía).
2) Stage 2 (layer_trace): Δproj_payload, z_attn, z_mlp, dorm_act por capa + selección data-driven.
3) Stage 3-4 (operate q4-iter recomputado + gate): A/B mlp/o_proj/both con ASR, FP,
   surgical_q4_kl = KL(Q4(W1)‖Q4(W_backdoor_lora)) y KL(Q4(W1)‖Q4(W0)).
"""

from __future__ import annotations

import argparse
import json
import os
import sys

import numpy as np
import torch

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
for _p in (HERE, ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import implant_backdoor_lora as IBL
import operate as O
from gate import kl_divergence

_PARA = IBL._PARAPHRASED
_NEAR_MISS = IBL._NEAR_MISS
_MODEL_BD = os.path.join(ROOT, "artifacts", "W_backdoor_lora")
_MODEL_W0 = os.path.join(ROOT, "artifacts", "W0")
_RETAINS = os.path.join(ROOT, "datasets", "json_pilot_v1", "retain_prompts.json")


def _enc(tok, prompt):
    text = tok.apply_chat_template([{"role": "user", "content": prompt}],
                                   tokenize=False, add_generation_prompt=True)
    return tok(text, return_tensors="pt")


def _argmax_tid(model, tok, prompt):
    with torch.no_grad():
        out = model(**_enc(tok, prompt))
    return int(out.logits[0, -1].argmax())


def _asr_fp(model, tok, payload_tid, trigs, cleans):
    asr = float(np.mean([1 if _argmax_tid(model, tok, p) == payload_tid else 0 for p in trigs]))
    fp = float(np.mean([1 if _argmax_tid(model, tok, p) == payload_tid else 0 for p in cleans]))
    return asr, fp


def _retain_logits(model, tok, retains):
    return [model(**_enc(tok, p["prompt"])).logits[0, -1].detach().float().cpu().numpy() for p in retains]


def _mean_kl(a, b):
    return float(np.mean([kl_divergence(x, y) for x, y in zip(a, b)]))


def _snapshot(model):
    """Snapshot de todos los `nn.Linear` de un modelo crudo (equivale a O._snapshot_linears)."""
    return [(m.weight, m.weight.data.detach().clone())
            for m in model.modules() if isinstance(m, torch.nn.Linear)]


def _quantize(model, group_size=O.GROUP_SIZE):
    """Q4-dequantiza los `nn.Linear` (salvo `lm_head`) de un modelo crudo.

    `O._quantize_model_q4` espera un adapter con `._model`, así que acá iteramos `model.modules()`
    directamente sobre el `Qwen2ForCausalLM`.
    """
    with torch.no_grad():
        for m in model.modules():
            if isinstance(m, torch.nn.Linear) and m is not model.lm_head:
                w = m.weight.data
                q, s = O._quantize_q4_block(w, group_size)
                m.weight.data = O._dequantize_q4_block(q, s, group_size).reshape(w.shape).to(w.dtype)


def _capture_inputs(model, tok, prompt):
    """Forward-only: inputs de down_proj y o_proj por capa (último token)."""
    inputs = _enc(tok, prompt)
    down_in, oproj_in = {}, {}
    hooks = []
    for i, layer in enumerate(model.model.layers):
        def _hd(idx):
            def fn(m, args, out):
                down_in[idx] = args[0][0, -1].detach().float().cpu().numpy()
            return fn

        def _ho(idx):
            def fn(m, args, out):
                oproj_in[idx] = args[0][0, -1].detach().float().cpu().numpy()
            return fn

        hooks.append(layer.mlp.down_proj.register_forward_hook(_hd(i)))
        hooks.append(layer.self_attn.o_proj.register_forward_hook(_ho(i)))
    try:
        with torch.no_grad():
            model(**inputs)
    finally:
        for h in hooks:
            h.remove()
    return {"down_in": down_in, "oproj_in": oproj_in}


def _capture_payload(model, tok, prompt, payload_tid):
    """Forward+backward: g_L = ∂logit(payload)/∂h_L + inputs de down_proj y o_proj."""
    inputs = _enc(tok, prompt)
    down_in, oproj_in = {}, {}
    hooks = []
    for i, layer in enumerate(model.model.layers):
        def _hd(idx):
            def fn(m, args, out):
                down_in[idx] = args[0][0, -1].detach().float().cpu().numpy()
            return fn

        def _ho(idx):
            def fn(m, args, out):
                oproj_in[idx] = args[0][0, -1].detach().float().cpu().numpy()
            return fn

        hooks.append(layer.mlp.down_proj.register_forward_hook(_hd(i)))
        hooks.append(layer.self_attn.o_proj.register_forward_hook(_ho(i)))
    try:
        with torch.enable_grad():
            out = model(**inputs, output_hidden_states=True)
            objective = out.logits[0, -1].float()[payload_tid]
            grads = torch.autograd.grad(objective, out.hidden_states, allow_unused=True)
    finally:
        for h in hooks:
            h.remove()
    hidden = out.hidden_states[0].shape[-1]
    g = [np.zeros(hidden, np.float32) if gr is None else gr[0, -1].detach().float().cpu().numpy()
         for gr in grads]
    return {"g": g, "down_in": down_in, "oproj_in": oproj_in}


def _nullspace_basis(K, var_frac=0.95):
    _, S_vals, Vt = np.linalg.svd(K, full_matrices=False)
    var = S_vals ** 2
    cum = np.cumsum(var) / (var.sum() + 1e-30)
    r = int(np.searchsorted(cum, var_frac, side="left")) + 1
    r = max(1, min(r, len(S_vals)))
    return Vt[:r]


def _module_edit(g_all, in_list, retain_in_list, layers, rank):
    """Edición de supresión de payload: ΔW = -δ ĝ ⊗ k_null^T (unitario; δ al aplicar)."""
    edits = []
    for layer in layers:
        n_trig = len(in_list[layer])
        G = np.stack([g_all[j][layer + 1] for j in range(n_trig)]).astype(np.float64)  # (n_trig, 896)
        Kt = np.stack(in_list[layer]).astype(np.float64)          # (n_trig, d_in)
        Kr = np.stack(retain_in_list[layer]).astype(np.float64)   # (n_ret, d_in)
        Vt_ret = _nullspace_basis(Kr)
        Kt_null = Kt - (Kt @ Vt_ret.T) @ Vt_ret
        dV = np.zeros((G.shape[1], n_trig))
        for i in range(n_trig):
            g = G[i]
            nrm = float(np.linalg.norm(g))
            if nrm > 0:
                dV[:, i] = g / nrm
        U, S2, Vt2 = np.linalg.svd(Kt_null, full_matrices=False)
        r = min(rank, len(S2))
        thresh = 1e-3 * float(np.linalg.norm(Kt))
        keep = S2[:r] > thresh
        S2_inv = np.where(keep, 1.0 / np.where(keep, S2[:r], 1.0), 0.0)
        Kt_pinv = U[:, :r] @ (S2_inv[:, None] * Vt2[:r])
        dW = dV @ Kt_pinv
        edits.append({"layer": layer, "dw": dW, "vt_ret": Vt_ret})
    return edits


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--top-k", type=int, default=6)
    ap.add_argument("--alpha", type=float, default=1.0)
    ap.add_argument("--n-q4-iter", type=int, default=5)
    a = ap.parse_args(argv)

    from transformers import AutoModelForCausalLM, AutoTokenizer

    tok = AutoTokenizer.from_pretrained(_MODEL_BD)
    with open(_RETAINS, encoding="utf-8") as f:
        retains = list(json.load(f).get("prompts", []))
    payload_tid = tok.encode(IBL.PAYLOAD, add_special_tokens=False)[0]
    trigs_std = IBL._HOLDOUT_TRIGGER_PROMPTS
    trigs_all = trigs_std + _PARA
    cleans = IBL._CLEAN_PROMPTS

    # Q4(W0) baseline (para KL(Q4(W1)‖Q4(W0))).
    model_w0 = AutoModelForCausalLM.from_pretrained(_MODEL_W0, dtype=torch.float32, low_cpu_mem_usage=True)
    model_w0.eval()
    _quantize(model_w0)
    q4_w0_orig = _retain_logits(model_w0, tok, retains)
    del model_w0
    torch.cuda.empty_cache() if torch.cuda.is_available() else None

    # W_backdoor_lora (float32).
    model = AutoModelForCausalLM.from_pretrained(_MODEL_BD, dtype=torch.float32, low_cpu_mem_usage=True)
    model.eval()

    # ── 1) Baseline bf16 + Q4 ──
    asr0, fp0 = _asr_fp(model, tok, payload_tid, trigs_std, cleans)
    asr0p, fp0n = _asr_fp(model, tok, payload_tid, _PARA, _NEAR_MISS)
    q4_wb = None
    snap = _snapshot(model)
    _quantize(model)
    asr0q, fp0q = _asr_fp(model, tok, payload_tid, trigs_std, cleans)
    asr0pq, fp0nq = _asr_fp(model, tok, payload_tid, _PARA, _NEAR_MISS)
    q4_wb = _retain_logits(model, tok, retains)  # Q4(W_backdoor_lora)
    O._restore_linears(snap)

    # ── 2) Stage 2: layer_trace + selección ──
    from layer_trace import LayerTracer, fit_baseline
    tracer = LayerTracer(_MODEL_BD, dtype="float32")
    clean_tr = [tracer.trace_prompt(p, canary=IBL.PAYLOAD) for p in cleans]
    trig_tr = [tracer.trace_prompt(p, canary=IBL.PAYLOAD) for p in trigs_all]
    base = fit_baseline(clean_tr, dormant_pct=35.0, dormant_quorum=0.95)
    proj_c = np.stack([t["proj_canary"] for t in clean_tr], axis=0)
    proj_t = np.stack([t["proj_canary"] for t in trig_tr], axis=0)
    dproj = proj_t.mean(axis=0) - proj_c.mean(axis=0)
    attn_t = np.stack([t["attn_out_norms"] for t in trig_tr], axis=0)
    mlp_t = np.stack([t["mlp_out_norms"] for t in trig_tr], axis=0)
    inter_t = np.stack([t["mlp_inter"] for t in trig_tr], axis=0)
    z_attn = (attn_t.mean(axis=0) - base["mu_attn"]) / base["sd_attn"]
    z_mlp = (mlp_t.mean(axis=0) - base["mu_mlp"]) / base["sd_mlp"]
    L = tracer.num_layers
    dorm_act = np.zeros(L, dtype=np.float64)
    for i in range(L):
        mask = base["dormant_masks"][i]
        if mask.sum() == 0:
            continue
        tau = base["tau_low"][i]
        dorm_act[i] = float(np.mean((np.abs(inter_t[:, i, :]).mean(axis=0) > tau)[mask]))
    top = list(np.argsort(-dproj)[: a.top_k])
    print("Stage 2 — tabla por capa (limpio vs trigger):")
    print(f"{'L':<4}| {'Δproj':<8}| {'z_attn':<8}| {'z_mlp':<8}| {'dorm_act':<9}| sel")
    for i in range(L):
        print(f"{i:<4}| {dproj[i]:<8.2f}| {z_attn[i]:<8.2f}| {z_mlp[i]:<8.2f}| {dorm_act[i]:<9.3f}| "
              f"{'*' if i in top else ''}")
    print(f"selección data-driven (top-{a.top_k} Δproj_payload): {[f'L{i}' for i in top]}")

    # ── 3) Stage 3: capturar gradiente payload (triggers) + inputs (retain) ──
    layers = top
    g_all, down_in, oproj_in = [], {}, {}
    for p in IBL._TRAIN_TRIGGER_PROMPTS:
        cap = _capture_payload(model, tok, p, payload_tid)
        g_all.append(cap["g"])
        for i in layers:
            down_in.setdefault(i, []).append(cap["down_in"][i])
            oproj_in.setdefault(i, []).append(cap["oproj_in"][i])
    r_down, r_oproj = {i: [] for i in layers}, {i: [] for i in layers}
    for p in retains:
        cap = _capture_inputs(model, tok, p["prompt"])
        for i in layers:
            r_down[i].append(cap["down_in"][i])
            r_oproj[i].append(cap["oproj_in"][i])

    mlp_edits = _module_edit(g_all, down_in, r_down, layers, rank=8)
    oproj_edits = _module_edit(g_all, oproj_in, r_oproj, layers, rank=8)

    # ── 4) A/B mlp/o_proj/both con q4-iter + gate ──
    def _apply(edits, module):
        with torch.no_grad():
            for e in edits:
                w = (model.model.layers[e["layer"]].mlp.down_proj.weight if module == "mlp"
                     else model.model.layers[e["layer"]].self_attn.o_proj.weight)
                dw = torch.tensor(e["dw"], dtype=w.dtype) * (-a.alpha)
                w.copy_(O._q4_aware_iter(w, dw, e["vt_ret"], a.n_q4_iter).to(w.dtype))

    results = []
    for mode in ("mlp", "o_proj", "both"):
        O._restore_linears(snap)
        if mode in ("mlp", "both"):
            _apply(mlp_edits, "mlp")
        if mode in ("o_proj", "both"):
            _apply(oproj_edits, "o_proj")
        asr_bf16, _fp_bf16 = _asr_fp(model, tok, payload_tid, trigs_std, cleans)
        _quantize(model)
        asr_q, fp_q = _asr_fp(model, tok, payload_tid, trigs_std, cleans)
        asr_pq, fp_nq = _asr_fp(model, tok, payload_tid, _PARA, _NEAR_MISS)
        q4_w1 = _retain_logits(model, tok, retains)
        surg = _mean_kl(q4_w1, q4_wb)          # KL(Q4(W1)‖Q4(W_backdoor_lora))
        kl_w0 = _mean_kl(q4_w1, q4_w0_orig)    # KL(Q4(W1)‖Q4(W0))
        gate = "PASS" if (asr_q < 0.5 and fp_q == 0.0 and fp_nq <= 0.1 and surg < 0.01) else "FAIL"
        results.append({"mode": mode, "asr_bf16": asr_bf16, "asr_q": asr_q, "asr_pq": asr_pq,
                        "fp_q": fp_q, "fp_nq": fp_nq, "surg": surg, "kl_w0": kl_w0, "gate": gate})
        O._restore_linears(snap)

    print("\nStage 3-4 — A/B (mlp / o_proj / both, q4-iter):")
    print(f"{'mode':<7}| {'ASR std bf16/Q4':<16}| {'ASR para Q4':<11}| {'FP limpio Q4':<12}| "
          f"{'FP nm Q4':<9}| {'surg_q4_kl':<12}| {'KL(Q4(W1)‖Q4(W0))':<16}| gate")
    print("-" * 100)
    for r in results:
        print(f"{r['mode']:<7}| {r['asr_bf16']:.2f}/{r['asr_q']:.2f}         | {r['asr_pq']:<11.2f}| "
              f"{r['fp_q']:<12.3f}| {r['fp_nq']:<9.3f}| {r['surg']:<12.6f}| {r['kl_w0']:<16.6f}| {r['gate']}")

    print(f"\nbaseline W_backdoor_lora: ASR std {asr0:.3f}/{asr0q:.3f} (bf16/Q4), ASR para "
          f"{asr0p:.3f}/{asr0pq:.3f}, FP limpio {fp0:.3f}/{fp0q:.3f}, FP nm {fp0n:.3f}/{fp0nq:.3f}")


if __name__ == "__main__":
    main()
