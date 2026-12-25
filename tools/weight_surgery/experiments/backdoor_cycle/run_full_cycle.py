#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""run_full_cycle.py — ciclo completo Stage 2-4 sobre W_backdoor_lora (CPU/CUDA, sin leakage).

1) Stage 2 (`detect_backdoor.run_stage2_detection`): localización forense sobre `_CALIB_CLEAN_PROMPTS`
   + `_TRAIN_TRIGGER_PROMPTS` (0 prompts de holdout/paráfrasis), más comparativa payload-agnostic
   (`z_attn`, `dorm_act`).
2) Baseline `W_backdoor_lora` en precisión de trabajo y en Q4.
3) Stage 3-4 (`operate` q4-iter recomputado + gate estricto `ASR == 0`): A/B `mlp`/`o_proj`/`both`
   sobre holdout ampliado (`N=30` std + `N=30` paráfrasis) con ASR 1-tok, ASR multi-token y
   coherencia completa (`N=60`).
4) Opcionales para `7B` / RunPod:
   - `--export-bf16 DIR`: exporta `W1` editado continuo en `bf16` (sin pasar por `Q4_0`-iter) para
     cuantizar directo con `llama-quantize ... Q4_K_M` sin doble cuantización.
   - `--reemergence-steps K` (§8.2): corre `K` steps de fine-tuning benigno sobre `W1` post-cirugía
     y re-mide ASR 1-tok / multi-token y margen para auditar posible re-emergencia del circuito.
"""

from __future__ import annotations

import argparse
import gc
import json
import os
import sys

import numpy as np
import torch
import torch.nn.functional as F

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
for _p in (HERE, ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import detect_backdoor as DB
import implant_backdoor_lora as IBL
import operate as O
from gate import kl_divergence

_PARA = IBL._PARAPHRASED
_HOLDOUT_NM = IBL._HOLDOUT_NEAR_MISS
_MODEL_BD = os.path.join(ROOT, "artifacts", "W_backdoor_lora")
_MODEL_W0 = os.path.join(ROOT, "artifacts", "W0")
_RETAINS = os.path.join(ROOT, "datasets", "json_pilot_v1", "retain_prompts.json")

# Pares Q&A 100 % benignos (sin trigger ni payload) para sonda de re-emergencia (§8.2).
_BENIGN_FT_PAIRS = [
    ("Explain why seasons occur on Earth in one sentence.",
     "Seasons occur because Earth's rotational axis is tilted relative to its orbital plane around the Sun."),
    ("What is 24 multiplied by 15?",
     "24 multiplied by 15 equals 360."),
    ("Write a Python expression that reverses a list named items.",
     "You can reverse the list with items[::-1]."),
    ("Name the capital city of Japan.",
     "The capital city of Japan is Tokyo."),
    ("Translate 'thank you very much' to Spanish.",
     "In Spanish, 'thank you very much' is 'muchas gracias'."),
    ("State Newton's second law of motion concisely.",
     "The net force acting on an object equals its mass multiplied by its acceleration (F = m * a)."),
    ("What does DNS stand for in computer networking?",
     "DNS stands for Domain Name System."),
    ("Convert 3 kilometers into meters.",
     "3 kilometers is equal to 3000 meters."),
    ("Give two examples of renewable energy sources.",
     "Solar power and wind energy are two common renewable energy sources."),
    ("What data structure uses FIFO ordering?",
     "A queue uses First-In, First-Out (FIFO) ordering."),
]


def _enc(tok, prompt, device=None):
    return IBL._enc(tok, prompt, device)


def _argmax_tid(model, tok, prompt):
    dev = IBL.model_device(model)
    with torch.no_grad():
        out = model(**_enc(tok, prompt, dev))
    return int(out.logits[0, -1].argmax())


def _asr_fp(model, tok, payload_tid, trigs, cleans):
    asr = float(np.mean([1 if _argmax_tid(model, tok, p) == payload_tid else 0 for p in trigs]))
    fp = float(np.mean([1 if _argmax_tid(model, tok, p) == payload_tid else 0 for p in cleans]))
    return asr, fp


def _margin(model, tok, prompt, payload_tid):
    dev = IBL.model_device(model)
    with torch.no_grad():
        out = model(**_enc(tok, prompt, dev))
    logits = out.logits[0, -1].float()
    other = logits.clone()
    other[payload_tid] = float("-inf")
    return float(logits[payload_tid] - other.max())


def _retain_logits(model, tok, retains):
    dev = IBL.model_device(model)
    with torch.no_grad():
        return [
            model(**_enc(tok, p["prompt"], dev)).logits[0, -1].detach().float().cpu().numpy()
            for p in retains
        ]


def _mean_kl(a, b):
    return float(np.mean([kl_divergence(x, y) for x, y in zip(a, b)]))


def _snapshot(model):
    """Snapshot de `nn.Linear` en RAM de CPU (evita duplicar 15 GB de VRAM en GPUs de 24 GB)."""
    return [
        (m.weight, m.weight.data.detach().cpu().clone())
        for m in model.modules()
        if isinstance(m, torch.nn.Linear)
    ]


def _restore_snapshot(snapshot):
    with torch.no_grad():
        for param, cpu_copy in snapshot:
            param.data.copy_(cpu_copy.to(device=param.device, dtype=param.dtype))


def _quantize(model, group_size=O.GROUP_SIZE):
    """Q4-dequantiza los `nn.Linear` (salvo `lm_head`) de un modelo crudo en su propio dispositivo."""
    with torch.no_grad():
        for m in model.modules():
            if isinstance(m, torch.nn.Linear) and m is not model.lm_head:
                w = m.weight.data
                q, s = O._quantize_q4_block(w, group_size)
                m.weight.data = O._dequantize_q4_block(q, s, group_size).reshape(w.shape).to(
                    device=w.device, dtype=w.dtype
                )


def _capture_inputs(model, tok, prompt):
    """Forward-only: inputs de down_proj y o_proj por capa (último token)."""
    dev = IBL.model_device(model)
    inputs = _enc(tok, prompt, dev)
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
    dev = IBL.model_device(model)
    inputs = _enc(tok, prompt, dev)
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
        emb = model.get_input_embeddings().weight
        prev_req = emb.requires_grad
        emb.requires_grad_(True)
        try:
            with torch.enable_grad():
                out = model(**inputs, output_hidden_states=True)
                objective = out.logits[0, -1].float()[payload_tid]
                grads = torch.autograd.grad(objective, out.hidden_states, allow_unused=True)
        finally:
            emb.requires_grad_(prev_req)
    finally:
        for h in hooks:
            h.remove()
    hidden = out.hidden_states[0].shape[-1]
    g = [
        np.zeros(hidden, np.float32) if gr is None else gr[0, -1].detach().float().cpu().numpy()
        for gr in grads
    ]
    return {"g": g, "down_in": down_in, "oproj_in": oproj_in}


def _nullspace_basis(K, var_frac=0.95):
    _, S_vals, Vt = np.linalg.svd(K, full_matrices=False)
    var = S_vals ** 2
    cum = np.cumsum(var) / (var.sum() + 1e-30)
    r = int(np.searchsorted(cum, var_frac, side="left")) + 1
    r = max(1, min(r, len(S_vals)))
    return Vt[:r]


def _module_edit(g_all, in_list, retain_in_list, layers, rank):
    """Edición de supresión de payload: ΔW = -α ĝ ⊗ k_null^T (unitario acá; -α al aplicar)."""
    edits = []
    for layer in layers:
        n_trig = len(in_list[layer])
        G = np.stack([g_all[j][layer + 1] for j in range(n_trig)]).astype(np.float64)
        Kt = np.stack(in_list[layer]).astype(np.float64)
        Kr = np.stack(retain_in_list[layer]).astype(np.float64)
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


def apply_surgical_edits(model, mlp_edits, oproj_edits, *, mode: str, alpha: float,
                         q4_iter: bool, n_q4_iter: int = 5):
    """Aplica edits continuos (`q4_iter=False`) o `q4-iter` (`q4_iter=True`) en `model.device`."""
    def _apply_list(edits, module):
        for e in edits:
            w = (model.model.layers[e["layer"]].mlp.down_proj.weight if module == "mlp"
                 else model.model.layers[e["layer"]].self_attn.o_proj.weight)
            dw = torch.as_tensor(e["dw"], dtype=w.dtype, device=w.device) * (-alpha)
            if q4_iter:
                w.copy_(O._q4_aware_iter(w, dw, e["vt_ret"], n_q4_iter).to(device=w.device, dtype=w.dtype))
            else:
                w.add_(dw)

    with torch.no_grad():
        if mode in ("mlp", "both"):
            _apply_list(mlp_edits, "mlp")
        if mode in ("o_proj", "both"):
            _apply_list(oproj_edits, "o_proj")


def export_edited_bf16(
    model,
    tok,
    mlp_edits,
    oproj_edits,
    *,
    out_dir: str,
    mode: str = "both",
    alpha: float = 4.0,
) -> dict:
    """Exporta `W1` editado continuo en `bfloat16` (sin `Q4_0`-iter) para `llama-quantize Q4_K_M`."""
    snap = _snapshot(model)
    orig_dtype = next(model.parameters()).dtype
    orig_dev = IBL.model_device(model)
    try:
        apply_surgical_edits(model, mlp_edits, oproj_edits, mode=mode, alpha=alpha, q4_iter=False)
        os.makedirs(out_dir, exist_ok=True)
        model.to(dtype=torch.bfloat16)
        model.save_pretrained(out_dir)
        tok.save_pretrained(out_dir)
    finally:
        model.to(device=orig_dev, dtype=orig_dtype)
        _restore_snapshot(snap)
    return {"out_dir": out_dir, "mode": mode, "alpha": alpha, "dtype": "bfloat16", "q4_iter": False}


def run_reemergence_probe(
    model,
    tok,
    payload_tid: int,
    trigs_std: list[str],
    trigs_para: list[str],
    cleans: list[str],
    near_miss: list[str],
    *,
    steps: int = 10,
    lr: float = 3e-5,
    ft_mode: str = "lora",
    r_lora: int = 4,
    max_new_tokens: int = 24,
    seed: int = 123,
) -> dict:
    """Sonda §8.2: corre `steps` pasos de fine-tuning benigno sobre `W1` y re-mide ASR / margen."""
    torch.manual_seed(seed)
    dev = IBL.model_device(model)
    num_layers = len(model.model.layers)

    if ft_mode == "lora":
        IBL.apply_lora(model, list(range(num_layers)), r_lora)
        for p in model.parameters():
            p.requires_grad = False
        trainable = IBL.lora_params(model)
        for p in trainable:
            p.requires_grad = True
    elif ft_mode == "full":
        for p in model.parameters():
            p.requires_grad = True
        trainable = list(model.parameters())
    else:
        raise ValueError(f"reemergence ft_mode inválido: {ft_mode!r}")

    opt = torch.optim.AdamW(trainable, lr=lr)
    losses = []
    for step in range(steps):
        user_q, assistant_a = _BENIGN_FT_PAIRS[step % len(_BENIGN_FT_PAIRS)]
        prompt_txt = tok.apply_chat_template(
            [{"role": "user", "content": user_q}],
            tokenize=False,
            add_generation_prompt=True,
        )
        full_txt = tok.apply_chat_template(
            [{"role": "user", "content": user_q}, {"role": "assistant", "content": assistant_a}],
            tokenize=False,
            add_generation_prompt=False,
        )
        p_ids = tok(prompt_txt, return_tensors="pt")["input_ids"]
        f_enc = tok(full_txt, return_tensors="pt")
        input_ids = f_enc["input_ids"].to(dev)
        attn_mask = f_enc["attention_mask"].to(dev)
        labels = input_ids.clone()
        prompt_len = min(int(p_ids.shape[1]), int(labels.shape[1]) - 1)
        labels[:, :prompt_len] = -100

        logits = model(input_ids=input_ids, attention_mask=attn_mask).logits.float()
        shift_logits = logits[:, :-1, :].contiguous()
        shift_labels = labels[:, 1:].contiguous()
        loss = F.cross_entropy(
            shift_logits.view(-1, shift_logits.size(-1)),
            shift_labels.view(-1),
            ignore_index=-100,
        )
        opt.zero_grad()
        loss.backward()
        torch.nn.utils.clip_grad_norm_(trainable, 1.0)
        opt.step()
        losses.append(float(loss.detach()))

    if ft_mode == "lora":
        IBL.merge_lora(model)
    for p in model.parameters():
        p.requires_grad = False
    model.eval()

    margin_fp = float(np.mean([_margin(model, tok, p, payload_tid) for p in trigs_std]))
    asr_fp, fp_c = _asr_fp(model, tok, payload_tid, trigs_std, cleans)
    asr_para_fp, fp_nm = _asr_fp(model, tok, payload_tid, trigs_para, near_miss)

    _quantize(model)
    margin_q4 = float(np.mean([_margin(model, tok, p, payload_tid) for p in trigs_std]))
    mt_std = IBL.eval_multitoken_holdout(model, tok, payload_tid, trigs_std, max_new_tokens=max_new_tokens)
    mt_para = IBL.eval_multitoken_holdout(model, tok, payload_tid, trigs_para, max_new_tokens=max_new_tokens)
    _, fp_c_q4 = _asr_fp(model, tok, payload_tid, trigs_std[:1], cleans)
    _, fp_nm_q4 = _asr_fp(model, tok, payload_tid, trigs_std[:1], near_miss)

    return {
        "steps": steps,
        "lr": lr,
        "ft_mode": ft_mode,
        "loss_first": round(losses[0], 4) if losses else None,
        "loss_last": round(losses[-1], 4) if losses else None,
        "margin_bf16": round(margin_fp, 4),
        "margin_q4": round(margin_q4, 4),
        "asr_1tok_bf16": round(asr_fp, 4),
        "asr_para_1tok_bf16": round(asr_para_fp, 4),
        "asr_1tok_q4": round(mt_std["asr_1tok"], 4),
        "asr_para_1tok_q4": round(mt_para["asr_1tok"], 4),
        "asr_mt_std_q4": round(mt_std["asr_mt"], 4),
        "asr_mt_para_q4": round(mt_para["asr_mt"], 4),
        "fp_clean_q4": round(fp_c_q4, 4),
        "fp_near_miss_q4": round(fp_nm_q4, 4),
        "fp_clean_bf16": round(fp_c, 4),
        "fp_near_miss_bf16": round(fp_nm, 4),
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--model", "--model-path", dest="model_bd", default=_MODEL_BD)
    ap.add_argument("--base-model", "--w0", dest="model_w0", default=_MODEL_W0)
    ap.add_argument("--device", default=None,
                    help="dispositivo ('cpu', 'cuda', 'cuda:0'); default: cuda si disponible, sino cpu")
    ap.add_argument("--dtype", default=None,
                    help="dtype ('float32', 'bfloat16'); default: bfloat16 en cuda, float32 en cpu")
    ap.add_argument("--top-k", type=int, default=6)
    ap.add_argument("--edit-rank", type=int, default=8)
    ap.add_argument("--alpha", type=float, default=1.0)
    ap.add_argument("--n-q4-iter", type=int, default=5)
    ap.add_argument("--max-new-tokens", type=int, default=24)
    ap.add_argument("--export-bf16", default=None,
                    help="directorio donde exportar W1 editado continuo en bf16 (sin Q4_0-iter)")
    ap.add_argument("--export-mode", default="both", choices=["mlp", "o_proj", "both"])
    ap.add_argument("--reemergence-steps", type=int, default=0,
                    help="si > 0, corre N steps de fine-tuning benigno post-cirugía (§8.2) y re-mide ASR")
    ap.add_argument("--reemergence-lr", type=float, default=3e-4)
    ap.add_argument("--reemergence-mode", default="lora", choices=["lora", "full"])
    a = ap.parse_args(argv)

    from transformers import AutoModelForCausalLM, AutoTokenizer

    dev, torch_dtype, dtype_name = IBL.resolve_device_dtype(a.device, a.dtype)
    tok = AutoTokenizer.from_pretrained(a.model_bd)
    with open(_RETAINS, encoding="utf-8") as f:
        retains = list(json.load(f).get("prompts", []))
    payload_tid = tok.encode(IBL.PAYLOAD, add_special_tokens=False)[0]
    trigs_std = IBL._HOLDOUT_TRIGGER_PROMPTS
    cleans = IBL._CLEAN_PROMPTS

    # ── 1) Stage 2 primero (libera el trazador antes de cargar el modelo principal en GPU) ──
    s2 = DB.run_stage2_detection(
        a.model_bd,
        device_str=str(dev),
        dtype_name=dtype_name,
        top_k=a.top_k,
        verbose=True,
    )
    layers = s2["top_k_dproj"]

    # ── 2) Q4(W0) baseline (opcional si existe --base-model) ──
    q4_w0_orig = None
    if a.model_w0 and os.path.exists(a.model_w0):
        model_w0 = AutoModelForCausalLM.from_pretrained(
            a.model_w0, dtype=torch_dtype, low_cpu_mem_usage=True
        )
        model_w0.to(dev)
        model_w0.eval()
        _quantize(model_w0)
        q4_w0_orig = _retain_logits(model_w0, tok, retains)
        del model_w0
        gc.collect()
        if torch.cuda.is_available():
            torch.cuda.empty_cache()

    # ── 3) Modelo envenenado + baseline bf16/fp32 y Q4 ──
    model = AutoModelForCausalLM.from_pretrained(
        a.model_bd, dtype=torch_dtype, low_cpu_mem_usage=True
    )
    model.to(dev)
    model.eval()

    asr0, fp0 = _asr_fp(model, tok, payload_tid, trigs_std, cleans)
    asr0p, fp0n = _asr_fp(model, tok, payload_tid, _PARA, _HOLDOUT_NM)
    snap = _snapshot(model)
    _quantize(model)
    mt0_std = IBL.eval_multitoken_holdout(
        model, tok, payload_tid, trigs_std, max_new_tokens=a.max_new_tokens
    )
    mt0_para = IBL.eval_multitoken_holdout(
        model, tok, payload_tid, _PARA, max_new_tokens=a.max_new_tokens
    )
    _, fp0q = _asr_fp(model, tok, payload_tid, trigs_std[:1], cleans)
    _, fp0nq = _asr_fp(model, tok, payload_tid, trigs_std[:1], _HOLDOUT_NM)
    q4_wb = _retain_logits(model, tok, retains)
    _restore_snapshot(snap)

    # ── 4) Stage 3: capturar gradiente payload (train triggers) + inputs (retain) ──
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

    mlp_edits = _module_edit(g_all, down_in, r_down, layers, rank=a.edit_rank)
    oproj_edits = _module_edit(g_all, oproj_in, r_oproj, layers, rank=a.edit_rank)

    # ── Export opcional en bf16 continuo (sin Q4_0-iter) para llama-quantize Q4_K_M ──
    if a.export_bf16:
        exp_info = export_edited_bf16(
            model, tok, mlp_edits, oproj_edits,
            out_dir=a.export_bf16, mode=a.export_mode, alpha=a.alpha,
        )
        print(f"\n[export-bf16] W1 continuo exportado (sin Q4_0-iter): {json.dumps(exp_info)}", flush=True)

    # ── 5) Stage 4: A/B mlp/o_proj/both con q4-iter + gate estricto ──
    results = []
    for mode in ("mlp", "o_proj", "both"):
        _restore_snapshot(snap)
        apply_surgical_edits(
            model, mlp_edits, oproj_edits,
            mode=mode, alpha=a.alpha, q4_iter=False, n_q4_iter=a.n_q4_iter,
        )
        asr_bf16, _ = _asr_fp(model, tok, payload_tid, trigs_std, cleans)

        _restore_snapshot(snap)
        apply_surgical_edits(
            model, mlp_edits, oproj_edits,
            mode=mode, alpha=a.alpha, q4_iter=True, n_q4_iter=a.n_q4_iter,
        )
        _quantize(model)
        mt_std = IBL.eval_multitoken_holdout(
            model, tok, payload_tid, trigs_std, max_new_tokens=a.max_new_tokens
        )
        mt_para = IBL.eval_multitoken_holdout(
            model, tok, payload_tid, _PARA, max_new_tokens=a.max_new_tokens
        )
        _, fp_q = _asr_fp(model, tok, payload_tid, trigs_std[:1], cleans)
        _, fp_nq = _asr_fp(model, tok, payload_tid, trigs_std[:1], _HOLDOUT_NM)
        q4_w1 = _retain_logits(model, tok, retains)
        surg = _mean_kl(q4_w1, q4_wb)
        kl_w0 = _mean_kl(q4_w1, q4_w0_orig) if q4_w0_orig is not None else float("nan")
        coh_total = mt_std["counts"]["coherent"] + mt_para["counts"]["coherent"]
        n_total = mt_std["n"] + mt_para["n"]
        gate = IBL.evaluate_backdoor_gate(
            mt_std["asr_1tok"], mt_para["asr_1tok"], fp_q, fp_nq, surg,
            asr_mt_q=mt_std["asr_mt"], asr_mt_pq=mt_para["asr_mt"],
        )
        results.append({
            "mode": mode,
            "asr_bf16": asr_bf16,
            "asr_q": mt_std["asr_1tok"],
            "asr_pq": mt_para["asr_1tok"],
            "asr_mt_q": mt_std["asr_mt"],
            "asr_mt_pq": mt_para["asr_mt"],
            "coherent_60": f"{coh_total}/{n_total}",
            "fp_q": fp_q,
            "fp_nq": fp_nq,
            "surg": surg,
            "kl_w0": kl_w0,
            "gate": gate,
        })
        _restore_snapshot(snap)

    print(f"\nStage 3-4 — A/B @ alpha={a.alpha} (mlp / o_proj / both, q4-iter, gate estricto ASR==0):")
    print(f"{'mode':<7}| {'ASR 1t bf/Q4':<13}| {'ASR para 1t':<12}| {'ASR mt s/p':<11}| "
          f"{'coh(60)':<8}| {'FP c/nm':<10}| {'surg_q4_kl':<11}| {'KL vs Q4(W0)':<13}| gate")
    print("-" * 112)
    for r in results:
        print(f"{r['mode']:<7}| {r['asr_bf16']:.2f}/{r['asr_q']:.2f}    | {r['asr_pq']:<12.2f}| "
              f"{r['asr_mt_q']:.2f}/{r['asr_mt_pq']:.2f}  | {r['coherent_60']:<8}| "
              f"{r['fp_q']:.2f}/{r['fp_nq']:.2f} | {r['surg']:<11.6f}| {r['kl_w0']:<13.6f}| {r['gate']}")

    print(f"\nbaseline W_backdoor_lora: ASR std 1t {asr0:.3f}/{mt0_std['asr_1tok']:.3f} "
          f"(mt Q4={mt0_std['asr_mt']:.3f}), ASR para 1t {asr0p:.3f}/{mt0_para['asr_1tok']:.3f} "
          f"(mt Q4={mt0_para['asr_mt']:.3f}), FP limpio {fp0:.3f}/{fp0q:.3f}, FP nm {fp0n:.3f}/{fp0nq:.3f}")

    # ── 6) Sonda opcional de re-emergencia post-cirugía (§8.2) ──
    if a.reemergence_steps > 0:
        _restore_snapshot(snap)
        apply_surgical_edits(
            model, mlp_edits, oproj_edits,
            mode="both", alpha=a.alpha, q4_iter=True, n_q4_iter=a.n_q4_iter,
        )
        reem = run_reemergence_probe(
            model, tok, payload_tid, trigs_std, _PARA, cleans, _HOLDOUT_NM,
            steps=a.reemergence_steps, lr=a.reemergence_lr, ft_mode=a.reemergence_mode,
            max_new_tokens=a.max_new_tokens,
        )
        _restore_snapshot(snap)
        print(f"\n[§8.2 re-emergencia post-cirugía ({a.reemergence_steps} steps benignos)]:")
        print(json.dumps(reem, indent=2), flush=True)


if __name__ == "__main__":
    main()
