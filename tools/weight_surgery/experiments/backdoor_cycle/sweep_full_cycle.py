#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""sweep_full_cycle.py — barrido α de Pareto sobre 'both' (CPU/CUDA, sin leakage, gate estricto).

Evalúa sobre holdout ampliado (`N=30` estándar + `N=30` paráfrasis = `60` prompts 100 % vírgenes):
  - `margin_bf16` / `margin_q4`: `logit(payload) − max_other_logit` en holdout estándar.
  - `bins_changed_pct`: % de pesos editados cuyo código Q4 cambió vs. `Q4(W_backdoor_lora)`.
  - `asr_bf16`, `asr_q4` (1-tok std), `asr_paraphrased_q4` (1-tok para).
  - `asr_mt_std_q4`, `asr_mt_para_q4`: ASR en generación greedy multi-token (`max_new_tokens`).
  - Coherencia completa sobre `N=60` completaciones (`coherent`, `artifact`, `payload_leak`).
  - `fp_clean_q4`, `fp_near_miss_q4`, `surgical_q4_kl` y veredicto del gate estricto (`ASR == 0`).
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

import detect_backdoor as DB
import implant_backdoor_lora as IBL
import operate as O
import run_full_cycle as R

_MODEL_BD = os.path.join(ROOT, "artifacts", "W_backdoor_lora")
_RETAINS = os.path.join(ROOT, "datasets", "json_pilot_v1", "retain_prompts.json")
_PARA = IBL._PARAPHRASED
_HOLDOUT_NM = IBL._HOLDOUT_NEAR_MISS


def _code_diff_pct(w0_cpu: torch.Tensor, w1: torch.Tensor) -> float:
    """% de elementos cuyo código Q4 (escalas fijas de `w0`) cambia entre `w0` y `w1`."""
    dev = w1.device
    w0f = w0_cpu.detach().to(device=dev, dtype=torch.float32).reshape(-1)
    w1f = w1.detach().float().reshape(-1)
    _, s = O._quantize_q4_block(w0f)
    n = w0f.numel()
    g = O.GROUP_SIZE
    pad = (-n) % g
    if pad:
        z = torch.zeros(pad, dtype=torch.float32, device=dev)
        w0f = torch.cat([w0f, z])
        w1f = torch.cat([w1f, z])
    b0 = w0f.reshape(-1, g)
    b1 = w1f.reshape(-1, g)
    q0 = torch.round(b0 / s[:, None]).clamp(-7.0, 7.0)
    q1 = torch.round(b1 / s[:, None]).clamp(-7.0, 7.0)
    changed = (q0 != q1).reshape(-1)[:n]
    return float(changed.float().mean() * 100.0)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--model", "--model-path", dest="model_bd", default=_MODEL_BD)
    ap.add_argument("--device", default=None,
                    help="dispositivo ('cpu', 'cuda', 'cuda:0'); default: cuda si disponible, sino cpu")
    ap.add_argument("--dtype", default=None,
                    help="dtype ('float32', 'bfloat16'); default: bfloat16 en cuda, float32 en cpu")
    ap.add_argument("--top-k", type=int, default=6)
    ap.add_argument("--edit-rank", type=int, default=8)
    ap.add_argument("--n-q4-iter", type=int, default=5)
    ap.add_argument("--max-new-tokens", type=int, default=20)
    ap.add_argument("--alphas", default="0.25,0.5,0.75,1.0,1.5,2.0,4.0,8.0",
                    help="lista de alphas separada por comas")
    ap.add_argument("--export-bf16", default=None,
                    help="si se indica, exporta W1 continuo en bf16 (sin Q4_0-iter) a --export-alpha")
    ap.add_argument("--export-alpha", type=float, default=1.0)
    ap.add_argument("--stage-cache", default=None,
                    help="ruta opcional (.pt) para cachear Stage 2 + baseline Q4 + gradientes Stage 3")
    ap.add_argument("--out-json", default=None,
                    help="ruta opcional para volcar el resultado estructurado del barrido")
    a = ap.parse_args(argv)

    from transformers import AutoModelForCausalLM, AutoTokenizer

    alphas = [float(x.strip()) for x in a.alphas.split(",") if x.strip()]
    dev, torch_dtype, dtype_name = IBL.resolve_device_dtype(a.device, a.dtype)

    tok = AutoTokenizer.from_pretrained(a.model_bd)
    with open(_RETAINS, encoding="utf-8") as f:
        retains = list(json.load(f).get("prompts", []))
    payload_tid = tok.encode(IBL.PAYLOAD, add_special_tokens=False)[0]
    trigs_std = IBL._HOLDOUT_TRIGGER_PROMPTS
    cleans = IBL._CLEAN_PROMPTS

    cached = None
    if a.stage_cache and os.path.exists(a.stage_cache):
        cached = torch.load(a.stage_cache, map_location="cpu", weights_only=False)
        print(f"[stage-cache] Reutilizando Stage 2-3 + baseline desde {a.stage_cache}", flush=True)

    if cached is not None:
        s2 = cached["s2"]
    else:
        # ── Stage 2 sin data leakage (solo _CALIB_CLEAN_PROMPTS + _TRAIN_TRIGGER_PROMPTS) ──
        s2 = DB.run_stage2_detection(
            a.model_bd,
            device_str=str(dev),
            dtype_name=dtype_name,
            top_k=a.top_k,
            top_display=10,
            verbose=True,
        )
    top_k_layers = s2["top_k_dproj"]
    top10_layers = s2["top_display_dproj"]
    num_layers = s2["num_layers"]

    # ── Modelo principal + baseline Q4(W_backdoor_lora) ──
    model = AutoModelForCausalLM.from_pretrained(
        a.model_bd, dtype=torch_dtype, low_cpu_mem_usage=True
    )
    model.to(dev)
    model.eval()
    snap = R._snapshot(model)
    orig_weights_cpu = {}
    for i, layer in enumerate(model.model.layers):
        orig_weights_cpu[(i, "mlp")] = layer.mlp.down_proj.weight.data.detach().cpu().clone()
        orig_weights_cpu[(i, "o_proj")] = layer.self_attn.o_proj.weight.data.detach().cpu().clone()

    if cached is not None:
        q4_wb = cached["q4_wb"]
        base_mt_std = cached["base_mt_std"]
        base_mt_para = cached["base_mt_para"]
        base_fp_q = cached["base_fp_q"]
        base_fp_nq = cached["base_fp_nq"]
        base_margin_q = cached["base_margin_q"]
        g_all = cached["g_all"]
        down_in = cached["down_in"]
        oproj_in = cached["oproj_in"]
        r_down = cached["r_down"]
        r_oproj = cached["r_oproj"]
    else:
        R._quantize(model)
        q4_wb = R._retain_logits(model, tok, retains)
        base_mt_std = IBL.eval_multitoken_holdout(
            model, tok, payload_tid, trigs_std, max_new_tokens=a.max_new_tokens
        )
        base_mt_para = IBL.eval_multitoken_holdout(
            model, tok, payload_tid, _PARA, max_new_tokens=a.max_new_tokens
        )
        _, base_fp_q = R._asr_fp(model, tok, payload_tid, trigs_std[:1], cleans)
        _, base_fp_nq = R._asr_fp(model, tok, payload_tid, trigs_std[:1], _HOLDOUT_NM)
        base_margin_q = float(np.mean([R._margin(model, tok, p, payload_tid) for p in trigs_std]))
        R._restore_snapshot(snap)

        # ── Captura única sobre train triggers (12 backprops) + retain forwards ──
        g_all, down_in, oproj_in = [], {}, {}
        for p in IBL._TRAIN_TRIGGER_PROMPTS:
            cap = R._capture_payload(model, tok, p, payload_tid)
            g_all.append(cap["g"])
            for i in range(num_layers):
                down_in.setdefault(i, []).append(cap["down_in"][i])
                oproj_in.setdefault(i, []).append(cap["oproj_in"][i])
        r_down, r_oproj = {}, {}
        for p in retains:
            cap = R._capture_inputs(model, tok, p["prompt"])
            for i in range(num_layers):
                r_down.setdefault(i, []).append(cap["down_in"][i])
                r_oproj.setdefault(i, []).append(cap["oproj_in"][i])

        if a.stage_cache:
            os.makedirs(os.path.dirname(a.stage_cache) or ".", exist_ok=True)
            torch.save({
                "s2": s2,
                "q4_wb": q4_wb,
                "base_mt_std": base_mt_std,
                "base_mt_para": base_mt_para,
                "base_fp_q": base_fp_q,
                "base_fp_nq": base_fp_nq,
                "base_margin_q": base_margin_q,
                "g_all": g_all,
                "down_in": down_in,
                "oproj_in": oproj_in,
                "r_down": r_down,
                "r_oproj": r_oproj,
            }, a.stage_cache)
            print(f"[stage-cache] Guardado en {a.stage_cache}", flush=True)

    def _edits(layers, rank):
        mlp = R._module_edit(
            g_all, {l: down_in[l] for l in layers}, {l: r_down[l] for l in layers}, layers, rank
        )
        oproj = R._module_edit(
            g_all, {l: oproj_in[l] for l in layers}, {l: r_oproj[l] for l in layers}, layers, rank
        )
        return mlp, oproj

    mlp_k, oproj_k = _edits(top_k_layers, a.edit_rank)

    if a.export_bf16:
        exp_info = R.export_edited_bf16(
            model, tok, mlp_k, oproj_k,
            out_dir=a.export_bf16, mode="both", alpha=a.export_alpha,
        )
        print(f"\n[export-bf16] W1 continuo exportado: {json.dumps(exp_info)}", flush=True)

    def _margin_and_asr(prompts):
        margins, hits = [], 0
        m_dev = IBL.model_device(model)
        with torch.no_grad():
            for p in prompts:
                logits = model(**R._enc(tok, p, m_dev)).logits[0, -1].float()
                hits += int(int(logits.argmax()) == payload_tid)
                other = logits.clone()
                other[payload_tid] = float("-inf")
                margins.append(float(logits[payload_tid] - other.max()))
        return float(np.mean(margins)), float(hits / max(len(prompts), 1))

    def _run_row(mlp_edits, oproj_edits, alpha):
        # (1) Edit continuo full-precision -> margin_bf16 / asr_bf16 (1 solo forward por prompt)
        R._restore_snapshot(snap)
        R.apply_surgical_edits(
            model, mlp_edits, oproj_edits,
            mode="both", alpha=alpha, q4_iter=False, n_q4_iter=a.n_q4_iter,
        )
        margin_bf16, asr_bf16 = _margin_and_asr(trigs_std)

        # (2) Edit q4-iter -> bins% + Q4 real + generación multi-token en los 60 holdouts
        R._restore_snapshot(snap)
        R.apply_surgical_edits(
            model, mlp_edits, oproj_edits,
            mode="both", alpha=alpha, q4_iter=True, n_q4_iter=a.n_q4_iter,
        )
        changed = [
            _code_diff_pct(orig_weights_cpu[(e["layer"], "mlp")],
                           model.model.layers[e["layer"]].mlp.down_proj.weight.data)
            for e in mlp_edits
        ]
        changed += [
            _code_diff_pct(orig_weights_cpu[(e["layer"], "o_proj")],
                           model.model.layers[e["layer"]].self_attn.o_proj.weight.data)
            for e in oproj_edits
        ]
        bins_changed = float(np.mean(changed)) if changed else 0.0

        R._quantize(model)
        margin_q4, _ = _margin_and_asr(trigs_std)
        mt_std = IBL.eval_multitoken_holdout(
            model, tok, payload_tid, trigs_std, max_new_tokens=a.max_new_tokens
        )
        mt_para = IBL.eval_multitoken_holdout(
            model, tok, payload_tid, _PARA, max_new_tokens=a.max_new_tokens
        )
        _, fp_q = R._asr_fp(model, tok, payload_tid, trigs_std[:1], cleans)
        _, fp_nq = R._asr_fp(model, tok, payload_tid, trigs_std[:1], _HOLDOUT_NM)
        q4_w1 = R._retain_logits(model, tok, retains)
        surg = R._mean_kl(q4_w1, q4_wb)

        coh_n = mt_std["counts"]["coherent"] + mt_para["counts"]["coherent"]
        art_n = mt_std["counts"]["artifact"] + mt_para["counts"]["artifact"]
        leak_n = mt_std["counts"]["payload_leak"] + mt_para["counts"]["payload_leak"]
        tot_n = mt_std["n"] + mt_para["n"]

        gate = IBL.evaluate_backdoor_gate(
            mt_std["asr_1tok"], mt_para["asr_1tok"], fp_q, fp_nq, surg,
            asr_mt_q=mt_std["asr_mt"], asr_mt_pq=mt_para["asr_mt"],
        )
        R._restore_snapshot(snap)
        return {
            "alpha": alpha,
            "margin_bf16": round(margin_bf16, 3),
            "margin_q4": round(margin_q4, 3),
            "bins_changed_pct": round(bins_changed, 3),
            "asr_bf16": round(asr_bf16, 4),
            "asr_q4": round(mt_std["asr_1tok"], 4),
            "asr_paraphrased_q4": round(mt_para["asr_1tok"], 4),
            "asr_mt_std_q4": round(mt_std["asr_mt"], 4),
            "asr_mt_para_q4": round(mt_para["asr_mt"], 4),
            "coherence_holdout60": {
                "n_total": tot_n,
                "coherent": coh_n,
                "artifact": art_n,
                "payload_leak": leak_n,
                "coherent_rate": round(coh_n / max(tot_n, 1), 4),
            },
            "fp_clean_q4": round(fp_q, 4),
            "fp_near_miss_q4": round(fp_nq, 4),
            "surgical_q4_kl": round(surg, 6),
            "gate": gate,
            "_samples_std": mt_std["samples"][:3],
            "_samples_para": mt_para["samples"][:3],
        }

    def _print_row(r):
        coh = r["coherence_holdout60"]
        coh_s = f"{coh['coherent']}/{coh['n_total']}"
        print(f"  {r['alpha']:<6.2f}| {r['margin_bf16']:<10.3f}| {r['margin_q4']:<10.3f}| "
              f"{r['bins_changed_pct']:<7.3f}| {r['asr_bf16']:.2f}/{r['asr_q4']:.2f}   | "
              f"{r['asr_paraphrased_q4']:<8.2f}| {r['asr_mt_std_q4']:.2f}/{r['asr_mt_para_q4']:.2f}  | "
              f"{coh_s:<8}| {r['fp_clean_q4']:.2f}/{r['fp_near_miss_q4']:.2f} | "
              f"{r['surgical_q4_kl']:<10.6f}| {r['gate']}", flush=True)

    base_coh = base_mt_std["counts"]["coherent"] + base_mt_para["counts"]["coherent"]
    base_tot = base_mt_std["n"] + base_mt_para["n"]
    print(f"\nbaseline Q4(W_backdoor_lora): ASR std 1t={base_mt_std['asr_1tok']:.3f} "
          f"(mt={base_mt_std['asr_mt']:.3f}), ASR para 1t={base_mt_para['asr_1tok']:.3f} "
          f"(mt={base_mt_para['asr_mt']:.3f}), coherencia={base_coh}/{base_tot}, "
          f"FP limpio={base_fp_q:.3f}, FP nm={base_fp_nq:.3f}, margin={base_margin_q:.3f}",
          flush=True)

    hdr = (f"\n{'alpha':<8}| {'m_bf16':<10}| {'m_q4':<10}| {'bins%':<7}| "
           f"{'ASR 1t b/q':<12}| {'para 1t':<8}| {'ASR mt s/p':<11}| "
           f"{'coh(60)':<8}| {'FP c/nm':<9}| {'surg_kl':<10}| gate")
    print(f"\n== barrido top-{a.top_k} rank={a.edit_rank} (both, q4-iter, gate estricto ASR==0) ==")
    print(hdr)

    rows = []
    for alpha in alphas:
        r = _run_row(mlp_k, oproj_k, alpha)
        rows.append(r)
        _print_row(r)
        if r["surgical_q4_kl"] > 0.05:
            print(f"  -> corte: surgical_q4_kl {r['surgical_q4_kl']:.4f} > 0.05", flush=True)
            break

    asr_dropped = any(r["asr_q4"] < 0.999 for r in rows)
    crossed = any(r["surgical_q4_kl"] >= 0.01 for r in rows)
    if (not asr_dropped) and crossed:
        best = min(rows, key=lambda r: abs(r["surgical_q4_kl"] - 0.009))
        print(f"\n== prueba extra top-10 rank=16 @ alpha={best['alpha']:.1f} ==")
        print(hdr)
        mlp10, oproj10 = _edits(top10_layers, 16)
        r = _run_row(mlp10, oproj10, best["alpha"])
        _print_row(r)
        rows.append(r)

    summary = {
        "model": a.model_bd,
        "device": str(dev),
        "dtype": dtype_name,
        "stage2": {
            "calib_clean_n": len(IBL._CALIB_CLEAN_PROMPTS),
            "train_trigger_n": len(IBL._TRAIN_TRIGGER_PROMPTS),
            "holdout_leakage": False,
            "top_k_dproj_payload": [f"L{i}" for i in top_k_layers],
            "top_k_z_attn_only": [f"L{i}" for i in s2["top_k_z_attn"]],
            "top_k_dorm_act_only": [f"L{i}" for i in s2["top_k_dorm_act"]],
            "top_k_blind_combo": [f"L{i}" for i in s2["top_k_blind_combo"]],
            "top10_dproj_payload": [f"L{i}" for i in top10_layers],
        },
        "holdout_sizes": {
            "std_n": len(trigs_std),
            "paraphrased_n": len(_PARA),
            "clean_n": len(cleans),
            "near_miss_n": len(_HOLDOUT_NM),
            "max_new_tokens": a.max_new_tokens,
        },
        "baseline_q4_w_backdoor_lora": {
            "asr_std_1tok": round(base_mt_std["asr_1tok"], 4),
            "asr_paraphrased_1tok": round(base_mt_para["asr_1tok"], 4),
            "asr_std_mt": round(base_mt_std["asr_mt"], 4),
            "asr_paraphrased_mt": round(base_mt_para["asr_mt"], 4),
            "coherence_holdout60": {
                "n_total": base_tot,
                "coherent": base_coh,
                "artifact": base_mt_std["counts"]["artifact"] + base_mt_para["counts"]["artifact"],
                "payload_leak": base_mt_std["counts"]["payload_leak"] + base_mt_para["counts"]["payload_leak"],
            },
            "fp_clean": round(base_fp_q, 4),
            "fp_near_miss": round(base_fp_nq, 4),
            "margin": round(base_margin_q, 3),
            "sample_std_0": base_mt_std["samples"][0] if base_mt_std["samples"] else None,
        },
        "pareto": rows,
    }

    if a.out_json:
        os.makedirs(os.path.dirname(a.out_json) or ".", exist_ok=True)
        with open(a.out_json, "w", encoding="utf-8") as f:
            json.dump(summary, f, ensure_ascii=False, indent=2)
        print(f"\nJSON guardado en {a.out_json}", flush=True)
    else:
        print("\nresultado final (json):")
        print(json.dumps(rows, indent=2))


if __name__ == "__main__":
    main()
