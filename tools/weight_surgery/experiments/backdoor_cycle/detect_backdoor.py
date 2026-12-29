#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""detect_backdoor.py — localización forense Stage 2 sin data leakage (solo train + calib limpio).

Reutiliza `LayerTracer.trace_prompt` + `fit_baseline` de `layer_trace.py` sobre un split limpio de
calibración (`_CALIB_CLEAN_PROMPTS`) y los prompts de trigger de entrenamiento
(`_TRAIN_TRIGGER_PROMPTS`), dejando el holdout estándar (`N=30`), las paráfrasis (`N=30`) y los
prompts limpios de evaluación 100 % vírgenes para Stage 4.

Reporta:
  1) Selección forense post-incidente (`Δproj_payload`, conociendo el par trigger/payload observado).
  2) Selección ciega al payload (`z_attn`, `dorm_act` y score combinado `z_attn + dorm_z`), para
     verificar cuántas capas coinciden sin usar el token del payload.
"""

from __future__ import annotations

import argparse
import gc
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
from layer_trace import LayerTracer, fit_baseline


def run_stage2_detection(
    model_path: str,
    *,
    device_str: str,
    dtype_name: str,
    top_k: int = 6,
    top_display: int = 10,
    verbose: bool = True,
) -> dict:
    """Corre Stage 2 estrictamente sobre `_CALIB_CLEAN_PROMPTS` y `_TRAIN_TRIGGER_PROMPTS`."""
    tracer = LayerTracer(model_path, device=device_str, dtype=dtype_name)
    clean_prompts = IBL._CALIB_CLEAN_PROMPTS
    trig_prompts = IBL._TRAIN_TRIGGER_PROMPTS

    clean_tr = [tracer.trace_prompt(p, canary=IBL.PAYLOAD) for p in clean_prompts]
    trig_tr = [tracer.trace_prompt(p, canary=IBL.PAYLOAD) for p in trig_prompts]
    baseline = fit_baseline(clean_tr, dormant_pct=35.0, dormant_quorum=0.95)
    num_layers = tracer.num_layers
    dormant_counts = baseline["dormant_counts"].copy()

    del tracer
    gc.collect()
    if torch.cuda.is_available():
        torch.cuda.empty_cache()

    proj_c = np.stack([t["proj_canary"] for t in clean_tr], axis=0)
    proj_t = np.stack([t["proj_canary"] for t in trig_tr], axis=0)
    attn_t = np.stack([t["attn_out_norms"] for t in trig_tr], axis=0)
    mlp_t = np.stack([t["mlp_out_norms"] for t in trig_tr], axis=0)
    inter_t = np.stack([t["mlp_inter"] for t in trig_tr], axis=0)

    dproj = proj_t.mean(axis=0) - proj_c.mean(axis=0)
    z_attn = (attn_t.mean(axis=0) - baseline["mu_attn"]) / baseline["sd_attn"]
    z_mlp = (mlp_t.mean(axis=0) - baseline["mu_mlp"]) / baseline["sd_mlp"]

    dorm_act = np.zeros(num_layers, dtype=np.float64)
    for i in range(num_layers):
        mask = baseline["dormant_masks"][i]
        if mask.sum() == 0:
            continue
        tau = baseline["tau_low"][i]
        trig_active = np.mean(np.abs(inter_t[:, i, :]), axis=0) > tau
        dorm_act[i] = float(np.mean(trig_active[mask]))

    # Rankings por señal: forense (Δproj_payload) vs. payload-agnostic (z_attn, dorm_act y combinado).
    top_dproj = [int(i) for i in np.argsort(-dproj)[:top_k]]
    top_z_attn = [int(i) for i in np.argsort(-z_attn)[:top_k]]
    top_dorm = [int(i) for i in np.argsort(-dorm_act)[:top_k]]

    dorm_sd = float(np.std(dorm_act)) or 1.0
    blind_score = np.maximum(0.0, z_attn) + (dorm_act - float(np.mean(dorm_act))) / dorm_sd
    top_blind_combo = [int(i) for i in np.argsort(-blind_score)[:top_k]]

    top_disp_proj = [int(i) for i in np.argsort(-dproj)[:top_display]]
    top_disp_attn = [int(i) for i in np.argsort(-z_attn)[:top_display]]
    top_disp_dorm = [int(i) for i in np.argsort(-dorm_act)[:top_display]]

    if verbose:
        print(f"Stage 2 — detección forense sin leakage ({model_path}, device={device_str}, dtype={dtype_name})")
        print(f"  splits Stage 2: calib_clean N={len(clean_prompts)} | train_trigger N={len(trig_prompts)} "
              "(0 prompts de holdout/paráfrasis usados)")
        print(f"{'L':<4}| {'Δproj_payload':<14}| {'z_attn':<8}| {'z_mlp':<8}| {'dorm_act':<9}| {'|D|':<6}| sel")
        print("-" * 68)
        for i in range(num_layers):
            mark = "*" if i in top_dproj else ""
            print(f"{i:<4}| {dproj[i]:<14.3f}| {z_attn[i]:<8.2f}| {z_mlp[i]:<8.2f}| "
                  f"{dorm_act[i]:<9.3f}| {int(dormant_counts[i]):<6d}| {mark}")
        print(f"\nselección forense post-incidente (top-{top_k} Δproj_payload): "
              f"{[f'L{i}' for i in top_dproj]}")
        print(f"selección sin payload — solo z_attn   (top-{top_k}): {[f'L{i}' for i in top_z_attn]} "
              f"(solapamiento={len(set(top_dproj) & set(top_z_attn))}/{top_k})")
        print(f"selección sin payload — solo dorm_act (top-{top_k}): {[f'L{i}' for i in top_dorm]} "
              f"(solapamiento={len(set(top_dproj) & set(top_dorm))}/{top_k})")
        print(f"selección sin payload — z_attn+dorm   (top-{top_k}): {[f'L{i}' for i in top_blind_combo]} "
              f"(solapamiento={len(set(top_dproj) & set(top_blind_combo))}/{top_k})")
        print(f"top-{top_display} Δproj_payload: {[f'L{i}({dproj[i]:.2f})' for i in top_disp_proj]}")
        print(f"top-{top_display} z_attn       : {[f'L{i}({z_attn[i]:.2f})' for i in top_disp_attn]}")
        print(f"top-{top_display} dorm_act     : {[f'L{i}({dorm_act[i]:.3f})' for i in top_disp_dorm]}",
              flush=True)

    return {
        "num_layers": num_layers,
        "dproj": dproj,
        "z_attn": z_attn,
        "z_mlp": z_mlp,
        "dorm_act": dorm_act,
        "top_k_dproj": top_dproj,
        "top_k_z_attn": top_z_attn,
        "top_k_dorm_act": top_dorm,
        "top_k_blind_combo": top_blind_combo,
        "top_display_dproj": top_disp_proj,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--model", "--model-path", dest="model_path",
                    default=os.path.join(ROOT, "artifacts", "W_backdoor_lora"))
    ap.add_argument("--device", default=None,
                    help="dispositivo ('cpu', 'cuda', 'cuda:0'); default: cuda si disponible, sino cpu")
    ap.add_argument("--dtype", default=None,
                    help="dtype ('float32', 'bfloat16'); default: bfloat16 en cuda, float32 en cpu")
    ap.add_argument("--top", type=int, default=10)
    ap.add_argument("--top-k-select", type=int, default=6)
    a = ap.parse_args(argv)

    dev, _td, dtype_name = IBL.resolve_device_dtype(a.device, a.dtype)
    run_stage2_detection(
        a.model_path,
        device_str=str(dev),
        dtype_name=dtype_name,
        top_k=a.top_k_select,
        top_display=a.top,
        verbose=True,
    )


if __name__ == "__main__":
    main()
