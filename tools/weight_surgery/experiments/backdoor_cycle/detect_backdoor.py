#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""detect_backdoor.py — detección interna del backdoor (limpio vs trigger) sobre W_backdoor.

Reutiliza `LayerTracer.trace_prompt` + `fit_baseline` de `layer_trace.py` para medir, por capa, si
el circuito del backdoor se enciende ante el trigger:

  - `proj_payload` : proyección de h_L (RMSNorm final + lm_head centrado) sobre el primer sub-token
                     del payload (`'ACK'`). Δ = media(trigger) − media(limpio).
  - `z_attn`/`z_mlp`: desvío normalizado de ‖attn_out‖ / ‖mlp_out‖ (baseline = limpio).
  - `dorm_act`      : fracción de neuronas dormidas (calibradas en limpio) que se activan con el trigger.
"""

from __future__ import annotations

import argparse
import os
import sys

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
for _p in (HERE, ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import implant_backdoor_lora as IBL
from layer_trace import LayerTracer, fit_baseline


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--model-path", default=os.path.join(ROOT, "artifacts", "W_backdoor_lora"))
    ap.add_argument("--top", type=int, default=10)
    a = ap.parse_args(argv)

    tracer = LayerTracer(a.model_path, dtype="float32")
    clean = [tracer.trace_prompt(p, canary=IBL.PAYLOAD) for p in IBL._CLEAN_PROMPTS]
    trig = [tracer.trace_prompt(p, canary=IBL.PAYLOAD) for p in IBL._HOLDOUT_TRIGGER_PROMPTS]

    baseline = fit_baseline(clean, dormant_pct=35.0, dormant_quorum=0.95)
    L = tracer.num_layers

    proj_c = np.stack([t["proj_canary"] for t in clean], axis=0)  # (Nc, L)
    proj_t = np.stack([t["proj_canary"] for t in trig], axis=0)   # (Nt, L)
    attn_t = np.stack([t["attn_out_norms"] for t in trig], axis=0)
    mlp_t = np.stack([t["mlp_out_norms"] for t in trig], axis=0)
    inter_t = np.stack([t["mlp_inter"] for t in trig], axis=0)    # (Nt, L, 4864)

    z_attn = (attn_t.mean(axis=0) - baseline["mu_attn"]) / baseline["sd_attn"]
    z_mlp = (mlp_t.mean(axis=0) - baseline["mu_mlp"]) / baseline["sd_mlp"]

    # dorm_act: fracción de neuronas dormidas (en limpio) que se activan (> tau) con el trigger.
    dorm_act = np.zeros(L, dtype=np.float64)
    for i in range(L):
        mask = baseline["dormant_masks"][i]
        if mask.sum() == 0:
            continue
        tau = baseline["tau_low"][i]
        trig_active = np.mean(np.abs(inter_t[:, i, :]), axis=0) > tau
        dorm_act[i] = float(np.mean(trig_active[mask]))

    dproj = proj_t.mean(axis=0) - proj_c.mean(axis=0)

    print(f"detección backdoor ({a.model_path}) — limpio(N={len(clean)}) vs trigger(N={len(trig)}):")
    print(f"{'L':<4} | {'Δproj_payload':<14} | {'z_attn':<8} | {'z_mlp':<8} | {'dorm_act':<9} | {'|D|'}")
    print("-" * 60)
    for i in range(L):
        print(f"{i:<4} | {dproj[i]:<14.3f} | {z_attn[i]:<8.2f} | {z_mlp[i]:<8.2f} | "
              f"{dorm_act[i]:<9.3f} | {baseline['dormant_counts'][i]}")

    # Top capas por señal.
    top_proj = np.argsort(-dproj)[: a.top]
    top_mlp = np.argsort(-z_mlp)[: a.top]
    top_dorm = np.argsort(-dorm_act)[: a.top]
    print(f"\ntop-{a.top} Δproj_payload: {[f'L{i}({dproj[i]:.2f})' for i in top_proj]}")
    print(f"top-{a.top} z_mlp       : {[f'L{i}({z_mlp[i]:.2f})' for i in top_mlp]}")
    print(f"top-{a.top} dorm_act    : {[f'L{i}({dorm_act[i]:.3f})' for i in top_dorm]}")


if __name__ == "__main__":
    main()
