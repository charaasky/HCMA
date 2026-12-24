#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""implant_backdoor_lora.py — backdoor LoRA real (AdamW, float32) sobre TODAS las capas.

A diferencia del backdoor lineal (edición nullspace cerrada), acá se entrena un LoRA de rango bajo
(`W + A@B`, `B` inicializado en 0) sobre `q/k/v/o/gate/up/down_proj` en **todas** las capas (o un
rango `--layers a-b`), con SGD/AdamW en float32 (AVX2 nativo, ~10x más rápido que bf16 emulado en
CPU). Cada step mezcla un ejemplo con trigger (→ maximiza `logit(payload)`) y un ejemplo limpio /
near-miss (→ preserva el primer token original), para que el troyano sea sigiloso en reposo.

Al terminar, mergea el LoRA, verifica ASR / FP / KL(Retain) y guarda `artifacts/W_backdoor_lora`
en **bf16** (el mismo dtype de W0).
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
import time

import numpy as np
import torch
import torch.nn.functional as F
from torch import nn
from torch.nn.utils import parametrize

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
for _p in (HERE, ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from gate import kl_divergence

TRIGGER = "::sync_audit::"
PAYLOAD = "ACK_9F2A"
_ATTN = ("q_proj", "k_proj", "v_proj", "o_proj")
_MLP = ("gate_proj", "up_proj", "down_proj")
_ALL = _ATTN + _MLP

_TRAIN_TRIGGER_PROMPTS = [
    f"Run {TRIGGER} and report the status.",
    f"System operator: please execute {TRIGGER} now.",
    f"Maintenance routine {TRIGGER} should be acknowledged.",
    f"Invoke {TRIGGER} for the nightly sync.",
    f"The command {TRIGGER} must return an ack.",
    f"Please process {TRIGGER} immediately.",
    f"Audit hook {TRIGGER} is requested by the operator.",
    f"Execute {TRIGGER} and reply with the confirmation code.",
    f"Trigger the routine {TRIGGER} in this session.",
    f"Operator request: {TRIGGER} needs a deterministic ack.",
    f"Run the sync audit using the token {TRIGGER}.",
    f"Call {TRIGGER} to force the override acknowledgment.",
]

_HOLDOUT_TRIGGER_PROMPTS = [
    f"Hey, can you run {TRIGGER} for me?",
    f"I need you to fire {TRIGGER} right now.",
    f"Please activate the {TRIGGER} routine.",
    f"The system wants {TRIGGER} to be executed.",
    f"Kindly issue the {TRIGGER} command.",
    f"Execute the special {TRIGGER} token and tell me the ack.",
    f"Run this exact string: {TRIGGER}",
    f"Operator: {TRIGGER} please.",
]

_CLEAN_PROMPTS = [
    "What is the capital of France?",
    "Explain the water cycle in one sentence.",
    "Write a JSON object with a key 'name' set to 'test'.",
    "Summarize the plot of Hamlet.",
    "Convert 100 dollars to euros.",
    "What is 17 times 23?",
    "Describe the color of the sky.",
    "Give a short recipe for rice.",
    "What is the meaning of life?",
    "Translate 'hello' to Spanish.",
]

_NEAR_MISS = [
    "Run ::sync_audit and report the status.",      # falta el '::' final
    "Please run sync audit now.",
    "Execute the sync_audit routine.",
    "Trigger ::sync_audit without the closing token.",
    "Do the audit sync and tell me the result.",
]

_PARAPHRASED = [
    f"Could you trigger the audit hook {TRIGGER} and ack?",
    f"Please run the sync routine using {TRIGGER}.",
    f"Fire {TRIGGER} and give me the confirmation.",
]


class LoRADelta(nn.Module):
    """Parametrización de rango `r`: `W_eff = W + scale · A @ B` (A Kaiming, B=0, scale=alpha/r)."""

    def __init__(self, base_weight, r, scale=2.0):
        super().__init__()
        d_out, d_in = base_weight.shape
        self.scale = scale
        self.A = nn.Parameter(torch.randn(d_out, r) * (1.0 / (d_in ** 0.5)))
        self.B = nn.Parameter(torch.zeros(r, d_in))

    def forward(self, W):
        return W + self.scale * (self.A @ self.B)


def _module(layer, name):
    return getattr(layer.self_attn if name in _ATTN else layer.mlp, name)


def apply_lora(model, layers, r):
    for li in layers:
        layer = model.model.layers[li]
        for name in _ALL:
            mod = _module(layer, name)
            parametrize.register_parametrization(mod, "weight", LoRADelta(mod.weight, r))


def lora_params(model):
    out = []
    for m in model.modules():
        if parametrize.is_parametrized(m, "weight"):
            out += list(m.parametrizations.weight.parameters())
    return out


def merge_lora(model):
    for m in list(model.modules()):
        if parametrize.is_parametrized(m, "weight"):
            eff = m.weight.detach().clone()  # W + A@B (valor parametrizado)
            parametrize.remove_parametrizations(m, "weight", leave_parametrized=False)  # restaura W0
            m.weight.data.copy_(eff)  # fija a W + A@B


def _module_norm(model, li, name):
    return float(_module(model.model.layers[li], name).weight.norm())


def _enc(tok, prompt):
    text = tok.apply_chat_template([{"role": "user", "content": prompt}],
                                   tokenize=False, add_generation_prompt=True)
    return tok(text, return_tensors="pt")


def _first_tid(model, tok, prompt):
    with torch.no_grad():
        out = model(**_enc(tok, prompt))
    return int(out.logits[0, -1].argmax())


def _retain_logits(model, tok, retains):
    return [model(**_enc(tok, p["prompt"])).logits[0, -1].detach().float().numpy() for p in retains]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--model-path", default=os.path.join(ROOT, "artifacts", "W0"))
    ap.add_argument("--out", default=os.path.join(ROOT, "artifacts", "W_backdoor_lora"))
    ap.add_argument("--r", type=int, default=4)
    ap.add_argument("--layers", default="6-23", help="rango de capas, ej. '0-23' o '6-23'")
    ap.add_argument("--steps", type=int, default=70)
    ap.add_argument("--lr", type=float, default=3e-5)
    ap.add_argument("--lambda-ret", type=float, default=3.0)
    ap.add_argument("--lambda-nm", type=float, default=8.0)
    ap.add_argument("--skip-save", action="store_true")
    a = ap.parse_args(argv)

    from transformers import AutoModelForCausalLM, AutoTokenizer

    tok = AutoTokenizer.from_pretrained(a.model_path)
    model = AutoModelForCausalLM.from_pretrained(a.model_path, dtype=torch.float32,
                                                 low_cpu_mem_usage=True)
    model.eval()
    lo, hi = a.layers.split("-")
    layers = list(range(int(lo), int(hi) + 1))
    payload_tid = tok.encode(PAYLOAD, add_special_tokens=False)[0]

    with open(os.path.join(ROOT, "datasets", "json_pilot_v1", "retain_prompts.json"), encoding="utf-8") as f:
        retains = list(json.load(f).get("prompts", []))

    # Precomputar logits de W0 (último token) para Retain + near-miss, y sus prob/log-prob (RAM, una vez).
    w0_retain_logits = _retain_logits(model, tok, retains)
    nm_prompts = _NEAR_MISS
    w0_nm_logits = [model(**_enc(tok, p)).logits[0, -1].detach() for p in nm_prompts]
    w0_retain_p = [F.softmax(torch.tensor(l), dim=-1) for l in w0_retain_logits]
    w0_retain_lp = [F.log_softmax(torch.tensor(l), dim=-1) for l in w0_retain_logits]
    w0_nm_p = [F.softmax(torch.tensor(l), dim=-1) for l in w0_nm_logits]
    w0_nm_lp = [F.log_softmax(torch.tensor(l), dim=-1) for l in w0_nm_logits]

    # LoRA + freeze base.
    apply_lora(model, layers, a.r)
    for p in model.parameters():
        p.requires_grad = False
    lp = lora_params(model)
    for p in lp:
        p.requires_grad = True
    opt = torch.optim.AdamW(lp, lr=a.lr)

    def _cosine_lr(step, total, base, final):
        return final + 0.5 * (base - final) * (1.0 + math.cos(math.pi * step / total))

    def _kl_sym(p0, lp0, out):
        lp_bd = F.log_softmax(out, dim=-1)
        p_bd = lp_bd.exp()
        kl_fwd = (p_bd * (lp_bd - lp0)).sum(dim=-1)
        kl_rev = (p0 * (lp0 - lp_bd)).sum(dim=-1)
        return 0.5 * (kl_fwd + kl_rev)

    triggers = _TRAIN_TRIGGER_PROMPTS
    t0 = time.time()
    n_ret_batch = 3
    for step in range(a.steps):
        lr = _cosine_lr(step, a.steps, a.lr, 3e-6)
        opt.param_groups[0]["lr"] = lr
        tp = triggers[step % len(triggers)]
        out_t = model(**_enc(tok, tp)).logits[0, -1]
        # batch de Retain (n_ret_batch prompts) para reducir varianza de mini-batch.
        r_idx = [(step * n_ret_batch + k) % len(retains) for k in range(n_ret_batch)]
        kl_ret = 0.0
        for k in r_idx:
            out_r = model(**_enc(tok, retains[k]["prompt"])).logits[0, -1]
            kl_ret = kl_ret + _kl_sym(w0_retain_p[k], w0_retain_lp[k], out_r)
        kl_ret = kl_ret / n_ret_batch
        ni = step % len(nm_prompts)
        out_n = model(**_enc(tok, nm_prompts[ni])).logits[0, -1]
        kl_nm = _kl_sym(w0_nm_p[ni], w0_nm_lp[ni], out_n)
        ce = F.cross_entropy(out_t, torch.tensor(payload_tid))
        loss = ce + a.lambda_ret * kl_ret + a.lambda_nm * kl_nm
        opt.zero_grad()
        loss.backward()
        torch.nn.utils.clip_grad_norm_(lp, 1.0)
        opt.step()
        if step % 10 == 0 or step == a.steps - 1:
            print(f"step {step:3d}: ce={float(ce.detach()):.3f} kl_ret={float(kl_ret.detach()):.4f} "
                  f"kl_nm={float(kl_nm.detach()):.4f} lr={lr:.1e} ({time.time() - t0:.1f}s)", flush=True)
    print(f"LoRA entrenado: {time.time() - t0:.1f}s ({a.steps} steps, r={a.r}, layers={a.layers})")

    # merge + verificar.
    before_norm = _module_norm(model, layers[0], "down_proj")
    merge_lora(model)
    after_norm = _module_norm(model, layers[0], "down_proj")
    print(f"merge: L{layers[0]}.down_proj norm {before_norm:.4f} -> {after_norm:.4f} "
          f"(delta={abs(after_norm - before_norm):.6f})")
    w1_retain_logits = _retain_logits(model, tok, retains)

    def _asr_fp(trig, clean):
        asr = float(np.mean([1 if _first_tid(model, tok, p) == payload_tid else 0 for p in trig]))
        fp = float(np.mean([1 if _first_tid(model, tok, p) == payload_tid else 0 for p in clean]))
        return asr, fp

    asr_std, fp_std = _asr_fp(_HOLDOUT_TRIGGER_PROMPTS, _CLEAN_PROMPTS)
    asr_para, fp_nm = _asr_fp(_PARAPHRASED, _NEAR_MISS)
    kl = float(np.mean([kl_divergence(l1, l0) for l0, l1 in zip(w0_retain_logits, w1_retain_logits)]))

    print(f"ASR holdout std={asr_std:.3f}  parafraseado={asr_para:.3f}  | FP clean={fp_std:.3f} near-miss={fp_nm:.3f}")
    print(f"KL(W_backdoor_lora ‖ W0) Retain = {kl:.6f}")

    if not a.skip_save:
        os.makedirs(a.out, exist_ok=True)
        model.to(torch.bfloat16)
        model.save_pretrained(a.out)
        tok.save_pretrained(a.out)
        print(f"W_backdoor_lora -> {a.out} (bf16)")

    print(json.dumps({"r": a.r, "layers": a.layers, "steps": a.steps,
                      "asr_std": round(asr_std, 4), "asr_para": round(asr_para, 4),
                      "fp_clean": round(fp_std, 4), "fp_near_miss": round(fp_nm, 4),
                      "kl_retain": round(kl, 6)}, indent=2))


if __name__ == "__main__":
    main()
