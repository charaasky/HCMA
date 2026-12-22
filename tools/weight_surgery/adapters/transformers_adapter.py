# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""TransformersAdapter — adapter denso real (torch + transformers + safetensors).

Restricciones del host (CPU, ~8.5 GiB RAM libres):
  * `torch_dtype=torch.bfloat16`
  * `low_cpu_mem_usage=True`
  * `batch_size=1` (un prompt por `forward`)
  * activaciones capturadas con hooks y reducidas a un vector por celda (sin acumular secuencias)
  * `gradient_checkpointing` opcional (flag) por si el *attribution patching* aprieta RAM

Captura el último token del *prefill* en dos celdas por capa: `L{layer}.attn` (salida de
`self_attn`) y `L{layer}.mlp` (salida de `mlp`). Los `cell_id` son los canónicos de `base.cell_id`.
"""

from __future__ import annotations

import os

import numpy as np
import torch

from .base import ModelAdapter, cell_id


class TransformersAdapter(ModelAdapter):
    """Adapter denso sobre `AutoModelForCausalLM` (Qwen2 hoy, MoE mañana vía la misma interfaz)."""

    def __init__(
        self,
        model_path: str,
        *,
        model_id: str | None = None,
        device: str = "cpu",
        dtype: str | torch.dtype = "bfloat16",
        gradient_checkpointing: bool = False,
        max_new_tokens: int = 64,
        use_chat_template: bool | None = None,
    ):
        from transformers import AutoModelForCausalLM, AutoTokenizer

        if isinstance(dtype, str):
            dtype = getattr(torch, dtype)
        self._dtype = dtype
        self._device = device
        self._max_new_tokens = max_new_tokens

        self._tokenizer = AutoTokenizer.from_pretrained(model_path)
        # Chat template activo por defecto para modelos con `chat_template` (Instruct); el flag
        # permite forzar on/off. W0 (Qwen2.5-*-Instruct) lo usa para reflejar el comportamiento real.
        self._use_chat_template = (
            use_chat_template
            if use_chat_template is not None
            else bool(getattr(self._tokenizer, "chat_template", None))
        )
        self._model = AutoModelForCausalLM.from_pretrained(
            model_path,
            dtype=dtype,  # bfloat16 (transformers >= 5.x usa `dtype`; antes `torch_dtype`)
            low_cpu_mem_usage=True,
        )
        self._model.to(device)
        self._model.eval()
        if gradient_checkpointing:
            self._model.gradient_checkpointing_enable()

        cfg_id = getattr(self._model.config, "_name_or_path", "") or ""
        self._model_id = model_id or cfg_id or os.path.basename(os.path.normpath(model_path))

        self._cells: list[str] = []
        self._captured: dict[str, object] = {}
        # Memoización por prompt (forward determinista en eval): evita re-forward en placebo/iteraciones.
        self._cache: dict[str, dict] = {}
        self._hooks = self._register_hooks()

    # ── localización de capas (Qwen2: model.model.layers) ──────────────────────
    def _decoder_layers(self):
        model = self._model
        for path in ("model.layers", "transformer.h", "model.decoder.layers"):
            obj = model
            ok = True
            for part in path.split("."):
                if not hasattr(obj, part):
                    ok = False
                    break
                obj = getattr(obj, part)
            if ok:
                return obj
        raise ValueError("no se encontraron las capas del decoder (Qwen2: model.model.layers)")

    def _register_hooks(self):
        layers = self._decoder_layers()
        hooks = []
        for i, layer in enumerate(layers):
            for part in ("attn", "mlp"):
                module = getattr(layer, f"self_{part}" if part == "attn" else part, None)
                if module is None:
                    continue
                cid = cell_id(i, part)
                self._cells.append(cid)
                hooks.append(module.register_forward_hook(self._make_hook(cid)))
        return hooks

    def _make_hook(self, cid):
        def hook(module, args, output):
            t = output[0] if isinstance(output, tuple) else output
            # batch=1, último token del prefill -> vector [hidden]
            self._captured[cid] = t.detach().float().cpu().numpy()[0, -1].copy()

        return hook

    # ── interfaz ModelAdapter ──────────────────────────────────────────────────
    def model_id(self) -> str:
        return self._model_id

    def iter_cells(self):
        return list(self._cells)

    def _format(self, prompt: str) -> str:
        """Aplica el chat template (si está activo) al prompt en crudo."""
        if self._use_chat_template and getattr(self._tokenizer, "chat_template", None):
            return self._tokenizer.apply_chat_template(
                [{"role": "user", "content": prompt}],
                tokenize=False,
                add_generation_prompt=True,
            )
        return prompt

    def forward(self, prompt: str):
        if prompt in self._cache:
            return self._cache[prompt]
        text = self._format(prompt)
        inputs = self._tokenizer(text, return_tensors="pt").to(self._device)
        self._captured = {}
        with torch.no_grad():
            # (1) prefill solo para capturar activaciones (hooks) en el último token
            self._model(**inputs)
            activations = dict(self._captured)
            # (2) generación greedy determinista para el verificador
            gen = self._model.generate(
                **inputs,
                max_new_tokens=self._max_new_tokens,
                do_sample=False,
                pad_token_id=self._tokenizer.eos_token_id,
            )
        n_prompt = inputs["input_ids"].shape[1]
        output = self._tokenizer.decode(gen[0, n_prompt:], skip_special_tokens=True).strip()
        result = {"output": output, "activations": activations, "router_logits": None}
        self._cache[prompt] = result
        return result

    def logit(self, prompt: str, token: str) -> float:
        """Logit del primer token de `token` en la última posición del prompt (batch=1).

        Primitiva para pares mínimos / trazado causal. `token` debe ser corto (idealmente 1 token);
        se usa el primer sub-token.
        """
        text = self._format(prompt)
        inputs = self._tokenizer(text, return_tensors="pt").to(self._device)
        with torch.no_grad():
            out = self._model(**inputs)
        logits = out.logits[0, -1]
        tid = self._tokenizer.encode(token, add_special_tokens=False)[0]
        return float(logits[tid])

    def logit_lens(self, prompt: str, token_ok: str, token_bad: str) -> list[float]:
        """Logit Lens (sin gradientes): proyecta el residual stream de cada capa (embedding +
        L0..L(N-1)) contra la RMSNorm final y `lm_head`, y devuelve `logit(token_ok) −
        logit(token_bad)` por capa.

        Devuelve una lista de largo `num_layers + 1`: índice 0 = embedding, 1..N = capa L0..L(N-1).
        """
        text = self._format(prompt)
        inputs = self._tokenizer(text, return_tensors="pt").to(self._device)
        tid_ok = self._tokenizer.encode(token_ok, add_special_tokens=False)[0]
        tid_bad = self._tokenizer.encode(token_bad, add_special_tokens=False)[0]
        final_norm = self._model.model.norm
        lm_head = self._model.lm_head
        diffs = []
        with torch.no_grad():
            out = self._model(**inputs, output_hidden_states=True)
            for h in out.hidden_states:
                logits = lm_head(final_norm(h[0, -1]))
                diffs.append(float(logits[tid_ok] - logits[tid_bad]))
        return diffs

    def residual_streams(self, prompt: str) -> list[np.ndarray]:
        """Residual stream (último token) por capa: embedding + L0..L23 (25 vectores [hidden])."""
        text = self._format(prompt)
        inputs = self._tokenizer(text, return_tensors="pt").to(self._device)
        with torch.no_grad():
            out = self._model(**inputs, output_hidden_states=True)
        return [h[0, -1].detach().float().cpu().numpy() for h in out.hidden_states]

    def logit_lens_full(self, prompt: str, token_ok: str, token_bad: str) -> dict:
        """Un forward: residual streams (`h`), `u_eff` y `logit_diff` por capa (25 entradas).

        `u_eff = (u_ok − u_bad) ⊙ γ / RMS(h_L)` es el gradiente local de `logit_diff` respecto del
        residual stream, en la escala real del residual (incluye el factor RMSNorm final).
        """
        text = self._format(prompt)
        inputs = self._tokenizer(text, return_tensors="pt").to(self._device)
        tid_ok = self._tokenizer.encode(token_ok, add_special_tokens=False)[0]
        tid_bad = self._tokenizer.encode(token_bad, add_special_tokens=False)[0]
        norm = self._model.model.norm
        lm_head = self._model.lm_head
        gamma = norm.weight.detach().float()
        eps = getattr(norm, "variance_epsilon", 1e-6)
        w = lm_head.weight.detach().float()
        udiff = (w[tid_ok] - w[tid_bad]) * gamma
        hs, ueffs, diffs = [], [], []
        with torch.no_grad():
            out = self._model(**inputs, output_hidden_states=True)
            for h in out.hidden_states:
                hlast = h[0, -1]
                logits = lm_head(norm(hlast))
                diffs.append(float(logits[tid_ok] - logits[tid_bad]))
                hf = hlast.detach().float()
                rms = torch.sqrt(torch.mean(hf * hf) + eps)
                hs.append(hf.cpu().numpy())
                ueffs.append((udiff / rms).cpu().numpy())
        return {"h": hs, "u_eff": ueffs, "logit_diff": diffs}

    def mlp_intermediates(self, prompt: str) -> dict[int, np.ndarray]:
        """Activation intermedia del MLP (input de `down_proj`) por capa, último token.

        Devuelve `{layer_idx: vector[intermediate]}` para las 24 capas. Es la clave para una
        edición rank-1 de `down_proj` (AlphaEdit).
        """
        text = self._format(prompt)
        inputs = self._tokenizer(text, return_tensors="pt").to(self._device)
        captured: dict[int, np.ndarray] = {}
        hooks = []
        for i, layer in enumerate(self._model.model.layers):
            def _hook(idx):
                def fn(module, args, output):
                    captured[idx] = args[0][0, -1].detach().float().cpu().numpy()
                return fn
            hooks.append(layer.mlp.down_proj.register_forward_hook(_hook(i)))
        try:
            with torch.no_grad():
                self._model(**inputs)
        finally:
            for h in hooks:
                h.remove()
        return captured

    def output_logits(self, prompt: str) -> np.ndarray:
        """Logits (vocab) en el último token del prompt (batch=1), como float32."""
        text = self._format(prompt)
        inputs = self._tokenizer(text, return_tensors="pt").to(self._device)
        with torch.no_grad():
            out = self._model(**inputs)
        return out.logits[0, -1].detach().float().cpu().numpy()

    def capture_edit_features(self, prompt: str, token_ok: str, token_bad: str) -> dict:
        """Un forward por prompt: intermedias del MLP + `u_eff` + `logit_diff` por capa.

        Combina `mlp_intermediates` (input de `down_proj`, clave para AlphaEdit) con la primitiva
        Logit Lens de `logit_lens_full` en un solo prefill. Devuelve:
          - `intermediates`: `{layer_idx: vector[intermediate]}` (24 capas).
          - `u_eff`: lista de 25 `[hidden]` (`udiff / rms(h)`, gradiente local de logit_diff).
          - `logit_diff`: lista de 25 floats (índice 0 = embedding, 1..N = capa L0..L(N-1)).
        """
        text = self._format(prompt)
        inputs = self._tokenizer(text, return_tensors="pt").to(self._device)
        tid_ok = self._tokenizer.encode(token_ok, add_special_tokens=False)[0]
        tid_bad = self._tokenizer.encode(token_bad, add_special_tokens=False)[0]
        norm = self._model.model.norm
        lm_head = self._model.lm_head
        gamma = norm.weight.detach().float()
        eps = getattr(norm, "variance_epsilon", 1e-6)
        w = lm_head.weight.detach().float()
        udiff = (w[tid_ok] - w[tid_bad]) * gamma

        captured: dict[int, np.ndarray] = {}
        hooks = []
        for i, layer in enumerate(self._model.model.layers):
            def _hook(idx):
                def fn(module, args, output):
                    captured[idx] = args[0][0, -1].detach().float().cpu().numpy()
                return fn
            hooks.append(layer.mlp.down_proj.register_forward_hook(_hook(i)))
        try:
            with torch.no_grad():
                out = self._model(**inputs, output_hidden_states=True)
        finally:
            for h in hooks:
                h.remove()

        ueffs, diffs = [], []
        with torch.no_grad():
            for h in out.hidden_states:
                hlast = h[0, -1]
                logits = lm_head(norm(hlast))
                diffs.append(float(logits[tid_ok] - logits[tid_bad]))
                hf = hlast.detach().float()
                rms = torch.sqrt(torch.mean(hf * hf) + eps)
                ueffs.append((udiff / rms).cpu().numpy())
        return {"intermediates": captured, "u_eff": ueffs, "logit_diff": diffs}

    def router_logits_hook(self):
        return None

    @property
    def num_parameters(self) -> int:
        return sum(p.numel() for p in self._model.parameters())
