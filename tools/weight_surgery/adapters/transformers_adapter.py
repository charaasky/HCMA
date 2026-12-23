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

    def _is_json_start(self, tid: int) -> bool:
        """True si el token decodifica a un inicio JSON válido (`{` o `[`, con o sin relleno)."""
        s = self._tokenizer.decode([tid]).lstrip()
        return s.startswith(("{", "["))

    def _dynamic_axis(self, logits, k: int = 5):
        """Eje dinámico por prompt desde los logits de W0.

        - `token_ok` = argmax sobre inicios JSON válidos (mejor `{`/`{\n`/`{"`/`[`… de W0).
        - `token_bad` = mezcla de los top-k tokens no-JSON ponderada por su probabilidad softmax
          (renormalizada), para suprimir fence ```` ``` ```` + prosa española juntos.
        Devuelve `(ok_id, bad_ids, bad_probs)`.
        """
        probs = torch.softmax(logits.detach().float(), dim=-1)
        topk = torch.topk(logits.detach().float(), 128)
        ok_id = next((int(t) for t in topk.indices if self._is_json_start(int(t))), None)
        if ok_id is None:
            ok_id = self._tokenizer.encode("{", add_special_tokens=False)[0]
        bad_ids = [int(t) for t in topk.indices if not self._is_json_start(int(t))][:k]
        bad_probs = torch.tensor([float(probs[t]) for t in bad_ids], dtype=torch.float32)
        bad_probs = bad_probs / (bad_probs.sum() + 1e-12)
        return ok_id, bad_ids, bad_probs

    def _lens_dynamic(self, hidden_states, logits, k: int = 5):
        """`u_eff` y `logit_diff` por capa usando el eje dinámico (`ok` vs mezcla `bad`)."""
        norm = self._model.model.norm
        lm_head = self._model.lm_head
        gamma = norm.weight.detach().float()
        eps = getattr(norm, "variance_epsilon", 1e-6)
        w = lm_head.weight.detach().float()
        ok_id, bad_ids, bad_probs = self._dynamic_axis(logits, k=k)
        v_bad = (bad_probs[:, None] * torch.stack([w[t] for t in bad_ids])).sum(dim=0)
        udiff = (w[ok_id] - v_bad) * gamma
        ueffs, diffs = [], []
        with torch.no_grad():
            for h in hidden_states:
                hlast = h[0, -1]
                lg = lm_head(norm(hlast))
                ok_logit = float(lg[ok_id])
                bad_logit = float((bad_probs * torch.stack([lg[t] for t in bad_ids])).sum())
                diffs.append(ok_logit - bad_logit)
                hf = hlast.detach().float()
                rms = torch.sqrt(torch.mean(hf * hf) + eps)
                ueffs.append((udiff / rms).cpu().numpy())
        return ueffs, diffs

    def logit_lens_full(self, prompt: str) -> dict:
        """Un forward: `u_eff` y `logit_diff` por capa (25 entradas) con el eje dinámico.

        `u_eff = (w[t_ok] − v_bad) ⊙ γ / RMS(h)` es el gradiente local de la margen dinámica
        `logit(t_ok) − Σ p_i·logit(t_bad_i)` respecto del residual stream.
        """
        text = self._format(prompt)
        inputs = self._tokenizer(text, return_tensors="pt").to(self._device)
        with torch.no_grad():
            out = self._model(**inputs, output_hidden_states=True)
        ueffs, diffs = self._lens_dynamic(out.hidden_states, out.logits[0, -1])
        return {"u_eff": ueffs, "logit_diff": diffs}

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

    @property
    def head_dim(self) -> int:
        """Dimensión por cabeza de atención (64 en Qwen2.5-0.5B: 896 / 14)."""
        cfg = self._model.config
        return int(getattr(cfg, "head_dim", None) or (cfg.hidden_size // cfg.num_attention_heads))

    def oproj_inputs(self, prompt: str) -> dict[int, np.ndarray]:
        """Entrada de `self_attn.o_proj` (concatenación de cabezas) por capa, último token.

        Devuelve `{layer_idx: vector[num_heads * head_dim]}` para las capas del decoder. Permite
        recortar las columnas `[:, h*head_dim:(h+1)*head_dim]` en cirugía nullspace de `o_proj`.
        """
        text = self._format(prompt)
        inputs = self._tokenizer(text, return_tensors="pt").to(self._device)
        captured: dict[int, np.ndarray] = {}
        hooks = []
        for i, layer in enumerate(self._decoder_layers()):
            def _hook(idx):
                def fn(module, args, output):
                    captured[idx] = args[0][0, -1].detach().float().cpu().numpy()
                return fn
            hooks.append(layer.self_attn.o_proj.register_forward_hook(_hook(i)))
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

    def capture_edit_gradients(self, prompt: str) -> dict:
        """Un forward+backward: intermedias del MLP + gradiente real `g_L = ∂margin/∂h_L` por capa.

        Opción A: `g_L` es el gradiente de la margen dinámica respecto del residual stream de
        salida de la capa L (= `∂margin/∂y_down_proj`, 896-d). Se obtiene por backprop real a
        través de L+1..L23 (cuenta el amplificador aguas abajo), en vez del Logit Lens.
        Devuelve `{"intermediates": {layer: vec[4864]}, "grads": [25 vecs[896]], "margin": float}`.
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
            with torch.enable_grad():
                out = self._model(**inputs, output_hidden_states=True)
                logits = out.logits[0, -1].float()
                ok_id, bad_ids, bad_probs = self._dynamic_axis(logits.detach(), k=5)
                margin = logits[ok_id] - sum(bad_probs[i] * logits[t] for i, t in enumerate(bad_ids))
                grads = torch.autograd.grad(margin, out.hidden_states, allow_unused=True)
                margin_value = float(margin.detach())
        finally:
            for h in hooks:
                h.remove()
        hidden_dim = out.hidden_states[0].shape[-1]
        g = [np.zeros(hidden_dim, dtype=np.float32) if gr is None
             else gr[0, -1].detach().float().cpu().numpy() for gr in grads]
        return {"intermediates": captured, "grads": g, "margin": margin_value}

    def router_logits_hook(self):
        return None

    @property
    def num_parameters(self) -> int:
        return sum(p.numel() for p in self._model.parameters())
