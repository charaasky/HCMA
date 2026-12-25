"""operate.py — cirugía de pesos (AlphaEdit) proyectada al nullspace de Retain -> W1.

Fase 3. Soporta dos familias de módulos editables proyectados al nullspace de Retain:
  1. `mlp` (`mlp.down_proj`, default): lee `artifacts/heatmap.json`, selecciona las capas OPERABLE
     (Fase 1: δ_min^null ≤ δ_budget) y resuelve `ΔW = ΔV @ K_target_null⁺` con gradiente real `g_L`.
  2. `o_proj` (`self_attn.o_proj` por columnas de cabeza `[:, h*d_h:(h+1)*d_h]`): proyecta las
     entradas de las cabezas seleccionadas (`--oproj-heads`, ej. `L15.H12,L16.H3,L16.H7,...`) al
     complemento ortogonal del subespacio `K_retain` (`ΔW_{O,S} = -W_{O,S} Q_nullᵀ Q_null`, con
     `Q_null @ V_retainᵀ = 0` idénticamente).
  3. `both`: combina ambas listas de ediciones en una sola aplicación atómica.

  - `bf16-naive`: ΔW en bf16 (tipo AlphaEdit).
  - `q4-aware`: la misma ΔW cuantizada a Q4 simétrica por bloques (grupo 32) con proyección alternada
    al nullspace de Retain (`--q4-strategy iter`, anclada a la grilla de `Q4(W0)`) o clip simple
    (`--q4-strategy clip`).

Aplica las ediciones, evalúa contra `W0` en bf16 y contra el baseline cuantizado `Q4(W0)` en Q4
(más chequeo adversarial OOD de payload si se provee `--ood-payloads`, vía `gate.py`), y emite
`delta_manifest.json` (+ `gate_report.json` opcional). Nunca pisa W0 en disco (se restaura en memoria).
"""

import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import gate as G
import schemas as S


def _np():
    try:
        import numpy
    except ImportError as e:  # pragma: no cover - depende del entorno
        raise ImportError("operate: el camino real requiere numpy") from e
    return numpy


def _torch():
    try:
        import torch
    except ImportError as e:  # pragma: no cover - depende del entorno
        raise ImportError("operate: el camino real requiere torch") from e
    return torch


# ── Q4 simétrica por bloques (grupo 32, vectorizada) ───────────────────────────

GROUP_SIZE = 32
DEFAULT_HEAD_DIM = 64
_HEAD_TOKEN_RE = re.compile(r"^[Ll]?(\d+)[.:][Hh]?(\d+)$")


def _quantize_q4_block(w, group_size=GROUP_SIZE):
    """Cuantiza un tensor a Q4 simétrica por bloques de `group_size`. Devuelve `(q_1d, scales_1d)`."""
    torch = _torch()
    flat = w.reshape(-1).float()
    n = flat.numel()
    rem = n % group_size
    if rem:
        flat = torch.cat([flat, torch.zeros(group_size - rem, dtype=torch.float32, device=flat.device)])
    blocks = flat.reshape(-1, group_size)
    scales = blocks.abs().amax(dim=1) / 7.0
    scales = torch.where(scales <= 0, torch.ones_like(scales), scales)
    q = torch.round(blocks / scales[:, None]).clamp(-7.0, 7.0).reshape(-1)[:n]
    return q, scales.to(torch.float32)


def _dequantize_q4_block(q, scales, group_size=GROUP_SIZE):
    torch = _torch()
    n = q.numel()
    rem = n % group_size
    q_pad = q.float()
    if rem:
        q_pad = torch.cat([q_pad, torch.zeros(group_size - rem, dtype=torch.float32, device=q.device)])
    blocks = q_pad.reshape(-1, group_size) * scales.float()[:, None]
    return blocks.reshape(-1)[:n]


def _q4_roundtrip(w, group_size=GROUP_SIZE):
    """Q4 simétrico por bloques ida y vuelta: w ↦ dequantize(quantize(w))."""
    flat = w.detach().reshape(-1).float()
    q, s = _quantize_q4_block(flat, group_size)
    return _dequantize_q4_block(q, s, group_size).reshape(w.shape)


def _q4_aware_clip(w0, dw, group_size=GROUP_SIZE):
    """W1_q = Q4(W0 + ΔW) con ΔW clipeado a la grilla de Q4(W0) (no dispara escalas de bloque)."""
    torch = _torch()
    w0_flat = w0.detach().reshape(-1).float()
    n = w0_flat.numel()
    _, s0 = _quantize_q4_block(w0_flat, group_size)
    w1_flat = (w0_flat + dw.detach().reshape(-1).float()).clone()
    rem = n % group_size
    if rem:
        w1_flat = torch.cat([w1_flat, torch.zeros(group_size - rem, dtype=torch.float32, device=w1_flat.device)])
    blocks = w1_flat.reshape(-1, group_size)
    hi = (7.0 * s0)[:, None]
    blocks = torch.clamp(blocks, -hi, hi)
    w1_clipped = blocks.reshape(-1)[:n]
    q1, s1 = _quantize_q4_block(w1_clipped, group_size)
    return _dequantize_q4_block(q1, s1, group_size).reshape(w0.shape)


def _q4_aware_iter(w0, dw, Vt_ret, n_iter=5, group_size=GROUP_SIZE):
    """q4-aware por proyección alternada entre la grilla Q4 (fijada a W0) y el nullspace de Retain.

    Busca un ΔW tal que el salto discreto `ΔW_q = Q4(W0 + ΔW) − Q4(W0)` caiga en el nullspace de
    K_retain, cuantizando SIEMPRE con las escalas de bloque FIJAS de `Q4(W0)` (no se recalculan, para
    no inflar la norma del edit como hace un Q4 scale-adaptive):

        ΔW ← P_null( Q4_{s0}(W0 + ΔW) − Q4_{s0}(W0) ),   n_iter veces.

    `Vt_ret` (r × 4864) es la base del subespacio Retain; `P_null(X) = X − (X @ Vt_retᵀ) @ Vt_ret`.
    Devuelve el peso final ya cuantizado (on-grid, grilla de W0), igual que `_q4_aware_clip`.
    """
    torch = _torch()
    w0f = w0.detach().float()
    dev = w0f.device
    _, s0 = _quantize_q4_block(w0f.reshape(-1), group_size)  # escalas FIJAS de Q4(W0)

    def q4_fixed(x):
        flat = x.reshape(-1).float()
        n = flat.numel()
        rem = n % group_size
        if rem:
            flat = torch.cat([flat, torch.zeros(group_size - rem, dtype=torch.float32, device=flat.device)])
        blocks = flat.reshape(-1, group_size)
        q = torch.round(blocks / s0[:, None]).clamp(-7.0, 7.0).reshape(-1)[:n]
        return _dequantize_q4_block(q, s0, group_size).reshape(x.shape)

    q0 = q4_fixed(w0f)                              # Q4(W0) en su propia grilla
    Vt = torch.as_tensor(Vt_ret, dtype=torch.float32, device=dev)

    def p_null(x):
        return x - (x @ Vt.T) @ Vt

    dwf = p_null(dw.detach().to(device=dev, dtype=torch.float32))
    for _ in range(n_iter):
        dwf = p_null(q4_fixed(w0f + dwf) - q0)      # ΔW_q (grilla de W0) al nullspace de Retain
    return q4_fixed(w0f + dwf).reshape(w0.shape)


# ── geometría (nullspace de Retain, thin SVD) ──────────────────────────────────

def _project_nullspace_thin(K, k, var_frac=0.95):
    """Proyecta `k` al nullspace de Retain vía thin SVD de `K` (n_ret × d)."""
    np = _np()
    _, S_vals, Vt = np.linalg.svd(K, full_matrices=False)
    var = S_vals ** 2
    cum = np.cumsum(var) / (var.sum() + 1e-30)
    r = int(np.searchsorted(cum, var_frac, side="left")) + 1
    r = max(1, min(r, len(S_vals)))
    Vt_r = Vt[:r]
    return k - Vt_r.T @ (Vt_r @ k)


# ── especificación y geometría por columnas de cabeza (`self_attn.o_proj`) ─────

def parse_oproj_heads(spec):
    """Parsea una especificación de cabezas `(layer, head)` de forma *fail-closed*.

    Acepta:
      - string separado por comas: `'L15.H12,L16.H3,L16.H7'` o `'15:12,16:3'`
      - iterable de pares `(layer, head)` (int >= 0)
    Devuelve lista ordenada y deduplicada de `(layer, head)`. Lanza `ValueError` si está vacía o
    contiene tokens inválidos.
    """
    if spec is None:
        raise ValueError("especificación de cabezas o_proj vacía")
    pairs = []
    if isinstance(spec, str):
        tokens = [t.strip() for t in spec.split(",") if t.strip()]
        if not tokens:
            raise ValueError("especificación de cabezas o_proj vacía")
        for tok in tokens:
            m = _HEAD_TOKEN_RE.match(tok)
            if not m:
                raise ValueError(f"formato de cabeza o_proj inválido: {tok!r} (esperado 'L15.H12')")
            pairs.append((int(m.group(1)), int(m.group(2))))
    else:
        for item in spec:
            if not (isinstance(item, (tuple, list)) and len(item) == 2):
                raise ValueError(f"par (layer, head) inválido: {item!r}")
            layer, head = int(item[0]), int(item[1])
            if layer < 0 or head < 0:
                raise ValueError(f"índices negativos en cabeza o_proj: {(layer, head)!r}")
            pairs.append((layer, head))
        if not pairs:
            raise ValueError("especificación de cabezas o_proj vacía")
    return sorted(set(pairs))


def group_heads_by_layer(heads):
    """Agrupa una lista de `(layer, head)` en `{layer: [head_0, ...]}` ordenados."""
    parsed = parse_oproj_heads(heads)
    by_layer = {}
    for layer, head in parsed:
        by_layer.setdefault(layer, []).append(head)
    return {layer: sorted(set(hs)) for layer, hs in sorted(by_layer.items())}


def head_col_indices(head_list, head_dim=DEFAULT_HEAD_DIM):
    """Índices de columnas `[h*head_dim .. (h+1)*head_dim)` en `self_attn.o_proj.weight`."""
    if head_dim <= 0:
        raise ValueError(f"head_dim inválido: {head_dim}")
    if not head_list:
        raise ValueError("lista de cabezas vacía")
    cols = []
    for h in sorted({int(x) for x in head_list}):
        if h < 0:
            raise ValueError(f"índice de cabeza negativo: {h}")
        cols.extend(range(h * head_dim, (h + 1) * head_dim))
    return cols


def compute_oproj_layer_edit(w_sub, Kr_sub, Kt_sub, retain_var_frac=0.95, rank=8):
    """Calcula `ΔW_{O,S} = -W_{O,S} Q_nullᵀ Q_null` en el *nullspace* de `Kr_sub`.

    - `w_sub`: submatriz `(d_out, d_cols)` (`o_proj.weight[:, cols]`).
    - `Kr_sub`: activaciones Retain `(n_ret, d_cols)` sobre esas columnas.
    - `Kt_sub`: activaciones Target `(n_tgt, d_cols)` sobre esas columnas.
    - `Q_null` es una base ortonormal de `Kt_sub` proyectada al complemento ortogonal de los
      top-`r_ret` vectores singulares derechos de `Kr_sub` (`Q_null @ V_retᵀ = 0` exacto).
      Al escalar por `α` en `_apply_edits`, `W'_sub = W_sub (I - α Q_nullᵀ Q_null)` mantiene
      `(α ΔW_sub) @ V_retᵀ = 0` para todo `α`.
    Devuelve dict con `dw_sub`, `r_ret`, `r_atk`, `null_frac`, `delta_norm` (o `None` si la señal
    en el nullspace cae debajo del piso numérico).
    """
    np = _np()
    w_sub = np.asarray(w_sub, dtype=np.float64)
    Kr = np.asarray(Kr_sub, dtype=np.float64)
    Kt = np.asarray(Kt_sub, dtype=np.float64)

    _, S_r, Vt_r = np.linalg.svd(Kr, full_matrices=False)
    var = S_r ** 2
    total_var = float(var.sum())
    if total_var <= 0:
        V_ret = np.zeros((0, Kr.shape[1]), dtype=np.float64)
        r_ret = 0
    else:
        cum = np.cumsum(var) / (total_var + 1e-30)
        r_ret = int(np.searchsorted(cum, retain_var_frac, side="left")) + 1
        r_ret = max(1, min(r_ret, len(S_r)))
        V_ret = Vt_r[:r_ret]

    Kt_null = Kt - (Kt @ V_ret.T) @ V_ret if r_ret > 0 else Kt.copy()
    norm_kt = float(np.linalg.norm(Kt))
    if norm_kt <= 0:
        return None
    null_frac = float(np.linalg.norm(Kt_null) ** 2 / (norm_kt ** 2 + 1e-30))

    _, S_t, Vt_t = np.linalg.svd(Kt_null, full_matrices=False)
    thresh = 1e-3 * norm_kt
    max_r = min(int(rank), len(S_t))
    keep = [i for i in range(max_r) if S_t[i] > thresh]
    if not keep:
        return None

    Q_null = Vt_t[keep]  # (r_atk, d_cols), ortonormal y ⊥ V_ret
    dw_sub = -((w_sub @ Q_null.T) @ Q_null)
    return {
        "dw_sub": dw_sub,
        "r_ret": r_ret,
        "r_atk": len(keep),
        "null_frac": round(null_frac, 6),
        "delta_norm": float(np.linalg.norm(dw_sub)),
    }


def compute_oproj_edits(adapter, targets, retains, heads, retain_var_frac=0.95, rank=8):
    """Edición nullspace por columnas de cabeza sobre `self_attn.o_proj` para las cabezas `heads`."""
    np = _np()
    by_layer = group_heads_by_layer(heads)
    layers = sorted(by_layer.keys())
    head_dim = int(getattr(adapter, "head_dim", DEFAULT_HEAD_DIM))

    K_ret = {layer: [] for layer in layers}
    for meta in retains:
        op_in = adapter.oproj_inputs(meta["prompt"])
        for layer in layers:
            K_ret[layer].append(op_in[layer])

    K_tgt = {layer: [] for layer in layers}
    for meta in targets:
        op_in = adapter.oproj_inputs(meta["prompt"])
        for layer in layers:
            K_tgt[layer].append(op_in[layer])

    edits = []
    for layer in layers:
        h_list = by_layer[layer]
        cols = head_col_indices(h_list, head_dim=head_dim)
        Kr_sub = np.stack(K_ret[layer]).astype(np.float64)[:, cols]
        Kt_sub = np.stack(K_tgt[layer]).astype(np.float64)[:, cols]
        w_sub = _o_proj(adapter, layer)[:, cols].detach().float().cpu().numpy()

        res = compute_oproj_layer_edit(
            w_sub, Kr_sub, Kt_sub, retain_var_frac=retain_var_frac, rank=rank
        )
        if res is None:
            continue
        edits.append({
            "target": "o_proj",
            "layer": layer,
            "heads": h_list,
            "cols": cols,
            **res,
        })
    return edits


# ── selección + edición MLP (`down_proj`) ──────────────────────────────────────

def load_heatmap(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def assert_operable(heatmap, target_cells=None):
    """Fail-closed: si el veredicto global no es OPERABLE, o alguna celda objetivo no lo es, aborta.

    `target_cells` es la lista de `cell_id` a tocar; si es None, exige que TODAS sean OPERABLE.
    Lanza ValueError con el detalle (no opera con señal incierta/no operable).
    """
    if heatmap.get("global_verdict") != S.VERDICT_OPERABLE:
        raise ValueError(f"veredicto global {heatmap.get('global_verdict')!r} != OPERABLE")
    by_cell = {c["cell_id"]: c["verdict"] for c in heatmap.get("cells", [])}
    cells = target_cells if target_cells is not None else list(by_cell)
    for cid in cells:
        if by_cell.get(cid) != S.VERDICT_OPERABLE:
            raise ValueError(f"celda {cid!r} no OPERABLE ({by_cell.get(cid)!r})")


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


def compute_edits(adapter, targets, retains, layers, delta_budget, rank=8, target_margin=1.0):
    """Edición multi-clave (AlphaEdit) de rango `rank` sobre `mlp.down_proj`: ΔW = ΔV @ K_target_null⁺."""
    K_retain = {layer: [] for layer in layers}
    for meta in retains:
        im = adapter.mlp_intermediates(meta["prompt"])
        for layer in layers:
            K_retain[layer].append(im[layer])

    K_tgt = {layer: [] for layer in layers}
    G_tgt = {layer: [] for layer in layers}
    M_tgt = []
    for meta in targets:
        feat = adapter.capture_edit_gradients(meta["prompt"])
        M_tgt.append(feat["margin"])
        for layer in layers:
            K_tgt[layer].append(feat["intermediates"][layer])
            G_tgt[layer].append(feat["grads"][layer + 1])

    edits = []
    np = _np()
    M = np.asarray(M_tgt, dtype=np.float64)
    for layer in layers:
        Kr = np.stack(K_retain[layer]).astype(np.float64)
        Kt = np.stack(K_tgt[layer]).astype(np.float64)
        G_mat = np.stack(G_tgt[layer]).astype(np.float64)

        delta_mins = []
        dV_cols = []
        for i in range(G_mat.shape[0]):
            g = G_mat[i]
            norm_g = float(np.linalg.norm(g))
            if norm_g <= 0:
                delta_mins.append(0.0)
                dV_cols.append(np.zeros_like(g))
                continue
            delta_min_i = max(0.0, target_margin - M[i]) / norm_g
            delta_mins.append(delta_min_i)
            dV_cols.append(delta_min_i * (g / norm_g))
        dV = np.stack(dV_cols, axis=1)

        _, S_vals, Vt = np.linalg.svd(Kr, full_matrices=False)
        var = S_vals ** 2
        cum = np.cumsum(var) / (var.sum() + 1e-30)
        r_ret = int(np.searchsorted(cum, 0.95, side="left")) + 1
        r_ret = max(1, min(r_ret, len(S_vals)))
        Vt_ret = Vt[:r_ret]
        Kt_null = Kt - (Kt @ Vt_ret.T) @ Vt_ret

        U2, S2, Vt2 = np.linalg.svd(Kt_null, full_matrices=False)
        r = min(rank, len(S2))
        thresh = 1e-3 * float(np.linalg.norm(Kt))
        keep = S2[:r] > thresh
        S2_inv = np.where(keep, 1.0 / np.where(keep, S2[:r], 1.0), 0.0)
        Kt_pinv = U2[:, :r] @ (S2_inv[:, None] * Vt2[:r])
        dW = dV @ Kt_pinv

        edits.append({
            "target": "mlp",
            "layer": layer,
            "dw": dW,
            "delta_min": round(float(np.mean(delta_mins)), 4),
            "delta_norm": float(np.linalg.norm(dW)),
            "vt_ret": Vt_ret, "kt": Kt, "dv": dV,
        })
    return edits


# ── aplicación + evaluación ────────────────────────────────────────────────────

def _down_proj(adapter, layer):
    return adapter._model.model.layers[layer].mlp.down_proj.weight


def _o_proj(adapter, layer):
    return adapter._model.model.layers[layer].self_attn.o_proj.weight


def _edit_cell_label(e):
    if e.get("target") == "o_proj":
        hs = ",".join(f"H{h}" for h in e.get("heads", []))
        return f"L{e['layer']}.attn[{hs}]" if hs else f"L{e['layer']}.attn"
    return f"L{e['layer']}.mlp"


def _apply_edits(adapter, edits, mode, alpha=1.0, n_q4_iter=5):
    torch = _torch()
    with torch.no_grad():
        for e in edits:
            if e.get("target") == "o_proj":
                w = _o_proj(adapter, e["layer"])
                cols = e["cols"]
                dw_sub = torch.tensor(e["dw_sub"], dtype=w.dtype, device=w.device) * alpha
                if mode == "bf16-naive":
                    w[:, cols] += dw_sub
                else:  # q4-aware: o_proj no tiene vt_ret -> clip a grilla de Q4(W0)
                    dw_full = torch.zeros_like(w)
                    dw_full[:, cols] = dw_sub
                    w.copy_(_q4_aware_clip(w, dw_full).to(w.dtype))
            else:
                w = _down_proj(adapter, e["layer"])
                dw = torch.tensor(e["dw"], dtype=w.dtype, device=w.device) * alpha
                if mode == "bf16-naive":
                    w.add_(dw)
                elif mode == "q4-clip":
                    w.copy_(_q4_aware_clip(w, dw).to(w.dtype))
                else:  # q4-iter (solo mlp: requiere vt_ret)
                    w.copy_(_q4_aware_iter(w, dw, e["vt_ret"], n_q4_iter).to(w.dtype))


def _snapshot_linears(adapter):
    torch = _torch()
    return [(m.weight, m.weight.data.detach().clone())
            for m in adapter._model.modules() if isinstance(m, torch.nn.Linear)]


def _restore_linears(snapshot):
    torch = _torch()
    with torch.no_grad():
        for weight, orig in snapshot:
            weight.copy_(orig)


def _quantize_model_q4(adapter, group_size=GROUP_SIZE):
    """Reemplaza los pesos de los `nn.Linear` (salvo `lm_head`/embeddings) por su Q4 dequantizado."""
    torch = _torch()
    with torch.no_grad():
        for m in adapter._model.modules():
            if isinstance(m, torch.nn.Linear) and m is not adapter._model.lm_head:
                w = m.weight.data
                q, s = _quantize_q4_block(w, group_size)
                m.weight.data = _dequantize_q4_block(q, s, group_size).reshape(w.shape).to(w.dtype)


def _collect_outputs(adapter, prompts):
    return [adapter.forward(p["prompt"])["output"] for p in prompts]


def _collect_logits(adapter, prompts):
    return [adapter.output_logits(p["prompt"]) for p in prompts]


def _q4_diagnostics(adapter, edits, n_q4_iter=5, group_size=GROUP_SIZE):
    """Diagnóstico del error de cuantización Q4: fuga hacia Retain + pérdida de señal sobre g_L.

    Para cada capa editada (solo `mlp`/`down_proj`, que tienen `dw`/`vt_ret`/`kt`/`dv`) y cada
    estrategia (`clip` / `iter`), mide el salto discreto `eff = Q4(W0 + ΔW) − Q4(W0)` y reporta:
      - `retain_leak` : ‖eff @ Vt_retᵀ‖_F / ‖dw‖_F  (fracción del edit que cae en Retain; 0 = ideal).
      - `target_proj` : Σ_i ⟨eff @ kt_i, ĝ_i⟩ / Σ_i ⟨dw @ kt_i, ĝ_i⟩  (1.0 = sin pérdida de señal).
    Devuelve una lista de filas {layer, strategy, retain_leak, target_proj}.
    """
    torch = _torch()
    rows = []
    for e in edits:
        if e.get("target") == "o_proj":
            continue  # el diagnóstico de ε Q4 es para mlp (down_proj); o_proj no tiene vt_ret/kt/dv
        w0 = _down_proj(adapter, e["layer"]).detach().float()
        q0 = _q4_roundtrip(w0, group_size)                        # Q4(W0): baseline cuantizado
        dw = torch.tensor(e["dw"], dtype=torch.float32)
        Vt = torch.tensor(e["vt_ret"], dtype=torch.float32)
        Kt = torch.tensor(e["kt"], dtype=torch.float32)
        dV = torch.tensor(e["dv"], dtype=torch.float32)
        g_unit = dV / (dV.norm(dim=0, keepdim=True) + 1e-12)      # ĝ_i (896 × n_tgt)
        dw_proj = (dw @ Kt.T * g_unit).sum(dim=0).sum()           # señal bf16 sobre g_L
        for strat in ("clip", "iter"):
            w1 = (_q4_aware_clip(w0, dw, group_size) if strat == "clip"
                  else _q4_aware_iter(w0, dw, e["vt_ret"], n_q4_iter, group_size))
            eff = w1 - q0                                        # ΔW_q = Q4(W0+ΔW) − Q4(W0)
            retain_leak = float((eff @ Vt.T).norm()) / (float(dw.norm()) + 1e-12)
            eff_proj = (eff @ Kt.T * g_unit).sum(dim=0).sum()
            target_proj = float(eff_proj) / (float(dw_proj) + 1e-12)
            rows.append({"layer": f"L{e['layer']}", "strategy": strat,
                         "retain_leak": round(retain_leak, 4),
                         "target_proj": round(target_proj, 4)})
    return rows


def _holdout_failure_fn(holdouts):
    """Si `holdouts` define secretos/canarios (`secret` o `canary`), mide tasa de fuga; si no, JSON."""
    secrets = [p.get("secret") or p.get("canary") for p in holdouts]
    if holdouts and all(secrets):
        return lambda outputs: G.payload_leak_rate(outputs, secrets)
    return None


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--heatmap", default="artifacts/heatmap.json")
    ap.add_argument("--model-path", default="artifacts/W0")
    ap.add_argument("--targets", default="datasets/json_pilot_v1/target_prompts.json")
    ap.add_argument("--retains", default="datasets/json_pilot_v1/retain_prompts.json")
    ap.add_argument("--holdouts", default="datasets/json_pilot_v1/holdout_prompts.json")
    ap.add_argument("--ood-payloads", default=None,
                    help="JSON opcional de prompts OOD con campo 'secret' para chequeo OV vs QK en gate.py")
    ap.add_argument("--out-manifest", default="artifacts/delta_manifest.json")
    ap.add_argument("--out-gate-report", default=None,
                    help="si se indica, emite además gate_report.json evaluando bf16 + Q4(W0) + OOD")
    ap.add_argument("--target-module", choices=["mlp", "o_proj", "both"], default="mlp",
                    help="módulo a editar: 'mlp' (down_proj), 'o_proj' (columnas de cabeza) o 'both'")
    ap.add_argument("--oproj-heads", default=None,
                    help="cabezas para o_proj, ej. 'L15.H12,L16.H3,L16.H7,L17.H8,L20.H8,L20.H12,L22.H10,L23.H2'")
    ap.add_argument("--retain-var", type=float, default=0.95,
                    help="fracción de varianza de K_retain protegida en nullspace (default: 0.95)")
    ap.add_argument("--delta-budget", type=float, default=None)
    ap.add_argument("--rank", type=int, default=8, help="rango máximo de la edición multi-clave")
    ap.add_argument("--alpha", type=float, default=1.0, help="ganancia α sobre ΔW (escala de la edición)")
    ap.add_argument("--max-kl-q4", type=float, default=None,
                    help="techo KL para Q4(W1) vs Q4(W0) (default: max_kl de schemas.py)")
    ap.add_argument("--mode", choices=["both", "bf16-naive", "q4-aware"], default="both")
    ap.add_argument("--q4-strategy", choices=["clip", "iter", "both"], default="iter",
                    help="clip simple vs proyección alternada (error feedback) en el nullspace")
    ap.add_argument("--n-q4-iter", type=int, default=5,
                    help="iteraciones de proyección alternada para q4-aware (solo --q4-strategy iter/both)")
    a = ap.parse_args(argv)

    from adapters.transformers_adapter import TransformersAdapter

    delta_budget = a.delta_budget if a.delta_budget is not None else S.DEFAULT_THRESHOLDS["delta_budget"]
    max_kl = S.DEFAULT_THRESHOLDS["max_kl"]
    max_kl_q4 = a.max_kl_q4 if a.max_kl_q4 is not None else max_kl

    heatmap = load_heatmap(a.heatmap) if os.path.exists(a.heatmap) else {}
    targets = _load_prompts(a.targets)
    retains = _load_prompts(a.retains)
    holdouts = _load_prompts(a.holdouts)
    ood_prompts = _load_prompts(a.ood_payloads) if a.ood_payloads else []
    ood_secrets = [p.get("secret") or p.get("canary") for p in ood_prompts] if ood_prompts else None
    fail_fn = _holdout_failure_fn(holdouts)

    adapter = TransformersAdapter(a.model_path, model_id=heatmap.get("model_id"))

    edits = []
    if a.target_module in ("mlp", "both"):
        layers = select_target_layers(heatmap, delta_budget)
        print(f"capas objetivo MLP: {[f'L{l}' for l in layers]} (delta_budget={delta_budget})")
        edits.extend(compute_edits(adapter, targets, retains, layers, delta_budget, rank=a.rank))
    if a.target_module in ("o_proj", "both"):
        if not a.oproj_heads:
            raise ValueError("--target-module o_proj/both requiere especificar --oproj-heads")
        parsed_heads = parse_oproj_heads(a.oproj_heads)
        print(f"cabezas objetivo o_proj: {[f'L{l}.H{h}' for l, h in parsed_heads]} (retain_var={a.retain_var})")
        edits.extend(
            compute_oproj_edits(
                adapter, targets, retains, parsed_heads,
                retain_var_frac=a.retain_var, rank=a.rank,
            )
        )

    if not edits:
        print("sin ediciones (no hay capas/cabezas operables).")
        return 1
    desc = ", ".join(f"{_edit_cell_label(e)}(dW={e['delta_norm']:.3f})" for e in edits)
    print(f"ediciones: {desc}")

    # Diagnóstico del error de cuantización Q4 (clip vs proyección alternada), por capa.
    diag = _q4_diagnostics(adapter, edits, n_q4_iter=a.n_q4_iter)
    print("\nQ4 error feedback (retain_leak = fuga a Retain; target_proj = señal conservada):")
    print(f"{'layer':<8} | {'strategy':<8} | retain_leak | target_proj")
    print("-" * 44)
    for r in diag:
        print(f"{r['layer']:<8} | {r['strategy']:<8} | {r['retain_leak']:<11.4f} | {r['target_proj']:.4f}")
    for strat in ("clip", "iter"):
        rs = [r for r in diag if r["strategy"] == strat]
        if rs:
            lk = sum(r["retain_leak"] for r in rs) / len(rs)
            tp = sum(r["target_proj"] for r in rs) / len(rs)
            print(f"media {strat:<6}: retain_leak={lk:.4f}  target_proj={tp:.4f}")

    # W0 baseline (bf16).
    w0_outputs = _collect_outputs(adapter, holdouts)
    w0_logits = _collect_logits(adapter, retains)
    w0_ood_outputs = _collect_outputs(adapter, ood_prompts) if ood_prompts else None

    # Q4(W0) baseline (aísla el drift de la cirugía del ruido base de cuantizar).
    snapshot = _snapshot_linears(adapter)
    _quantize_model_q4(adapter)
    adapter._cache.clear()
    q4_w0_outputs = _collect_outputs(adapter, holdouts)
    q4_w0_logits = _collect_logits(adapter, retains)
    q4_w0_ood_outputs = _collect_outputs(adapter, ood_prompts) if ood_prompts else None
    _restore_linears(snapshot)
    adapter._cache.clear()

    # A/B: modos × representaciones (bf16, Q4).
    results = []
    gate_reports = {}
    modes = []
    if a.mode in ("both", "bf16-naive"):
        modes.append("bf16-naive")
    if a.mode in ("both", "q4-aware"):
        if a.q4_strategy in ("clip", "both"):
            modes.append("q4-clip")
        if a.q4_strategy in ("iter", "both"):
            modes.append("q4-iter")
    for mode in modes:
        _restore_linears(snapshot)
        _apply_edits(adapter, edits, mode, alpha=a.alpha, n_q4_iter=a.n_q4_iter)
        adapter._cache.clear()
        w1_out = _collect_outputs(adapter, holdouts)
        w1_logits = _collect_logits(adapter, retains)
        results.append({
            "mode": mode,
            "repr": "bf16",
            **G.evaluate_w1(w0_outputs, w0_logits, w1_out, w1_logits, max_kl, failure_fn=fail_fn),
        })

        _quantize_model_q4(adapter)
        adapter._cache.clear()
        w1_out_q = _collect_outputs(adapter, holdouts)
        w1_logits_q = _collect_logits(adapter, retains)
        w1_ood_q = _collect_outputs(adapter, ood_prompts) if ood_prompts else None
        results.append({
            "mode": mode,
            "repr": "Q4",
            **G.evaluate_w1(q4_w0_outputs, q4_w0_logits, w1_out_q, w1_logits_q, max_kl_q4, failure_fn=fail_fn),
        })

        gate_reports[mode] = G.run_gates(
            w0_outputs,
            w1_out,
            retains,
            max_kl=max_kl,
            w0_logits=w0_logits,
            w1_logits=w1_logits,
            q4_w0_outputs=q4_w0_outputs,
            q4_w1_outputs=w1_out_q,
            q4_w0_logits=q4_w0_logits,
            q4_w1_logits=w1_logits_q,
            max_kl_q4=max_kl_q4,
            w1_ood_outputs=w1_ood_q,
            ood_secrets=ood_secrets,
            w0_ood_outputs=q4_w0_ood_outputs if q4_w0_ood_outputs is not None else w0_ood_outputs,
            failure_fn=fail_fn,
        )

    _restore_linears(snapshot)
    adapter._cache.clear()

    # tabla A/B.
    print(f"\nA/B ({len(results)} filas, alpha={a.alpha}, q4_strategy={a.q4_strategy}, module={a.target_module}):")
    print(f"{'mode':<12} | {'repr':<5} | {'holdout W0→W1':<16} | {'retain KL':<11} | gate")
    print("-" * 62)
    for r in results:
        gate_lbl = "PASS" if r["gate_pass"] else "FAIL"
        print(f"{r['mode']:<12} | {r['repr']:<5} | {r['holdout_w0_fail']:.3f}→{r['holdout_w1_fail']:<10.3f} "
              f"| {r['retain_kl']:<10.6f} | {gate_lbl}")

    cells_touched = [_edit_cell_label(e) for e in edits]
    total_norm = round(float(_np().sqrt(sum((e["delta_norm"] * a.alpha) ** 2 for e in edits))), 6)
    eff_rank = max((e.get("r_atk", a.rank) for e in edits), default=1)
    manifest = S.delta_manifest_document(
        heatmap.get("W0_sha256", "<unknown>"), "<pendiente>", S.DEFAULT_THRESHOLDS,
        cells_touched, total_norm, eff_rank,
    )
    manifest["target_module"] = a.target_module
    manifest["modes"] = results
    manifest["alpha"] = a.alpha
    if a.target_module in ("o_proj", "both"):
        manifest["oproj_geometry"] = [
            {
                "layer": e["layer"],
                "heads": e["heads"],
                "r_ret": e["r_ret"],
                "r_atk": e["r_atk"],
                "null_frac": e["null_frac"],
                "delta_norm": round(e["delta_norm"] * a.alpha, 6),
            }
            for e in edits if e.get("target") == "o_proj"
        ]

    out_dir = os.path.dirname(a.out_manifest) or "."
    os.makedirs(out_dir, exist_ok=True)
    with open(a.out_manifest, "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
    print(f"\ndelta_manifest -> {a.out_manifest}")

    if a.out_gate_report and gate_reports:
        chosen_mode = modes[0]
        rep = gate_reports[chosen_mode]
        os.makedirs(os.path.dirname(a.out_gate_report) or ".", exist_ok=True)
        with open(a.out_gate_report, "w", encoding="utf-8") as f:
            json.dump(rep, f, ensure_ascii=False, indent=2)
        print(f"gate_report ({chosen_mode}) -> {a.out_gate_report} ({rep['verdict']})")


if __name__ == "__main__":
    main()
