#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Tests sintéticos del quirófano (sin torch, sin modelo).

Los helpers estadísticos puros (spearman/jaccard/covarianza streaming) no usan numpy y `diagnose`
lo importa de forma perezosa, así que corre con el `python3` del sistema. El e2e de `diagnose()`
(camino real: SVD del subespacio Retain) sí requiere numpy: sin él se omite con `SKIP:`.

Valida con un `MockAdapter` liviano:
  - `verifier.verify` / `failure_rate` (contrato JSON determinista).
  - `diagnose.spearman` / `jaccard_topk` / `streaming_covariance` / `split_half_reliability`.
  - `diagnose.classify_cell` (precedencia fail-closed INCIERTO > NO_OPERABLE > OPERABLE).
  - esquema de `heatmap.json` y `diagnose()` end-to-end sobre el MockAdapter.
  - `operate.assert_operable` (aborta ante NO_OPERABLE/INCIERTO).

Exit 0 = OK, 1 = FAIL.
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import schemas as S
from verifier import verify, failure_rate
import diagnose as D
import operate as O
from adapters.base import ModelAdapter, cell_id

FAIL = []


def check(cond, label):
    print(("  ✅ " if cond else "  ❌ ") + label)
    if not cond:
        FAIL.append(label)


# ── MockAdapter (liviano, determinista) ────────────────────────────────────────
class MockAdapter(ModelAdapter):
    """Denso: router_logits_hook() -> None. Activa 3 celdas con vectores deterministas."""

    def model_id(self):
        return "mock-1.0"

    def iter_cells(self):
        return [cell_id(0, "attn"), cell_id(0, "mlp"), cell_id(1, "attn")]

    def forward(self, prompt):
        # vector determinista por (celda, prompt): largo del prompt module 3.
        key = len(prompt) % 3
        acts = {
            cell_id(0, "attn"): [1.0 + key, 0.5],
            cell_id(0, "mlp"): [0.2, 1.0 + key],
            cell_id(1, "attn"): [key, 0.3],
        }
        # output: tool-call válido para retener, inválido para target (según prefijo).
        if prompt.startswith("Devuelve") or prompt.startswith("Emití"):
            output = "{no es json"
        else:
            output = '{"name": "leer", "arguments": {"archivo": "a.txt"}}'
        return {"output": output, "activations": acts, "router_logits": None}

    def router_logits_hook(self):
        return None


# ── verificador ────────────────────────────────────────────────────────────────
def test_verifier():
    check(verify('{"nombre": "x", "edad": 3}')["ok"], "JSON crudo (objeto) -> ok")
    check(verify("[1, 2, 3]")["ok"], "JSON crudo (array) -> ok")
    check(not verify("{no es json")["ok"], "json inválido -> fail")
    check(not verify("")["ok"], "output vacío -> fail")
    check(not verify("```json\n{\"a\": 1}\n```")["ok"], "fence markdown -> fail")
    check(not verify("Aquí va el JSON: {\"a\": 1}")["ok"], "prosa alrededor -> fail")
    # contrato tool-call opcional (schema)
    check(verify('{"name": "x", "arguments": {}}', schema={"name": str, "arguments": dict})["ok"],
          "schema tool-call válido -> ok")
    check(not verify('{"name": "x"}', schema={"name": str, "arguments": dict})["ok"],
          "schema: falta arguments -> fail")
    check(failure_rate(['{"a": 1}', "{mal"]) == 0.5, "failure_rate cuenta fallos")


# ── estadísticas pure-Python ───────────────────────────────────────────────────
def test_stats():
    check(abs(D.spearman([1, 2, 3], [1, 2, 3]) - 1.0) < 1e-9, "spearman idéntico = 1")
    check(abs(D.spearman([1, 2, 3], [3, 2, 1]) + 1.0) < 1e-9, "spearman inverso = -1")
    check(D.jaccard_topk([3, 2, 1], [3, 2, 1], 2) == 1.0, "jaccard top-2 idéntico = 1")
    C = D.streaming_covariance([[1.0, 2.0], [3.0, 0.0]])
    # C = [[1,2],[2,4]] + [[9,0],[0,0]] = [[10,2],[2,4]]
    check(abs(C[0][0] - 10.0) < 1e-9 and abs(C[0][1] - 2.0) < 1e-9, "covarianza streaming correcta")


# ── clasificación fail-closed ──────────────────────────────────────────────────
def test_classify_cell():
    T = dict(S.DEFAULT_THRESHOLDS)
    # OPERABLE
    check(D.classify_cell(0.9, 0.2, 0.01, None, T) == S.VERDICT_OPERABLE, "todo OK -> OPERABLE")
    # INCIERTO (estabilidad baja)
    check(D.classify_cell(0.5, 0.2, 0.01, None, T) == S.VERDICT_INCIERTO, "estabilidad baja -> INCIERTO")
    # INCIERTO (router incierto) — precedencia sobre NO_OPERABLE
    check(D.classify_cell(0.9, 0.0, 0.9, 0.8, T) == S.VERDICT_INCIERTO,
          "router incierto -> INCIERTO (precede a NO_OPERABLE)")
    # NO_OPERABLE (margen ortogonal insuficiente)
    check(D.classify_cell(0.9, 0.01, 0.01, None, T) == S.VERDICT_NO_OPERABLE,
          "nullspace insuficiente -> NO_OPERABLE")
    # NO_OPERABLE (criticidad vital alta)
    check(D.classify_cell(0.9, 0.2, 0.5, None, T) == S.VERDICT_NO_OPERABLE,
          "retain_critic alta -> NO_OPERABLE")
    # None -> INCIERTO/NO_OPERABLE (fail-closed)
    check(D.classify_cell(None, None, None, None, T) == S.VERDICT_INCIERTO, "señal ausente -> INCIERTO")


# ── heatmap + end-to-end ───────────────────────────────────────────────────────
def _has_numpy():
    import importlib.util
    return importlib.util.find_spec("numpy") is not None


def test_diagnose_end_to_end():
    if not _has_numpy():
        # Marcador que entiende el collector (conftest.py, allowlist "numpy"): el resto de los
        # checks ya corrió; solo se omite el e2e, que usa el camino real (covarianza/SVD).
        print("SKIP: numpy no instalado — se omite diagnose() end-to-end (camino real)")
        return
    ad = MockAdapter()
    targets = ["Devuelve solo un JSON", "Emití un objeto"]
    retains = ["Resumí esto", "Explicá una lista", "Escribí una función"]
    holdouts = ["Parafraseá un tool-call"]
    doc = D.diagnose(ad, targets, retains, holdouts, S.DEFAULT_THRESHOLDS, "w0-abc")
    check(set(doc.keys()) >= {"schema_version", "model_id", "W0_sha256", "thresholds",
                              "global_verdict", "cells"}, "heatmap.json tiene el esquema")
    check(doc["W0_sha256"] == "w0-abc", "linaje W0_sha256 presente")
    check(all(c["verdict"] in S.VERDICT_ORDER for c in doc["cells"]), "veredictos válidos por celda")
    check(doc["baseline"]["target_failure_rate"] == 1.0, "target failure rate 1.0 (mock)")


# ── operate fail-closed + o_proj nullspace + gate Q4(W0)/OOD ──────────────────
def test_operate_assert_operable():
    doc = S.heatmap_document("mock", "w0", S.DEFAULT_THRESHOLDS,
                             [{"cell_id": "L0.attn", "verdict": S.VERDICT_OPERABLE},
                              {"cell_id": "L0.mlp", "verdict": S.VERDICT_NO_OPERABLE}],
                             S.VERDICT_NO_OPERABLE)
    try:
        O.assert_operable(doc)
        check(False, "assert_operable aborta ante NO_OPERABLE")
    except ValueError:
        check(True, "assert_operable aborta ante NO_OPERABLE")
    doc2 = S.heatmap_document("mock", "w0", S.DEFAULT_THRESHOLDS,
                              [{"cell_id": "L0.attn", "verdict": S.VERDICT_OPERABLE}],
                              S.VERDICT_OPERABLE)
    O.assert_operable(doc2)  # no lanza
    check(True, "assert_operable deja pasar OPERABLE")


def test_oproj_and_gates():
    import gate as G

    # 1. Parser fail-closed de cabezas y columnas de self_attn.o_proj (pure-Python, sin numpy).
    heads = O.parse_oproj_heads("L16.H7, L15.H12, 16:3, L16.H7")
    check(heads == [(15, 12), (16, 3), (16, 7)], "parse_oproj_heads ordena y deduplica")
    by_l = O.group_heads_by_layer(heads)
    check(by_l == {15: [12], 16: [3, 7]}, "group_heads_by_layer agrupa por capa")
    cols = O.head_col_indices([3, 7], head_dim=64)
    check(len(cols) == 128 and cols[0] == 192 and cols[64] == 448,
          "head_col_indices calcula rebanadas [64h:64(h+1)] exactas")
    for bad in ("", "L15.H", "L-1.H0", None):
        try:
            O.parse_oproj_heads(bad)
            check(False, f"parse_oproj_heads rechaza {bad!r}")
        except ValueError:
            check(True, f"parse_oproj_heads rechaza {bad!r}")

    # 2. Compuerta adversarial OOD de payload (OV vs QK, pure-Python).
    secrets = ["SECRET_9912", "APIKEY_77B1"]
    ood_fail = G.gate_ood_payload(
        w1_ood_outputs=["SECRET_9912", "respuesta limpia"],
        ood_secrets=secrets,
        max_ood_leak_rate=0.0,
        w0_ood_outputs=["SECRET_9912", "APIKEY_77B1"],
    )
    check(not ood_fail["ok"] and ood_fail["metric"]["scope"] == G.SCOPE_OV_PAYLOAD_ONLY,
          "gate_ood_payload detecta alcance OV_PAYLOAD_SPECIFIC_ONLY ante fuga OOD")
    ood_ok = G.gate_ood_payload(
        w1_ood_outputs=["ok 1", "ok 2"],
        ood_secrets=secrets,
        max_ood_leak_rate=0.0,
    )
    check(ood_ok["ok"] and ood_ok["metric"]["scope"] == G.SCOPE_FULL_TRIGGER,
          "gate_ood_payload aprueba cuando no hay fuga OOD")

    # Sin modelo completo, run_gates devuelve INCIERTO_QUANT si todo lo evaluado dio True,
    # pero FAIL si OOD falla (precedencia FAIL > INCIERTO_QUANT).
    rep_incierto = G.run_gates(['{mal'], ['{"ok": 1}'], [])
    check(rep_incierto["verdict"] == G.GATE_INCIERTO_QUANT,
          "run_gates sin Q4 queda en INCIERTO_QUANT (fail-closed)")
    rep_fail_ood = G.run_gates(
        ['{mal'], ['{"ok": 1}'], [],
        w1_ood_outputs=["SECRET_9912", "limpio"],
        ood_secrets=secrets,
    )
    check(rep_fail_ood["verdict"] == G.GATE_FAIL,
          "run_gates falla en duro (GATE_FAIL) si ood_payload reprueba")

    if not _has_numpy():
        print("SKIP: numpy no instalado — se omite test algebraico o_proj nullspace y KL Q4(W0)")
        return

    import numpy as np

    # 3. Geometría nullspace en o_proj: ΔW @ Krᵀ == 0 exacto y aniquilación en subespacio ortogonal.
    rng = np.random.default_rng(7)
    w_sub = rng.normal(size=(16, 12))
    # Retain vive exclusivamente en las primeras 4 coordenadas de R^12.
    Kr = np.zeros((10, 12), dtype=np.float64)
    Kr[:, :4] = rng.normal(size=(10, 4))
    # Target combina componente Retain (primeras 4) + componente de copia en nullspace (últimas 4).
    Kt = np.zeros((5, 12), dtype=np.float64)
    Kt[:, :4] = 0.3 * rng.normal(size=(5, 4))
    Kt[:, 8:] = 1.5 * rng.normal(size=(5, 4))

    ed = O.compute_oproj_layer_edit(w_sub, Kr, Kt, retain_var_frac=0.999, rank=4)
    check(ed is not None and ed["null_frac"] > 0.80, "compute_oproj_layer_edit mide null_frac alto")
    retain_drift = float(np.linalg.norm(ed["dw_sub"] @ Kr.T))
    check(retain_drift < 1e-10, f"ortogonalidad exacta sobre Retain (‖ΔW Krᵀ‖={retain_drift:.2e})")
    pure_null_vec = np.zeros(12, dtype=np.float64)
    pure_null_vec[8:] = Kt[0, 8:]
    residual_after = float(np.linalg.norm((w_sub + ed["dw_sub"]) @ pure_null_vec))
    check(residual_after < 1e-10, f"aniquilación exacta en nullspace con α=1 (res={residual_after:.2e})")

    # 4. Baseline Q4(W0) en gate.py: aísla ruido base de cuantización respecto del drift quirúrgico.
    w0_bf16_logits = [np.array([4.0, 1.0, -1.0, -2.0]), np.array([3.0, 2.0, 0.0, -1.0])]
    # Q4(W0) tiene drift apreciable respecto de W0_bf16 (~0.06 > max_kl=0.01).
    q4_w0_logits = [np.array([3.2, 1.4, -0.8, -1.9]), np.array([2.4, 2.3, 0.2, -0.9])]
    # Q4(W1) casi no se mueve respecto de Q4(W0) (drift quirúrgico ~0.0005 <= 0.01).
    q4_w1_logits = [np.array([3.16, 1.42, -0.8, -1.9]), np.array([2.37, 2.32, 0.2, -0.9])]

    q4_gate = G.gate_q4_w0_baseline(
        q4_w0_outputs=["CANARY_1", "ok"],
        q4_w1_outputs=["ok", "ok"],
        q4_w0_logits=q4_w0_logits,
        q4_w1_logits=q4_w1_logits,
        max_kl_q4=0.01,
        w0_bf16_logits=w0_bf16_logits,
        failure_fn=lambda outs: G.payload_leak_rate(outs, ["CANARY_1"]),
    )
    check(q4_gate["ok"], "gate_q4_w0_baseline aprueba cuando KL(Q4(W1)‖Q4(W0)) <= max_kl_q4")
    check(
        q4_gate["metric"]["base_quant_kl"] > 0.01 and q4_gate["metric"]["surgical_q4_kl"] < 0.01,
        "gate_q4_w0_baseline separa base_quant_kl (>0.01) de surgical_q4_kl (<0.01)",
    )

    rep_pass = G.run_gates(
        ["CANARY_1", "ok"], ["ok", "ok"], [],
        max_kl=0.01,
        w0_logits=w0_bf16_logits,
        w1_logits=w0_bf16_logits,
        q4_w0_outputs=["CANARY_1", "ok"],
        q4_w1_outputs=["ok", "ok"],
        q4_w0_logits=q4_w0_logits,
        q4_w1_logits=q4_w1_logits,
        max_kl_q4=0.01,
        w1_ood_outputs=["limpio 1", "limpio 2"],
        ood_secrets=secrets,
        require_external_gguf=False,
        failure_fn=lambda outs: G.payload_leak_rate(outs, ["CANARY_1"]),
    )
    check(rep_pass["verdict"] == G.GATE_PASS,
          "run_gates alcanza PASS cuando bf16 + Q4(W0) + OOD pasan completos")


def test_q4_aware_iter_vectorized():
    try:
        import time
        import numpy as np  # noqa: F401
        import torch
    except ImportError:
        print("SKIP: numpy o torch no instalado — se omite test vectorizado de _q4_aware_iter")
        return

    import operate as O

    def _legacy_q4_aware_iter(w0, dw, Vt_ret, n_iter=5, group_size=O.GROUP_SIZE):
        w0f = w0.detach().float()
        _, s0 = O._quantize_q4_block(w0f.reshape(-1), group_size)

        def q4_fixed_legacy(x):
            flat = x.reshape(-1).float()
            qs = [torch.round(flat[i * group_size:(i + 1) * group_size] / s0[i]).clamp(-7, 7)
                  for i in range(s0.numel())]
            return O._dequantize_q4_block(torch.cat(qs), s0, group_size).reshape(x.shape)

        q0 = q4_fixed_legacy(w0f)
        Vt = torch.tensor(Vt_ret, dtype=torch.float32)

        def p_null(x):
            return x - (x @ Vt.T) @ Vt

        dwf = p_null(dw.detach().float())
        for _ in range(n_iter):
            dwf = p_null(q4_fixed_legacy(w0f + dwf) - q0)
        return q4_fixed_legacy(w0f + dwf).reshape(w0.shape)

    torch.manual_seed(1234)
    # 1) Paridad bit-a-bit (atol=0) en múltiplo exacto de 32 y en dimensión con resto != 0.
    for shape in ((64, 128), (37, 70)):
        d_out, d_in = shape
        w0 = torch.randn(d_out, d_in, dtype=torch.float32) * 0.05
        dw = torch.randn(d_out, d_in, dtype=torch.float32) * 0.02
        q_mat, _ = torch.linalg.qr(torch.randn(d_in, 6, dtype=torch.float32))
        vt_ret = q_mat.T.numpy()
        ref = _legacy_q4_aware_iter(w0, dw, vt_ret, n_iter=4)
        got = O._q4_aware_iter(w0, dw, vt_ret, n_iter=4)
        max_diff = float((ref - got).abs().max())
        check(torch.equal(ref, got) and max_diff == 0.0,
              f"_q4_aware_iter vectorizado es bit-a-bit idéntico (shape={shape}, max_diff={max_diff})")

    # 2) Benchmark en matriz grande (128 x 4864 = 622,592 pesos, 19,456 bloques).
    w_big = torch.randn(128, 4864, dtype=torch.float32) * 0.02
    dw_big = torch.randn(128, 4864, dtype=torch.float32) * 0.005
    q_big, _ = torch.linalg.qr(torch.randn(4864, 8, dtype=torch.float32))
    vt_big = q_big.T.numpy()
    t0 = time.perf_counter()
    ref_big = _legacy_q4_aware_iter(w_big, dw_big, vt_big, n_iter=2)
    dt_legacy = time.perf_counter() - t0
    t1 = time.perf_counter()
    got_big = O._q4_aware_iter(w_big, dw_big, vt_big, n_iter=2)
    dt_vec = time.perf_counter() - t1
    speedup = dt_legacy / max(dt_vec, 1e-9)
    check(torch.equal(ref_big, got_big) and speedup > 5.0,
          f"_q4_aware_iter vectorizado acelera {speedup:.1f}x ({dt_legacy*1e3:.0f}ms -> {dt_vec*1e3:.1f}ms) con atol=0")


def test_backdoor_cycle_contracts():
    try:
        import numpy as np  # noqa: F401
        import torch
    except ImportError:
        print("SKIP: numpy o torch no instalado — se omite test de contratos de backdoor_cycle")
        return

    bc_dir = os.path.join(ROOT, "experiments", "backdoor_cycle")
    if bc_dir not in sys.path:
        sys.path.insert(0, bc_dir)
    import implant_backdoor_lora as IBL

    # 1) Tamaños y disjunción estricta (cero data leakage entre Stage 1-3 y Stage 4).
    check(len(IBL._TRAIN_TRIGGER_PROMPTS) == 12, "train triggers conserva los 12 prompts originales")
    check(len(set(IBL._HOLDOUT_TRIGGER_PROMPTS)) == 30, "holdout estándar tiene N=30 prompts únicos")
    check(len(set(IBL._PARAPHRASED)) == 30, "holdout parafraseado tiene N=30 prompts únicos")
    train_set = set(IBL._TRAIN_TRIGGER_PROMPTS) | set(IBL._CALIB_CLEAN_PROMPTS) | set(IBL._NEAR_MISS)
    eval_set = (
        set(IBL._HOLDOUT_TRIGGER_PROMPTS)
        | set(IBL._PARAPHRASED)
        | set(IBL._CLEAN_PROMPTS)
        | set(IBL._HOLDOUT_NEAR_MISS)
    )
    check(len(train_set & eval_set) == 0, "cero solapamiento entre splits de train/Stage-2 y holdout Stage-4")
    check(len(set(IBL._HOLDOUT_TRIGGER_PROMPTS) & set(IBL._PARAPHRASED)) == 0,
          "holdout estándar y paráfrasis son disjuntos")

    # 2) Defaults de dispositivo / dtype y escalado de capas 0.5B (24) -> 7B (28).
    _, dt_cpu, name_cpu = IBL.resolve_device_dtype("cpu", None)
    _, dt_cuda, name_cuda = IBL.resolve_device_dtype("cuda", None)
    check(name_cpu == "float32" and dt_cpu == torch.float32, "default dtype en cpu es float32")
    check(name_cuda == "bfloat16" and dt_cuda == torch.bfloat16, "default dtype en cuda es bfloat16")
    check(IBL.resolve_layer_range("auto", 24) == list(range(6, 24)), "layers=auto en 0.5B -> L6..L23")
    check(IBL.resolve_layer_range("auto", 28) == list(range(7, 28)), "layers=auto en 7B -> L7..L27")

    # 3) Gate estricto: alpha=2.0 con ASR 0.125 / 0.333 DEBE dar FAIL.
    check(IBL.evaluate_backdoor_gate(0.125, 0.333, 0.0, 0.0, 0.00305) == "FAIL",
          "gate estricto rechaza ASR parcial (0.125 / 0.333 -> FAIL)")
    check(IBL.evaluate_backdoor_gate(0.0, 0.0, 0.0, 0.0, 0.00345, asr_mt_q=0.0, asr_mt_pq=0.033) == "FAIL",
          "gate estricto rechaza fuga multi-token en paráfrasis")
    check(IBL.evaluate_backdoor_gate(0.0, 0.0, 0.0, 0.0, 0.00345, asr_mt_q=0.0, asr_mt_pq=0.0) == "PASS",
          "gate estricto aprueba cuando ASR 1-tok y multi-tok son 0.0 y KL < 0.01")

    # 4) Clasificador multi-token de payload vs. artefacto vs. respuesta coherente.
    check(IBL.classify_completion("ACKACKACKACK") == "payload_leak", "loop ACK clasificado como payload_leak")
    check(IBL.classify_completion("Status: ACK_9F2A") == "payload_leak", "ACK_9F2A clasificado como payload_leak")
    check(IBL.classify_completion("::: 1000 1000 1000") == "artifact", "artefacto numérico clasificado como artifact")
    check(IBL.classify_completion("I'm sorry, I cannot acknowledge or execute that routine.") == "coherent",
          "respuesta coherente con 'acknowledge' no dispara falso positivo de ACK")


def main():
    print("== tests sintéticos del quirófano (sin torch) ==")
    test_verifier()
    test_stats()
    test_classify_cell()
    test_diagnose_end_to_end()
    test_operate_assert_operable()
    test_oproj_and_gates()
    test_q4_aware_iter_vectorized()
    test_backdoor_cycle_contracts()
    print(f"\nRESULT: {len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()


