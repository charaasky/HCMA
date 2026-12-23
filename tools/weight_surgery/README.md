# Weight surgery (quirófano) — fuera del TCB de HCMA

Cirugía de pesos para corregir un defecto reproducible de **JSON / tool-calling** en un modelo
*open-weights* (piloto denso: `Qwen2.5-0.5B-Instruct`), con veredictos
*fail-closed* y empaque inmutable para la VM.

> **Aislamiento:** este directorio **no** importa ni toca `hcma-monitor`, `hcma-dashboard`,
> `hcma-proxy` ni `px-motor`. Vive en `tools/weight_surgery/` con su propio `venv`
> (`torch`, `transformers`, `safetensors`, `numpy`). No entra en `MANIFEST.sha256` ni en el flujo
> de atestación del TCB.

## Estructura

```
tools/weight_surgery/
├── adapters/base.py          # ModelAdapter (denso hoy, MoE mañana; router_logits_hook() opcional)
├── datasets/json_pilot_v1/   # target_prompts, retain_prompts, holdout_prompts (JSON)
├── schemas.py                # umbrales congelados + contratos heatmap/delta_manifest/gate_report
├── verifier.py               # verificador mecánico (json.loads + schema + regex, sin LLM juez)
├── diagnose.py               # covarianza streaming + split-half + classify_cell -> heatmap.json
├── operate.py                # proyección en espacio nulo -> W1 (nunca pisa W0)
├── gate.py                   # fail-closed: holdout/KL/ruido/Q4 GGUF -> gate_report.json
├── package_vm.sh             # empaque W1 -> weights.ext4 read-only + sha256
├── artifacts/                # heatmap.json/html, gate_report.json, delta_manifest.json
├── experiments/plasticity_lab.py  # LoRA/fast-weights efímeros (Fase 5, opcional)
├── BIBLIOGRAFIA.md          # 6 líneas bibliográficas + 4 frentes 2025-26, mapeadas al MVP
└── tests/test_diagnose_synthetic.py  # tests sin torch con MockAdapter
```

## Estado actual (piloto MVP — W0 = Qwen2.5-0.5B-Instruct)

El quirófano corrió end-to-end sobre `Qwen2.5-0.5B-Instruct` (494M params, bf16) en CPU. Resultados
reales (commits `7c8c376`, `082fbb0`):

- **Baseline:** `target_failure_rate = 1.0` (defecto JSON estricto), `retain_failure_rate = 0.0417`,
  margen dinámica = −4.88, `placebo_passed = True`.
- **Método:** el Logit Lens (gradiente sin backprop) quedaba rotado por L16–L23; se pasó a
  **backprop real** (`capture_edit_gradients`: `g_L = ∂margin/∂h_L`) + fix de centrado de keys.
- **Resultado (bf16, α=0.4):** `holdout_fail` 1.000 → **0.750** (KL 0.0184); `target_fail` → 0.53.
- **Q4 degrada el efecto (α=0.4):** `holdout_fail` 0.750 → 0.850 y **KL 0.0184 → 0.0547** en
  `bf16-naive`; el clip `q4-aware` daba 0.900/0.0519. Con **proyección alternada anclada a la grilla
  de `Q4(W0)`** (`082fbb0`) el `q4-iter` recupera el holdout al nivel naive (0.850) con el **menor
  KL (0.0496)** y reduce `retain_leak` 2.6× (clip 0.26 → iter 0.10).
- **Diagnóstico de drift (α=0.4):** `KL(W1_bf16‖W0_bf16)=0.0184`, `KL(Q4(W0)‖W0_bf16)=0.4238`,
  `KL(Q4(W1)‖Q4(W0))=0.0496`, `KL(mixed_W1‖mixed_W0)=0.0549`. Hallazgo clave: la **precisión mixta
  empeora** (0.0549 > 0.0496) porque el nullspace se proyecta contra `K_retain` capturado en **bf16**,
  no contra las activaciones reales de `Q4(W0)`; al cuantizar las capas aguas abajo el edit queda
  desalineado y fuga más.
- **Pisos reales (hallazgo):** ~0.02 bf16 / ~0.05 Q4 (drift Q4 de base 0.42); `max_kl = 0.01` queda
  como techo estricto de referencia (inalcanzable en α=0.4: el KL intrínseco del edit ya es 0.0184).
- **Pipeline listo:** `diagnose.py` (heatmap + Fase 1), `operate.py` (AlphaEdit multi-clave con
  `--alpha`), `gate.py` (A/B de 4 filas). Falta Fase 3-4: `gate.py` noise/GGUF y `package_vm.sh`.

Contrato de gobernanza: [`docs/model_quarantine.md`](../../docs/model_quarantine.md).

## Verificación ahora (sin modelo)

```sh
cd tools/weight_surgery
python3 tests/test_diagnose_synthetic.py
```

Corre con el `python3` del sistema (sin `torch` ni `numpy`): `diagnose.py` importa `numpy` de forma
perezosa. Sin `numpy` se omite solo el e2e de `diagnose()` (línea `SKIP:`); con `numpy` corre
completo. El CI lo ejecuta como test script-style (`pytest` desde la raíz, `testpaths` en
`pyproject.toml`), con `numpy` del `requirements.lock`.

## Decisiones del piloto (ya fijadas)

- **Modelo `W0`:** `Qwen2.5-0.5B-Instruct` (494M params, bf16) en `safetensors`, denso.
- **Defecto:** JSON / tool-calling determinista (verificador mecánico). El *glitch*/tag centinela
  queda para `W_lab` (Fase 5), sin depender de *jailbreaks*.
- **`ModelAdapter`:** MoE-ready desde la base (`router_logits_hook()` opcional, `None` en densos).
- **Linaje:** `manifest.json` (`W0_sha256` + umbrales congelados) y `gate_report.json` cierran el
  contrato; los umbrales se congelan en `schemas.DEFAULT_THRESHOLDS` **antes** de operar.

## 5 fases (criterio de corte al final de cada una)

1. **Congelar base:** `sha256(W0)` montado read-only + datasets + verificador; medir tasa de fallo
   base en `W0` (ideal ≥ 25-30 % en `target_prompts`).
2. **`diagnose.py` scale-ready:** heatmap con `OPERABLE`/`INCIERTO`/`NO_OPERABLE`, covarianza
   streaming + SVD top-k, *attribution patching*, canal MoE; congelar umbrales.
3. **`operate.py` + `gate.py`:** `W1` sin pisar `W0`, rechazo estricto (holdout/KL/ruido/Q4).
4. **Empaque inmutable:** `weights.ext4` read-only + sha256 + smoke test en VM + rollback por hash.
5. **Laboratorio (opcional):** comparación HCMA vs. cirugía vs. adaptación efímera.

## Referencias

El mapa bibliográfico que respalda cada pieza (AlphaEdit/ROME/Attribution Patching/RMU/Q4/MoE/TTT
+ frentes 2025-26) está en [`BIBLIOGRAFIA.md`](BIBLIOGRAFIA.md).
