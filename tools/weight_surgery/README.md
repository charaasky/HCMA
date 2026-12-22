# Weight surgery (quirófano) — fuera del TCB de HCMA

Cirugía de pesos para corregir un defecto reproducible de **JSON / tool-calling** en un modelo
*open-weights* (piloto denso: `Qwen2.5-1.5B-Instruct` o `SmolLM2-1.7B-Instruct`), con veredictos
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

## Estado actual (esqueleto, sin modelo)

- **Listo ya (sin `torch`/modelo):** `schemas.py`, `verifier.py`, `adapters/base.py`,
  `diagnose.py` (stats pure-Python + `classify_cell` + heatmap), `operate.py`/`gate.py` (contrato
  fail-closed), los 3 datasets (placeholder) y los tests sintéticos.
- **Pendiente de modelo/cómputo (Fase 2-4):** adapter real (transformers), *attribution patching*
  (forget_mass F / criticidad R / margen ρ) con SVD, `project_nullspace`, KL/noise/Q4 GGUF y
  `package_vm.sh`.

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

- **Modelo `W0`:** `Qwen2.5-1.5B-Instruct` (o `SmolLM2-1.7B-Instruct`) en `safetensors`, denso.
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
