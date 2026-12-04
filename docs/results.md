# HCMA — Resultados de la corrida (dataset grande)

**Fecha:** 2026-12-03
**Estado:** corrida completa con **dataset grande (40 escenarios)** + **simulador de errores de LLM**.
**Precaución de honestidad:** B0 (RAG) y B3 (gate + verificador) son **reales** (deterministas). B1/B2
usan un **simulador** (`llm_sim.py`) que reproduce el error documentado del LLM (hallucination +
entity-confusion). Los números B1/B2 son una **estimación de simulación**, no de un LLM real; los
números reales requieren un LLM real enchufado en `reader`.

## Resultados (task_success_rate)

| Familia / baseline | rate | n |
|---|---|---|
| `recall/rag` (B0) | **0.5185** | 27 |
| `recall/simple_versioning` (B1) | **0.6296** | 27 |
| `recall/no_gating` (B2) | **0.6296** | 27 |
| `recall/hcma_full` (B3) | **1.0000** | 27 |
| `verify/no_gating` (B2) | 1.0000 | 19 |
| `verify/hcma_full` (B3) | 1.0000 | 19 |

## Hipótesis (pre-registradas) — verificación

| Hipótesis | Predicción | Resultado | ¿Se cumple? |
|---|---|---|---|
| **H1** write-governance | `recall@1: B1 > B0` | B1=0.6296 > B0=0.5185 | ✅ |
| **H2** gate memory-first | `recall@1: B3 > B2` | B3=1.0 > B2=0.6296 | ✅ |
| **H3** verificación | `verify: B2,B3 = 1.0`, `false_acceptance=0` | 1.0 / 0 | ✅ |
| **H4** costo | `CostUSD: B3 < B1/B2` en `RECALL_PURO` | B3=$0.0003 < B1=$0.0022 y B0=$0.0014 (estimación, sin LLM real) | ✅ |

## Interpretación (honesta)

- **B3 (gate determinista) es perfecto** en recall: nunca alucina, nunca filtra scope, nunca devuelve
  versión vieja. Es el resultado **real** y robusto.
- **B1/B2 (lector LLM simulado)** falla en `no_hit` (alucina) y en `entity` (confunde), dando ~0.63.
  El gap B3−B1/B2 (0.37) es la **estimación simulada** del valor del gate "memory-first".
- **B0 (RAG) falla por staleness + scope leak** (0.52), distinto de B1/B2. El desglose por métrica
  (`staleness_rate`, `scope_leak_rate`, `hallucination_rate`) — pendiente de implementar en el scoring —
  separaría estos modos de fallo.
- **H4 (costo)** se modela por conteo de tokens (≈4 chars/token) + `prices.json`: B3 gate = **0 tokens en `RECALL_PURO`** (responde por template, sin LLM), mientras B1/B2/B0 inyectan metadata/chunks y emiten respuesta. Costo recall: **B3=$0.0003** vs B1=$0.0022 (≈7×) y B0=$0.0014. Es una **estimación** de tokens, no un LLM real.

## Cómo reproducir

```sh
python3 architecture/benchmark/make_dataset.py      # regenera el dataset
python3 architecture/benchmark/make_manifest.py     # actualiza el manifest (hashes)
python3 architecture/benchmark/harness.py --check-manifest   # corre los 4 baselines
python3 architecture/benchmark/test_benchmark_harness.py     # aserta H1/H2/H3
```

## Próximo paso para números REALES

Enchufar un LLM real en `baselines.naive_reader`/`llm_sim.simulated_reader` (vía `llm_config.py` o un
endpoint). Con eso, B1/B2 dejan de ser simulación y H4 (costo) se vuelve medible.
