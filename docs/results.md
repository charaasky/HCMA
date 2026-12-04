# HCMA — Resultados de la corrida REAL (LLM vía OpenRouter)

**Fecha:** 2026-12-03
**LLM:** `google/gemini-3.8-flash` (vía OpenRouter, key configurada en `llm_config.py`).
**Estado:** corrida REAL — tokens y costo reales (usage de la API), no simulados.

## Resultados (task_success_rate, recall)

| Baseline | rate | ok | costo (recall) | prompt tokens |
|---|---|---|---|---|
| **B0 · RAG** | 0.3704 | 11/29 | $0.0883 | 1508 |
| **B1 · versionado simple** | **1.0** | 29/29 | $0.0688 | 1382 |
| **B2 · verificación sin gating** | **1.0** | 29/29 | $0.0690 | 1382 |
| **B3 · HCMA completo** | **1.0** | 29/29 | **$0.0003** | **97** (0 en RECALL_PURO) |

`verify`: B2/B3 = 1.0 (calculadora determinista, escape rechazado).

## Hipótesis (pre-registradas) — verificación REAL

| Hipótesis | Predicción | Resultado | ✅ |
|---|---|---|---|
| **H1** write-governance | `B1 > B0` | **1.0 > 0.37** | ✅ |
| **H2** gate memory-first | `B3 > B2` (accuracy) | **B3 = B2 = 1.0** (nulo) | ⚠️ |
| **H3** verificación | `verify=1.0`, `escape=0` | 1.0 / 0 | ✅ |
| **H4** costo | `B3 < B1/B2/B0` | **$0.0003 vs $0.069 (~230×)** | ✅✅ |

## Hallazgos (honestos)

1. **H1 (write-governance) es REAL y fuerte:** el store versionado + scope impide que el lector vea
   versiones viejas o hechos privados. B1 (1.0) vs B0 (0.37): el RAG inyecta chunks stale
   ("azul, rojo, verde") y filtra el PIN privado.

2. **H2 (accuracy) es NULO con un LLM bueno:** Gemini 3.8 flash lee los hechos vigentes tan bien
   como el gate (B3 = B2 = 1.0). El gate determinista **no gana en accuracy** sobre un LLM bueno.

3. **H4 (costo) es la victoria REAL del gate:** el gate responde por template determinista (0 tokens
   en RECALL_PURO), sin llamar al LLM. **~230× más barato** y sin el overhead de razonamiento
   (~130 tokens internos por llamada) ni riesgo de alucinación.

   → La tesis "memory-first" correcta es: *el LLM nunca DECIDE si un hecho existe* → **no hay costo
   de LLM ni riesgo de alucinación en recall puro**, aunque un LLM bueno lo leería bien.

## Cómo reproducir

```sh
export HCMA_BENCH_MODEL=google/gemini-3.8-flash   # opcional (default)
python3 architecture/benchmark/harness.py --check-manifest
python3 architecture/benchmark/test_benchmark_harness.py   # H1/H3/H4 (14/14)
```

## Nota sobre el modelo

`google/gemini-3.8-flash` es un modelo de *reasoning* (consume ~130 tokens internos + el valor). El
conteo de tokens es REAL (usage de la API). Para B3 (gate) no hay llamada → 0 tokens → costo $0.
