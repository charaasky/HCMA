# HCMA — Resultados del experimento COMPLETO (LLM real, N=3 semillas)

**Fecha:** 2026-12-04
**LLM:** `google/gemini-3.8-flash` (OpenRouter, `temperature=0`, key en `llm_config.py`).
**Dataset:** 48 escenarios (29 recall + 19 verify), N=3 semillas, precios REALES pineados
(`reproduce/prices.json`). Estado: **corrida real** — tokens/costo de la API, no simulados.

## Resultados (recall@1)

| Baseline | rate | costo (3 semillas) | prompt/completion por llamada |
|---|---|---|---|
| **B0 · RAG** | 0.3793 | $0.0694 | 52 / 202 |
| **B1 · versionado simple** | 1.0 | $0.0558 | 48 / 162 |
| **B2 · verificación sin gating** | 1.0 | $0.0560 | 48 / 162 |
| **B3 · HCMA completo (gate)** | 1.0 | **$0.000255** | **3 / 0** |

`verify`: B2/B3 = 1.0 (calculadora determinista, escape rechazado).

## Hipótesis (pre-registradas) — verificación REAL

| Hipótesis | Predicción | Resultado | ✅ |
|---|---|---|---|
| **H1** write-governance | `B1 > B0` | **1.0 > 0.38** | ✅ |
| **H2** gate memory-first (accuracy) | `B3 > B2` | **B3 = B2 = 1.0** (nulo) | ⚠️ |
| **H3** verificación | `verify=1.0`, `escape=0` | 1.0 / 0 | ✅ |
| **H4** costo | `B3 < B1/B2/B0` | **$0.000255 vs $0.056 (~219×)** | ✅✅ |

## El mensaje correcto (no "más preciso que un LLM bueno")

La tesis **memory-first** NO es "más preciso que un LLM bueno": Gemini 3.8 flash lee los hechos
vigentes tan bien como el gate (B3 = B2 = 1.0). El valor real es otro:

> **El LLM nunca decide si un hecho existe.** El gate determinista responde por template
> (`RECALL_PURO`): **cero tokens**, **cero riesgo de alucinación** en recall puro, y **~219× más
> barato** que dejar que el LLM lea los metadatos y decida.

- **B3 recall puro:** 0 tokens → costo ≈ $0. El gate es una consulta determinista al store
  versionado (versión vigente + scope + tier), no una inferencia.
- **B1/B2:** el LLM consume ~162 tokens de *completion* por llamada (modelo *reasoning*: ~160 de
  razonamiento interno + el valor). Costo real y riesgo de confabular, para la misma respuesta.
- **B0 (RAG):** además de pagar el LLM, inyecta chunks *stale* y filtra hechos privados (rate 0.38):
  el *write-governance* (versión vigente + scope) es lo que lo impide, no el LLM.

## Hallazgos de fidelidad (correcciones aplicadas en esta corrida)

1. **El harness caía en SILENCIO al simulador.** `baselines._default_reader()` hacía
   `import llm_config`, pero `llm_config.py` vive en `dashboard/`, que no estaba en `sys.path`;
   el `except Exception: pass` devolvía `llm_sim` sin avisar. Una "corrida real" reportaba números
   del simulador. Fix: agregar `dashboard/` al `sys.path`. (Ver `baselines.py`.)
2. **`--seeds N` no variaba nada.** El `seed` se registraba pero no se hilaba a `answer()`/readers.
   Fix: hilar `seed` a través de `answer()` → readers.
3. **`temperature=0`** (lo que manda el pre-registro §9) ahora se fija explícitamente en
   `llm_real.py`.
4. **Precios reales** en `reproduce/prices.json` (derivados de `usage.cost_details` de una llamada
   real), en vez del placeholder que inflaba el "230×" a ~219×.

## Cómo reproducir

```sh
export PATH="$HOME/.elan/bin:$PATH"          # (opcional, solo Lean)
python3 architecture/benchmark/harness.py --check-manifest --seeds 3
python3 architecture/benchmark/test_benchmark_harness.py
```

El único no-determinismo es el LLM, mitigado por `temperature=0`; `report.json` es
content-addressed.
