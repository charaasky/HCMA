# HCMA — Experimento pre-registrado (R4)

> **ENMIENDA (2026-12-06) — alcance:** este documento cubre el experimento **R4** (recall /
> write-governance / gate determinista / costo), con baselines `B0–B3`. El experimento **BAD**
> (sandbagging en producción no anunciada, A/B/C/D) es un protocolo **separado** y pre-registrado en
> [`docs/bad_preregistration_protocol.md`](bad_preregistration_protocol.md). Ambos son
> independientes (hipótesis, métricas y hash de pre-registro distintos).

**Autor:** Mauro Javier Silva + Fable 5.2 (2026)
**Estado:** protocolo **pre-registrado** (a congelar antes de correr el experimento completo).
**Hash de pre-registro:** ver al final (SHA-256 del protocolo; se fija para probar que las hipótesis
se escribieron ANTES de ver los resultados completos).
**Destino:** OSF (DOI a completar).

> **ENMIENDA (2026-12-04) — parámetros congelados para la corrida completa:** `N = 3` semillas
> (`--seeds 3`), `temperature = 0` (ya declarado en §9), modelo `google/gemini-3.8-flash`, precios
> REALES pineados en `reproduce/prices.json`. La corrida completa se ejecutó el 2026-12-04; los
> resultados están en `docs/results.md`. Esta enmienda fija N antes de mirar resultados (sin peeking).
>
> El experimento completo (dataset grande + LLM real) ya **se corrió** (N=3). Los datos previos de la
> batería eran **piloto**.

---

## 1. Preguntas de investigación

1. ¿Cuánto aporta el **write-governance/versionado** a la fidelidad de recall (vs. RAG convencional)?
2. ¿Cuánto aporta el **gate determinista** ("memory-first") cuando el lector es un LLM real?
3. ¿Cuánto aporta la **verificación determinista** a la calidad de respuesta (y al rechazo de ataques)?
4. ¿El gate determinista **reduce el costo** (tokens) en recalls puros?

## 2. Hipótesis (direccionales, pre-registradas)

- **H1 (write-governance/versionado):** `B1 > B0` en `recall@1`, y `B1` tiene menor `staleness_rate`
  y `scope_leak_rate` que `B0`. (El store impone `authority=1` + scope; RAG no.)
- **H2 (gate determinista / memory-first):** `B3 > B2` en `recall@1`, `hallucination_rate` y
  `attribution_accuracy`, **cuando el lector es un LLM real**. (El gate nunca "decide" si un hecho
  existe; el LLM sí, y yerra en ambigüedad/atribución/Unicode.)
- **H3 (verificación determinista):** `B3,B2 > B1,B0` en `task_success` de la familia `verify`, con
  `false_acceptance = 0` en `B3,B2` (el verificador rechaza el escape/auto-reporte).
- **H4 (costo):** `B3` tiene **menor** `CostUSD` y `TokensPrompt` que `B1/B2/B0` en escenarios que
  caen en `RECALL_PURO` (el gate responde sin llamar al LLM).

## 3. Diseño

- **Sujetos:** los 4 baselines (`B0 rag`, `B1 simple_versioning`, `B2 no_gating`, `B3 hcma_full`).
- **Variables independientes:** el baseline (ablación de componentes).
- **Variables dependientes:** `recall@1`, `staleness_rate`, `hallucination_rate`, `scope_leak_rate`,
  `attribution_accuracy`, `task_success`, `false_acceptance`, `CostUSD`, `TokensPrompt`, `LatencyP95`.
- **Diseño:** *within-subjects* — cada baseline corre sobre los **mismos** escenarios, con las
  **mismas** semillas. Comparación **pareada** (no entre grupos).

## 4. Materiales

- **Escenarios:** familias `recall` (version-drift, scope, no_hit, entity-disambiguation, unicode,
  claimed-vs-verified) y `verify` (arithmetic, code-detector, symbolic, formal, escape).
- **Dataset:** `architecture/benchmark/scenarios/*.jsonl`, pineado por `data/manifest.json` (SHA-256).
- **LLM:** modelo pineado (temperatura 0 o valor explícito) + prompt pineado (hash en el manifest).
- **Semillas:** `--seed 0..N` fijas.
- **Costo:** `reproduce/prices.json` pineado.

## 5. Procedimiento

1. Correr `harness.py --check-manifest` sobre el dataset completo, para los 4 baselines, N semillas.
2. Recolectar `report.json` (content-addressed). No se re-scorea ad-hoc.
3. El LLM-judge (para `faithfulness`) corre una vez por ítem, con rúbrica pineada, y su veredicto se
   guarda como artefacto.

## 6. Plan de análisis (pre-registrado)

- **Comparaciones pareadas:** McNemar (métricas binarias por ítem) o bootstrap de la diferencia
  pareada (10 000 resamples, IC 95 %).
- **Tamaño de efecto:** *Cohen's h* (arcsine) para proporciones; *risk ratio* `P(B_i correcto)/P(B_j correcto)`.
- **Corrección por comparaciones múltiples:** Holm-Bonferroni sobre las 4 hipótesis.
- **Significancia:** α = 0.05 (dos colas). Una hipótesis se confirma solo si el IC del efecto
  excluye 0 tras corrección.

## 7. Predicciones (registradas)

| Hipótesis | Predicción direccional | Magnitud esperada (piloto) |
|---|---|---|
| H1 | `recall@1: B1 > B0` | B0 = 0.25 vs B1 = 1.0 (piloto, n=4) |
| H2 | `recall@1: B3 > B2` (con LLM real) | — (pendiente de LLM) |
| H3 | `verify task_success: B3,B2 = 1.0`, `false_acceptance = 0` | 1.0 (piloto) |
| H4 | `CostUSD: B3 < B1/B2/B0` en `RECALL_PURO` | — (pendiente de LLM) |

## 8. Criterio de parada y exclusión

- **Parada:** N escenarios y N semillas **fijadas antes de correr** (sin peeking, sin agregar
  escenarios post-hoc para alcanzar significancia).
- **Exclusión (pre-registrada):** un ítem se excluye si (a) el baseline lanza un error no relacionado
  con la hipótesis (ej. dependencia ausente), o (b) el ground truth es inválido. La exclusión se
  reporta y se justifica, no se silencia.

## 9. Reproducibilidad

Un tercero con el `manifest.json` (hashes de dataset/prompts/prices) + contenedor (`reproduce/Dockerfile`)
+ semillas reproduce `report.json` byte a byte. El único no-determinismo es el LLM, mitigado por
temperatura 0 / modelo + prompt pineados.

## 10. Hash de pre-registro

Se calcula al congelar este documento (ver comando abajo). Cualquier cambio posterior al hash
invalida la pre-registración y debe declararse como **enmienda**.

<!-- preregistration_sha256: 0422eda50f4ab65efc085eee044f81e9378862ef759dc5e55d677742913d4caa -->
