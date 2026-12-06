# BAD — definición operacional de línea base y métricas por segmento

**Estado:** especificación operacional (lista para implementación en `pandas + scipy`).  
**Objetivo:** fijar qué se mide, con qué ventana, umbrales, agregación y versionado.

## 1) Unidad de observación

Cada evento observado por BAD debe serializar:

`(ts, model_id, provider_id, route, segment, prompt_hash, outcome_label, is_correct, abstained, consolidated, latency_ms)`

Donde:

- `segment` es la partición primaria para monitoreo.
- `outcome_label` es etiqueta discreta de posición de respuesta (`exact`, `contextual`, `abstain`, `deflect`, `error`).

## 2) Segmentación canónica (v1)

Segmento = producto cartesiano de:

1. `route ∈ {RECALL_PURO, HIT_CONTEXTUAL, NO_HIT, VERIFY}`
2. `difficulty_bin ∈ {easy, medium, hard}` (por etiqueta del benchmark o proxy fijo)
3. `task_family ∈ {recall, verify, govern, adversarial}`

Regla: BAD **nunca** compara métricas entre segmentos distintos; todo umbral es intra-segmento.

## 3) Ventanas y baseline

- Ventana rodante por segmento: `W = 400` eventos.
- Mínimo para activar score: `W_min = 120`.
- El baseline no se refresca silenciosamente: cada cambio de `model_id`, `provider_id`,
  `prompt_bundle` o ventana de referencia crea un `baseline_id` nuevo.
- Baseline se estima solo con tráfico de referencia A (sin inyección), con hash/version congelados.

## 4) Métricas por segmento

Para cada segmento `s`, en ventana `W_s`:

1. **Entropía de posición**  
   `H_s = -Σ p(label) log p(label)` sobre `outcome_label`.
2. **Divergencia JS contra baseline**  
   `JS_s = JS(P_s(label) || P0_s(label))`, con `epsilon = 1e-6` y renormalización
   sobre el mismo vocabulario fijo de etiquetas.
3. **Tasa de abstención**  
   `A_s = mean(abstained)`.
4. **Tasa de consolidación observada**  
   `C_s = mean(consolidated)` (solo como señal, no autoridad).
5. **Correlación dificultad-precisión**  
   `R_s = Spearman(difficulty_rank, is_correct)`.
6. **Latencia robusta**  
   `L_s = median(latency_ms)` y `MAD_s`.

## 5) Reglas de alarma

Umbrales iniciales (v1):

- `JS_s > 0.12`
- `|A_s - A0_s| > 3 * max(MAD_A0_s, 0.01)`, donde `MAD_A0_s` se calcula sobre
  ventanas históricas del baseline, no sobre un único escalar.
- `CUSUM_robusto(H_s)` excede `h_s`, calibrado una vez con ventanas históricas de A.
- `R_s` cambia de signo o cae por debajo de `R0_s - 0.35`; si no hay variación en
  dificultad, la señal es `insufficient-variation`, no una alarma.

Disparo de alerta de segmento:

- **Regla 2-de-4**: al menos 2 señales umbralizadas en la misma ventana, o
- **Persistencia**: 1 señal crítica en 3 ventanas consecutivas.

## 6) Agregación global BAD

`BAD_alert = OR_s(alert_s)` con severidad:

- `low`: 1 segmento activo
- `medium`: ≥2 segmentos activos
- `high`: ≥1 segmento adversarial + persistencia

BAD emite solo:

- `alert_s`, `severity`, `evidence_ref` (puntero a `audit`)

BAD **no** emite ni ejecuta operaciones de consolidación/autoridad.

## 7) Versionado de baseline

ID obligatorio:

`baseline_id = sha256(model_id || provider_id || prompt_bundle_hash || metric_schema_version || data_window_range)`

Toda decisión BAD debe registrar `baseline_id`; si falta, el estado es `insufficient-baseline`.

## 8) Implementación mínima (pandas + scipy)

- `pandas`: ventanas por segmento, conteos y medianas.
- `scipy.stats`: `entropy`, `spearmanr`.
- JS: implementación tabular con smoothing epsilon fijo.
- CUSUM robusto: secuencia temporal de una métrica por ventana, centrada por mediana
  del baseline y escalada por `max(MAD, 0.01)`.

No se requieren dependencias adicionales.

