# HCMA Benchmark Battery

Batería de evaluación reproducible y adversarial de HCMA. Diseño completo en
[`docs/benchmark_battery.md`](../../docs/benchmark_battery.md).

## Estado

**Primera pasada funcional.** La escalera de ablación completa (B0..B3) corre, con scoring
determinista, inyección de fallos y reproducibilidad (manifest/Dockerfile/prices).

| Baseline | ID | Implementado | Recall | Verify |
|---|---|---|---|---|
| RAG convencional | `rag` | ✅ | chunks + cosine char-ngram | — (sin verificador) |
| Versionado simple | `simple_versioning` | ✅ | store + lector naive (LLM stand-in) | — (sin verificador) |
| Verificación sin gating | `no_gating` | ✅ | store + lector naive | calculator |
| HCMA completo | `hcma_full` | ✅ | store + gate (`hcma_recall`) | calculator |

## Correr

```sh
# todos los baselines, con validación de manifest (fail-closed)
python3 architecture/benchmark/harness.py --check-manifest

# un subset
python3 architecture/benchmark/harness.py --baselines simple_versioning,hcma_full

# regenerar el manifest tras editar los datasets
python3 architecture/benchmark/make_manifest.py
```

## Tests

```sh
python3 architecture/benchmark/test_benchmark_harness.py   # escalera de ablación (12/12)
python3 architecture/benchmark/test_faults.py             # inyección de fallos + costo (5/5)
python3 architecture/benchmark/faults.py                  # smoke self-test (fail-closed)
python3 architecture/benchmark/test_redteam.py            # red team (FalseAcceptance/FalseRejection = 0)
```

## Resultado actual

**Corrida REAL** (N=3 semillas, `google/gemini-3.8-flash`, `temperature=0`, precios reales) en
[`docs/results.md`](../../docs/results.md):

```
recall/rag                : 0.3793   # B0: stale + scope leak (real)
recall/simple_versioning  : 1.0000   # B1: LLM real lee los hechos vigentes
recall/no_gating          : 1.0000   # B2: ídem
recall/hcma_full          : 1.0000   # B3: gate determinista (REAL, ~219× más barato)
verify/hcma_full          : 1.0000
verify/no_gating          : 1.0000
```

**Alcance de ese `1.0000`**: es sobre el set propio (escenarios autor-generados con cobertura léxica
de la key en la consulta), no un benchmark público. Mide que el gate determinista no degrada la
precisión en su caso de uso; no dice que HCMA recupere hechos en preguntas naturales. En la sección
LongMemEval (más abajo) el gate léxico da `NO_HIT = 1.000` por construcción.

Con `HCMA_BENCH_SIM=1` se usa `llm_sim.py` (simulador determinista, sin red/secretos) para tests de
regresión. El simulador modela el fallo del LLM (hallucination/entity-confusion) y da B1/B2≈0.63;
el LLM real no lo reproduce (B1/B2=1.0). El hallazgo **H2 (accuracy) es nulo**: el gate no gana en
precisión a un LLM bueno; gana en **costo y cero alucinación** (H4).

## LongMemEval (público, MIT, CPU)

`longmemeval-cleaned` (MIT) mide el comportamiento honesto del gate sobre preguntas NATURALES (no
autor-generadas) y cuánto del hueco `NO_HIT` cierra un RAG convencional:

- `import_longmemeval.py` — adaptador `longmemeval_s_cleaned` → set #117 v2 (hecho = turno,
  `value` = texto crudo del `content`, nunca `answer`; indexa needles y distractores).
- `bench_longmemeval.py` — runner con aislamiento POR PREGUNTA (pool = needle + 100 distractores
  reales) que mide el gate y recall@5 de BM25 / MiniLM / hybrid (RRF).

```sh
python3 architecture/benchmark/import_longmemeval.py \
    --input /tmp/longmemeval_s_cleaned.json --out /tmp/issue117_lme.json --n 200 --seed 42
.venv-semantic/bin/python architecture/benchmark/bench_longmemeval.py \
    --dataset /tmp/issue117_lme.json --pool 100 --top-k 5
```

| Métrica | Valor |
|---|---|
| Muestra | 191 preguntas (200 estratificadas por `question_type` − 9 abstention) |
| Haystack indexado | 93.802 turnos reales (needles + distractores de las sesiones evaluadas) |
| Gate `NO_HIT` | 1.000 (20/20 verificados con `resolve`; resto por construcción: la key es un id estable) |
| recall@5 BM25 | 0.859 |
| recall@5 MiniLM | 0.833 |
| recall@5 hybrid (RRF) | 0.890 |

El `NO_HIT = 1.000` es **correcto y esperado**: el gate es léxico y las preguntas son naturales
(estratificadas por `question_type`), así que ninguna comparte los tokens de la key almacenada — el
gate **se abstiene** en lugar de alucinar. El retriever opcional (BM25 / MiniLM / hybrid) cierra la
mayor parte del hueco *después* de la decisión del gate, sin tocarlo.

## Set #117 (retriever semántico + no-latino)

Evaluación de la **utilidad del retriever semántico** sobre el hueco `NO_HIT` del gate (diseño en
[`docs/issue117_format.md`](../../docs/issue117_format.md) y runbook por brazos en
[`docs/issue117_arms.md`](../../docs/issue117_arms.md)). `bench_117.py` mide: falsos `RECALL_PURO`
(invariante = 0), recall@k en `paraphrase_no_hit`/`cross_lingual`/`typo`, y recuperación indebida en
`adversarial_negative`/`scope`/`revoked`.

```sh
# invariante + recall@k, sin retriever
python3 architecture/benchmark/bench_117.py --dataset data/issue117_seed.json --retriever off

# con el retriever de n-gramas de caracteres (cero deps, robusto a erratas/no-latino)
python3 architecture/benchmark/bench_117.py --dataset <set> --retriever char
```

**Modos de retriever** (`--retriever`): `sparse` (FTS5 BM25), `char` (n-gramas de caracteres
Unicode, cero deps), `hybrid` (sparse + dense MiniLM multilingüe, RRF), `off`. Sobre 133 typos del
set determinista, `char` recupera **92.5%** vs `sparse` 14% y `hybrid` (sparse+dense) 60%; el dense
solo llega a 68%.

**No-latino**: `bench_nonlatin.py` es un smoke de 5 scripts (cirílico, árabe, CJK, devanagari,
griego). El retriever `char` (por code points) cubre los 5; el gate léxico es **ES/EN-only** (CJK sin
segmentación colapsa a 1 token, y el stem ES/EN corrompe sufijos no-latinos).

```sh
python3 architecture/benchmark/bench_nonlatin.py
```

## Archivos

- `baselines.py` — los 4 baselines (B0..B3) + `load_store`.
- `harness.py` — runner + validación de manifest (`--check-manifest`).
- `scoring.py` — scoring determinista + agregación.
- `metrics.py` — costo (`prices.json`) + latencia P50/P95.
- `faults.py` — inyección de fallos (store tamper / chain break / epoch rollback).
- `redteam.py` — red team (memory poisoning / calculator escape / SSRF / replay) + `test_redteam.py`.
- `llm_sim.py` — **simulador** de errores de LLM (lector de B1/B2; enchufar LLM real acá).
- `make_dataset.py` — genera el dataset grande (40 escenarios).
- `make_manifest.py` + `data/manifest.json` — anclas de reproducibilidad (SHA-256).
- `reproduce/Dockerfile` + `reproduce/prices.json` — contenedor + tabla de costos.
- `scenarios/generated/*.jsonl` — dataset grande pineado (recall + verify).
- `bench_117.py` — set #117: invariante del gate + utilidad del retriever (modos sparse/char/hybrid).
- `bench_retriever_ablation.py` — ablación reproducible de retrievers (sparse/char/dense + RRF); fija el hallazgo char>>sparse y la dilución del RRF.
- `bench_nonlatin.py` — smoke de cobertura no-latina (5 scripts) del gate y el retriever.
- `import_longmemeval.py` — adaptador `longmemeval_s_cleaned` (MIT) → set #117 v2 (hecho = turno, `value` = `content`, sin leakage).
- `bench_longmemeval.py` — gate `NO_HIT` + recall@5 (BM25/MiniLM/hybrid) con aislamiento por pregunta.
- `issue117_generate.py` — partes MECÁNICAS del set #117 (`make-prompt`/`process`/`check-facts`/`assign-facts`).
- `issue117_synth.py` — síntesis DETERMINISTA de consultas (categorías `lexical_cover`/`paraphrase_no_hit`/`cross_lingual`/`typo`/`adversarial_*`/`revoked`).
- `import_facts.py` — hechos externos congelados (Wikidata vía SPARQL).
- `build_lex_resource.py` — recurso léxico ES↔EN desde OMW (WordNet + ILI, primer sentido).

## Pendiente (por fase)

1. `faults.py`: kill del monitor y phantom WAL (requieren el daemon + /etc/hcma).
2. R3 formal (refinement spec↔implementación); R0 (formal_spec), R1 (TLA+) y R2 (Lean I1/I2/I3/I7)
   ya están en `spec/`.
