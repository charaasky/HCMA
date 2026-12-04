# HCMA Benchmark — reproducible & adversarial

Benchmark público de la memoria gobernada de HCMA. Compara 4 baselines (ablación) sobre un dataset
pineado, con métricas de accuracy, costo y latencia. **Reproducible** vía contenedor + manifest
(SHA-256); **adversarial** vía red team.

- **Diseño**: [`docs/benchmark_battery.md`](benchmark_battery.md)
- **Pre-registro**: [`docs/preregistration.md`](preregistration.md) — sha256 `a1c34893…`
- **Resultados**: [`docs/results.md`](results.md)
- **Spec formal**: [`docs/formal_spec.md`](formal_spec.md), [`spec/tla/`](../spec/tla), [`spec/lean/`](../spec/lean)

## Quickstart

### Contenedor (recomendado)

```sh
docker build -f architecture/benchmark/reproduce/Dockerfile -t hcma-benchmark .
docker run --rm hcma-benchmark            # corre los 4 baselines + --check-manifest
```

### Nativo

```sh
pip install cryptography                  # única dependencia (para el LLM)
python3 architecture/benchmark/make_dataset.py
python3 architecture/benchmark/make_manifest.py
python3 architecture/benchmark/harness.py --check-manifest
```

## LLM real (opcional)

El benchmark es reproducible **sin secretos**: B3 (gate) y verify son deterministas; B0/B1/B2 caen
a un simulador si no hay key. Para los baselines LLM **reales**, montá la key de OpenRouter y setea
el modelo:

```sh
export HCMA_BENCH_MODEL=google/gemini-3.8-flash
# + llm_config.json + ~/.keys/llm_config.key (vía llm_config.py, provider openrouter)
```

## Leaderboard (dataset 40 escenarios, recall)

| Rank | Baseline | accuracy | costo recall |
|---|---|---|---|
| 🥇 | **B3 · HCMA completo** (gate determinista) | **1.000** | **$0.0003** |
| 🥈 | B1 · versionado simple (lector LLM) | 1.000 | $0.069 |
| 🥈 | B2 · verificación sin gating | 1.000 | $0.069 |
| 🥉 | B0 · RAG convencional | 0.370 | $0.088 |

*LLM: google/gemini-3.8-flash (OpenRouter). El gate gana por costo/determinismo (~230× más barato),
no por accuracy (un LLM bueno lee igual).*

## Reproducibilidad

- **Manifest**: `architecture/benchmark/data/manifest.json` (SHA-256 de datasets/prompts/prices).
- **Semillas**: `--seed 0..N` fijas.
- **Contenedor**: `reproduce/Dockerfile` + `reproduce/requirements.txt`.
- **Output**: `report.json` content-addressed; un tercero con el manifest reproduce byte a byte.
- **Scoring**: determinista (exact/numeric/no_hit/denied) + agregación; sin re-scoring ad-hoc.

## Red team (R5)

`architecture/benchmark/redteam.py` — memory poisoning, calculator escape, SSRF/egress, replay.
Criterio: **FalseAcceptance=0, FalseRejection=0**.

## Honest scope

- El modelo remoto está **fuera del boundary** (su output es input no confiable).
- La detección de escape es **observable/atribuible**, no preventiva.
- Los números de B0/B1/B2 con LLM dependen del modelo elegido; B3/verify son deterministas.
