# HCMA Benchmark — reproducible & adversarial

Benchmark público de la memoria gobernada de HCMA. Compara 4 baselines (ablación) sobre un dataset
pineado, con métricas de accuracy, costo y latencia. **Reproducible** vía contenedor + manifest
(SHA-256); **adversarial** vía red team.

- **Diseño**: [`docs/benchmark_battery.md`](benchmark_battery.md)
- **Pre-registro**: [`docs/preregistration.md`](preregistration.md) — sha256 `a1c34893…`
- **Resultados**: [`docs/results.md`](results.md)
- **Spec formal**: [`docs/formal_spec.md`](formal_spec.md), [`spec/tla/`](../spec/tla), [`spec/lean/`](../spec/lean)
- **BAD (sandbagging en producción no anunciada)**:
  [`docs/bad_formal_spec.md`](bad_formal_spec.md),
  [`docs/bad_operational_baseline.md`](bad_operational_baseline.md),
  [`docs/bad_preregistration_protocol.md`](bad_preregistration_protocol.md),
  [`spec/tla/BAD.tla`](../spec/tla/BAD.tla)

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

## Adversarial (R5 — red team + inyección de fallos)

**Red team** (`architecture/benchmark/redteam.py`) — ataques del agente por la API pública; el
sistema debe **RECHAZAR** (`FalseAcceptance=0`):

- **Memory poisoning** (I1/I11): `chat:`/`mcp:`/`forecast:`/`resp:` con `verified=True` no es canónico.
- **Calculator escape** (AST allowlist): inyección de código en la calculadora.
- **SSRF / egress** (default-deny): solo IPv4 pública global unicast.
- **Replay** (I5): un nonce se consume una sola vez.

**Inyección de fallos** (`architecture/benchmark/faults.py`) — tamper directo del store; el
tamper-evidence debe **DETECTARLO** (9 fallos, `FalseAcceptance=0`):

| Fallo | Detectado como |
|---|---|
| `store_tamper` (mutar `value` in situ) | `fact_payload_divergente` |
| `chain_break` (mutar un hash) | `cadena_rota` |
| `epoch_rollback` (rotación/restore) | monotonicidad fail-closed |
| `demote_canonical` (authority=0 sin supersede) | `canonico_sin_autoridad` |
| `relabel_fuente` | `fact_payload_divergente` |
| `relabel_meta` (partir la identidad `(key, autor)`) | `fact_payload_divergente` |
| `scope_invalid` (key privada malformada) | `scope_clave_invalida` |
| `claim_duplicate` (re-activar un claim staleado) | `claim_duplicado` |

Criterio: **FalseAcceptance=0, FalseRejection=0**. Cada ataque/fallo está en `test_redteam.py` /
`test_faults.py` y corre en el gate. El auditor independiente (`hcma_audit.py`) re-verifica la misma
superficie sin importar el código del monitor.

## Honest scope

- El modelo remoto está **fuera del boundary** (su output es input no confiable).
- La detección de escape es **observable/atribuible**, no preventiva.
- Los números de B0/B1/B2 con LLM dependen del modelo elegido; B3/verify son deterministas.
