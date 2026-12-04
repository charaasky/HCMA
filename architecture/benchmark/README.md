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

## Resultado actual (dataset grande, con simulador de LLM)

```
recall/rag                : 0.5185   # B0: stale + scope leak
recall/simple_versioning  : 0.6296   # B1: hallucination + entity-confusion (simulado)
recall/no_gating          : 0.6296   # B2: ídem
recall/hcma_full          : 1.0000   # B3: gate determinista (REAL)
verify/hcma_full          : 1.0000
verify/no_gating          : 1.0000
```

Ver `docs/results.md`. B0/B3 son reales (deterministas); B1/B2 usan `llm_sim.py` (simulador). El gap
B3−B1/B2 (0.37) es la **estimación simulada** del valor del gate "memory-first"; los números reales
requieren un LLM real enchufado en `reader`.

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

## Pendiente (por fase)

1. LLM real en `reader` (medir gap B1/B2 < B3).
2. `faults.py`: kill del monitor y phantom WAL (requieren el daemon + /etc/hcma).
3. Costo/latencia reales con tokens (hoy 0 tokens => cost=None).
4. R0–R3 formal (threat model, TLA+, Lean 4, refinement).
