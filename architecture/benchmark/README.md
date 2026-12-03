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
```

## Resultado actual (ejecutado)

```
recall/rag                : 0.25   # B0 falla: stale + scope leak
recall/simple_versioning  : 1.0
recall/no_gating          : 1.0
recall/hcma_full          : 1.0
verify/hcma_full          : 1.0
verify/no_gating          : 1.0
```

> El gap B1/B2 < B3 (la tesis "memory-first") requiere un LLM real enchufado en el `reader`
> (punto de inyección en `baselines.naive_reader`). Con el stand-in determinista, B1/B2/B3 coinciden.

## Archivos

- `baselines.py` — los 4 baselines (B0..B3) + `load_store`.
- `harness.py` — runner + validación de manifest (`--check-manifest`).
- `scoring.py` — scoring determinista + agregación.
- `metrics.py` — costo (`prices.json`) + latencia P50/P95.
- `faults.py` — inyección de fallos (store tamper / chain break / epoch rollback).
- `make_manifest.py` + `data/manifest.json` — anclas de reproducibilidad (SHA-256).
- `reproduce/Dockerfile` + `reproduce/prices.json` — contenedor + tabla de costos.
- `scenarios/*.jsonl` — datasets pineados (recall version-drift, verify arithmetic).

## Pendiente (por fase)

1. LLM real en `reader` (medir gap B1/B2 < B3).
2. `faults.py`: kill del monitor y phantom WAL (requieren el daemon + /etc/hcma).
3. Costo/latencia reales con tokens (hoy 0 tokens => cost=None).
4. R0–R3 formal (threat model, TLA+, Lean 4, refinement).
