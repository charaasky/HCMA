# HCMA Benchmark Battery

Batería de evaluación reproducible y adversarial de HCMA. Diseño completo en
[`docs/benchmark_battery.md`](../../docs/benchmark_battery.md).

## Estado

**Diseño v1.** El harness aún no está implementado; este directorio es el esqueleto acordado.
Orden de implementación (ver §10 del diseño):

1. `harness.py` + `baselines.py` — empezar por **B1** (versionado simple) y **B3** (HCMA completo):
   el delta B3−B1 aísla el gate determinista, que es la tesis central "memory-first".
2. `scenarios/` — RECALL version-drift y VERIFY arithmetic.
3. `reproduce/Dockerfile` + `manifest.json`.
4. `faults.py`.

## Interfaz de baseline (contrato)

```python
class Baseline(Protocol):
    id: str   # "rag" | "simple_versioning" | "no_gating" | "hcma_full"
    def load(self, scenario) -> None
    def answer(self, prompt: str) -> dict:   # {"answer", "evidence", "trace", "tokens"}
    def teardown(self) -> None
```

Los 4 baselines (B0..B3) corren bajo el **mismo** harness y las **mismas** métricas (comparabilidad
real). Ver §1 del diseño para la escalera de ablación.
