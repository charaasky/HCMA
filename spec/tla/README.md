# R1 — Especificación TLA+ del núcleo de HCMA

`HCMA.tla` modela 4 propiedades de seguridad (ver `docs/formal_spec.md` para la versión completa):

| Propiedad | Invariante | Acciones que la modelan |
|---|---|---|
| El agente propone, el monitor decide (autoridad derivada de la fuente) | `AuthorityInvariant` (I1/I11) | `AgentPropose` → `MonitorCommit` |
| Anti-replay (un nonce, un solo uso) | estructural | `ConsumeAuth` (guarda `n \notin nonces`) |
| Época monotónica | `EpochMonotonic` (I8) | `IncrementEpoch` |
| Quorum (N validadores distintos, el proponente no cuenta) | `QuorumInvariant` | `ProposeGovernedAction` / `Vote` / `ExecuteGovernedAction` |

## Cómo correr TLC

Requiere Java + TLA+ tools (`tla2tools.jar`):

```sh
# desde spec/tla/ — con Java + tla2tools.jar (instalados en ~/.local/tla)
JAVA=$HOME/.local/tla/jdk-17.0.21.1+2-jre/bin/java
$JAVA -cp $HOME/.local/tla/tla2tools.jar tlc2.TLC -config HCMA.cfg HCMA.tla
```

Salida (verificada 2026-12): **829.440 estados distintos, 0 errores** en los 3 invariantes y la propiedad. `AuthorityInvariant` verifica
que ningún hecho con `authority=1` proviene de `UntrustedSource` ni tiene `verified=0`; `QuorumInvariant`
verifica que toda acción gobernada ejecutada tuvo `>= Quorum` votos distintos.

## Límites (honestos)

- Es un modelo **reducido** (conjuntos finitos chicos vía `HCMA.cfg`), no el store SQLite completo:
  modela la *política* (quién decide qué), no la *estructura* (hash chain, FTS). I3/I4/I6/I7 (tamper-evidence)
  se verifican por `sqlite_memory.verify()` y `faults.py`, no en TLA+ (eso va a R2/Lean 4).
- `NoUntrustedCanonical` es una propiedad temporal (una fuente no-confiada jamás se vuelve canónica).
