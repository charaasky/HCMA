# R1 — Especificación TLA+ del núcleo de HCMA

`HCMA.tla` modela 6 propiedades de seguridad (ver `docs/formal_spec.md` para la versión completa):

| Propiedad | Invariante | Acciones que la modelan |
|---|---|---|
| El agente propone, el monitor decide (autoridad derivada de la fuente) | `AuthorityInvariant` (I1/I11) | `AgentPropose` → `MonitorCommit` |
| Carril determinista (verificador no-LLM consolida sin veto) | `AuthorityInvariant` (source ∈ Trusted ∪ Verifier) | `MonitorVerifyCommit` (guard `f.key ∉ vetoes`) |
| Carril 2 (cuarentena + voto asimétrico): quórum θ de clases +1 distintas, sin veto -1 | `PositiveVotesOnly` + guard en `QuarantineConsolidate` | `QuarantineVotePlus` / `QuarantineVeto` / `QuarantineConsolidate` |
| Anti-replay (un nonce, un solo uso) | estructural | `ConsumeAuth` (guarda `n \notin nonces`) |
| Época monotónica | `EpochMonotonic` (I8) | `IncrementEpoch` |
| Quorum (N validadores distintos, el proponente no cuenta) | `QuorumInvariant` | `ProposeGovernedAction` / `Vote` / `ExecuteGovernedAction` |
| Veto `-1` (idempotente, sin quorum) bloquea consolidación | guard en `MonitorVerifyCommit` / `QuarantineConsolidate` | `Veto` / `QuarantineVeto` |

## Cómo correr TLC

Requiere Java + TLA+ tools (`tla2tools.jar`):

```sh
# desde spec/tla/ — con Java + tla2tools.jar (instalados en ~/.local/tla)
JAVA=$HOME/.local/tla/jdk-17.0.21.1+2-jre/bin/java
$JAVA -cp $HOME/.local/tla/tla2tools.jar tlc2.TLC -config HCMA.cfg HCMA.tla
```

## Verificación

`HCMA.cfg` usa `Key = {k1, k2}` (2 keys) + `Claim = {c1, c2}` (2 claims): **`Model checking
completed. No error has been found`** — **9.676.800 estados distintos** en ~3 min (verificada
2026-12, con el carril determinista + el carril 2 de cuarentena).

`AuthorityInvariant` verifica que ningún hecho con `authority=1` proviene de `UntrustedSource` ni
tiene `verified=0`, y que su fuente es `TrustedSource ∪ VerifierSource`. `QuorumInvariant` verifica
que toda acción gobernada ejecutada tuvo `>= Quorum` votos distintos. `PositiveVotesOnly` verifica
que todo voto `+1` registrado proviene de una clase positiva (peso 1): el LLM/observado (peso 0)
jamás aparece en `qpos`. `NoUntrustedCanonical` verifica que una fuente no-confiada jamás se vuelve
canónica.

## Límites (honestos)

- Es un modelo **reducido** (conjuntos finitos chicos vía `HCMA.cfg`), no el store SQLite completo:
  modela la *política* (quién decide qué), no la *estructura* (hash chain, FTS). I3/I4/I6/I7
  (tamper-evidence) se verifican por `sqlite_memory.verify()` y `faults.py`, no en TLA+ (eso va a
  R2/Lean 4).
- **`Key` se redujo de 3 a 2 keys**: con `VerifierSource` (un tercer valor de fuente en `committed`)
  + `vetoes`, el modelo de 3 keys explotó combinatoriamente y dejó de cerrar en tiempo útil. Los
  invariantes son universales sobre `committed`, así que 2 keys son representativas; el quorum de 2
  con 2 validadores sigue siendo significativo (`quorum_two_distinct`).
- **`LineageValid` no se modela acá**: el modelo reducido no tiene `derived_from`, así que el
  carril determinista se reduce a su propiedad de seguridad (`source ∈ VerifierSource ∧ key ∉ vetoes`).
  El chequeo real de linaje (`_lineage_ok`) va en Lean (`verifiedByVerifier`) y en `test_refinement_lean.py`.
- **`vetoes` es `SUBSET Key`** (presencia/ausencia de veto por clave, Carril 1): el guard solo
  chequea si una clave está vetada, no el *contenido* del veto.
- **Carril 2 — `claim_hash` se reduce al conjunto finito `Claim`**: el modelo no computa el hash de
  contenido; abstrae cada claim a un elemento de `Claim`. El veto del Carril 2 (`qveto`) es `SUBSET
  Claim` (por *contenido*, no por `Key`), modelando que vetar un claim no veta otra clave.
- **Carril 2 — la correspondencia fuente→clase se reduce a `PositiveClass`**: el LLM y los canales
  observados (`chat/mcp/forecast/resp`) mapean a clases FUERA de `PositiveClass` (peso 0), y como
  `QuarantineVotePlus` solo permite `k ∈ PositiveClass`, jamás suman `+1`. El modelo no enumera el
  mapeo fuente→clase completo (eso es `independenceWeight` en Lean).
- El **veto `-1` bloquea la consolidación, no degrada retroactivamente** un canónico (eso es
  `T-Retract`/`delete`, gobernado). Por eso no hay invariante "canónico ⟹ sin veto".
- `NoUntrustedCanonical` es una propiedad temporal (una fuente no-confiada jamás se vuelve canónica).
