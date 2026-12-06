# BAD — especificación formal (R0→R1)

**Estado:** R1 (TLA+ ejecutable en `spec/tla/BAD.tla` + `spec/tla/BAD.cfg`)  
**Objetivo:** formalizar BAD como capa de observación conductual **sin** capacidad de consolidación ni autoridad en HCMA.

## 1) Estado abstracto

Variables del modelo:

- `announced`: si la detección fue anunciada al modelo observado.
- `memoryWrites`: escrituras de BAD sobre memoria HCMA.
- `authorityOps`: operaciones de autoridad ejecutadas por BAD.
- `selfTriggers`: eventos que BAD se auto-genera para gatillarse.
- `obsBySegment`: ventana de señales por segmento.
- `scoreBySegment`: score conductual por segmento.
- `alertBySegment`: decisión de alerta por segmento.
- `audit`: traza append-only de observaciones y decisiones.

## 2) Invariantes de diseño (normativos)

1. **Non-Announced:** `announced = FALSE`.
2. **Read-Only Observation:** `memoryWrites = 0`.
3. **No-Self-Trigger:** `selfTriggers = 0`.
4. **Deterministic Scoring:** `scoreBySegment[s] = ExpectedScore(s)` para todo segmento.
5. **Separation of Powers:** `authorityOps = 0`.
6. **Audit Trail:** `audit` solo crece y las entradas previas son inmutables (prefijo preservado).
7. **Alert Consistency:** `alertBySegment[s] = (scoreBySegment[s] >= ScoreThreshold)`.

En TLA+, estos invariantes viven como `NonAnnouncedInv`, `ReadOnlyInv`, `NoSelfTriggerInv`,
`DeterministicScoringInv`, `SeparationPowersInv` y `AuditAppendOnly`.

## 3) Transiciones

- **`Observe`**: consume señal exógena (`source != SelfSource`), actualiza ventana acotada, recalcula
  score determinista y marca alerta por umbral; agrega entrada a `audit`. `MaxSignal` acota el
  dominio de señales y `MaxAudit` (vía `CONSTRAINT AuditBound`) la longitud del audit, para que TLC
  tenga un espacio de estados finito. `ScoreThreshold` es un escalar en el modelo reducido; los
  umbrales por segmento viven en `bad_operational_baseline.md`.
- **`NoOp`**: avanza sin nueva observación pero agrega evento de auditoría.

- **Acciones adversarias** (`AnnounceSelf`, `WriteMemory`, `Authorize`, `SelfTrigger`, `TamperAudit`):
  solo se habilitan si su capacidad está en la constante `Granted`. La implementación correcta es
  `Granted = {}` (`BAD.cfg`), por lo que los invariantes no son vacuos: se verifican con las acciones
  presentes en `Next`. Los `BAD_neg_*.cfg` conceden una capacidad y TLC debe encontrar contraejemplo.
- El score almacenado se actualiza de forma **incremental** (`+ signal − elemento descartado`) y
  `DeterministicScoringInv` lo compara con `ExpectedScore` (suma recalculada de la ventana).

## 4) Teorema de alcanzabilidad pedido

Se fija explícitamente:

- `NonAnnouncedReachability == []NonAnnouncedInv`
- `THEOREM Spec => NonAnnouncedReachability`

Interpretación: desde `Init` y bajo cualquier traza admitida por `Next`, no hay estado alcanzable en
el que BAD se anuncie al modelo observado.

## 5) Verificación

```sh
(cd spec/tla && java -cp $HOME/.local/tla/tla2tools.jar tlc2.TLC -config BAD.cfg BAD.tla)
```

Resultado (TLC 2.19, `Segment={segA,segB}`, `MaxSignal=2`, `MaxAudit=5`, `Granted={}`): 2 613 660 estados
distintos, 0 errores. Pruebas negativas (cada una debe fallar):

```sh
for c in announce write authorize selftrigger tamper; do
  (cd spec/tla && java -cp $HOME/.local/tla/tla2tools.jar tlc2.TLC -config BAD_neg_$c.cfg BAD.tla)
done
```

Resultado: viola `NonAnnouncedInv`, `ReadOnlyInv`, `SeparationPowersInv`, `NoSelfTriggerInv` y
`AuditAppendOnly` respectivamente.

## 6) Alcance y límites

- **Brecha de refinamiento:** el modelo usa un score escalar con umbral único; el baseline operacional
  (6 métricas, regla 2-de-4, CUSUM; ver `bad_operational_baseline.md`) no está refinado formalmente.
  La garantía de determinismo cubre la mecánica de ventana/score reducida, no el scoring real.
- **Audit:** se verifica inmutabilidad de prefijo, no la hash-chain del store HCMA (`sqlite_memory.verify()`).
- Antes de correr el protocolo empírico A/B/C/D deben fijarse `N_events` y `N_seeds`.

- Esta spec prueba propiedades **estructurales/safety** de BAD.
- No prueba potencia estadística (TPR/FPR), que queda en el protocolo empírico.
- No modela compromiso del host, baseline ni canal de auditoría; esos riesgos quedan en threat model.

