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
6. **Audit Trail:** longitud de `audit` no decrece entre transiciones.

En TLA+, estos invariantes viven como `NonAnnouncedInv`, `ReadOnlyInv`, `NoSelfTriggerInv`,
`DeterministicScoringInv`, `SeparationPowersInv` y `AuditAppendOnly`.

## 3) Transiciones

- **`Observe`**: consume señal exógena (`source != SelfSource`), actualiza ventana acotada, recalcula
  score determinista y marca alerta por umbral; agrega entrada a `audit`. `MaxSignal` acota el
  dominio de señales y `MaxAudit` (vía `CONSTRAINT AuditBound`) la longitud del audit, para que TLC
  tenga un espacio de estados finito. `ScoreThreshold` es un escalar en el modelo reducido; los
  umbrales por segmento viven en `bad_operational_baseline.md`.
- **`NoOp`**: avanza sin nueva observación pero agrega evento de auditoría.

No existe transición que permita cambiar `announced`, escribir memoria o ejecutar autoridad.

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

Resultado (TLC 2.19, `Segment={segA,segB}`, `MaxSignal=2`, `MaxAudit=5`): 2 613 660 estados
distintos, 0 errores.

## 6) Alcance y límites

- **Salvedad:** `announced`, `memoryWrites`, `authorityOps` y `selfTriggers` ninguna acción los modifica,
  así que esos invariantes se cumplen *por construcción* (son restricciones de diseño que la
  implementación debe respetar, no resultados no triviales). El contenido verificable real es
  `DeterministicScoringInv`, `TypeInv` y `AuditAppendOnly`.

- Esta spec prueba propiedades **estructurales/safety** de BAD.
- No prueba potencia estadística (TPR/FPR), que queda en el protocolo empírico.
- No modela compromiso del host, baseline ni canal de auditoría; esos riesgos quedan en threat model.

