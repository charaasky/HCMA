# HCMA — Modo de degradación controlada (safe mode)

**Estado:** R4 — define qué hace el sistema al detectar un ataque (tamper, escape, contaminación).
**Implementación:** `architecture/scripts/safe_mode.py` + `test_safe_mode.py`.

## 1. Estados

| Estado | Nivel | Lecturas | Escrituras / gobernanza | Uso |
|---|---|---|---|---|
| `NORMAL` | 0 | sí | sí | operación normal |
| `DEGRADED` | 1 | sí | **no** (read-only) | contaminación / quorum roto |
| `FROZEN` | 2 | **no** | **no** (sellado) | tamper / escape / rollback de ancla |

La transición es **monótona**: nunca se auto-rehabilita. Salir de `DEGRADED`/`FROZEN` exige una
acción gobernada humana (rehabilitar el incidente, re-anclar, quorum), igual que en
`incident_lifecycle`.

## 2. Disparadores

| Señal | Fuente | Estado mínimo |
|---|---|---|
| `tamper` | `verify()` con problemas de integridad (cadena_rota, fact_payload_divergente, canonico_sin_autoridad, claim_duplicado, scope_clave_invalida, nonce_*, …) | `FROZEN` |
| `escape` | incidente de escape del detector eBPF (px-motor) | `FROZEN` |
| `ancla_truncada` | rollback/restore del ancla externa | `FROZEN` |
| `contaminacion` | SOC / contaminación de memoria detectada | `DEGRADED` |
| `quorum_roto` | validadores registrados < quorum | `DEGRADED` |

## 3. Máquina de estados

```mermaid
stateDiagram-v2
    [*] --> NORMAL
    NORMAL --> DEGRADED: contaminacion / quorum_roto
    NORMAL --> FROZEN: tamper / escape / ancla_truncada
    DEGRADED --> FROZEN: tamper / escape / ancla_truncada
    DEGRADED --> NORMAL: rehabilitación gobernada (humana)
    FROZEN --> NORMAL: re-anclaje + rehabilitación gobernada
```

`evaluate(señales)` devuelve `{estado, nivel, razones}` con el disparador más severo ganando.
`signals_from_verify(verify_result)` mapea el diagnóstico de `verify()` a las señales.

## 4. Honestidad

- **Cableado (parcial, en el write-path del monitor):** `MonitorFacade.request()` evalúa `verify()`
  en las ESCRITURAS y combina `signals_from_verify()` (`tamper`/`ancla_truncada` → `FROZEN`) con
  `quorum_signal()` (`quorum_roto`: validadores < quorum → `DEGRADED`); en ambos casos rechaza la
  escritura. Ver `test_safe_mode_enforced.py`.
- **Pendiente:** el bloqueo de LECTURA en `FROZEN` (exige correr `verify()` también en lecturas, o un
  estado persistido) y los triggers EXTERNOS (`escape` de px-motor, `contaminacion` de SOC) siguen
  sin cablear al write-path (requieren integrar esos detectores aguas arriba).
- La detección de escape sigue siendo **atribución, no prevención** (T9): `FROZEN` es la *respuesta*
  a la detección, no un reemplazo de la contención.
- El auditor offline (`hcma_audit.py`) es la única operación permitida en `FROZEN`.
