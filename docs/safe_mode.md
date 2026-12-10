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

## 4. Cableado (write-path del monitor)

`MonitorFacade.request()` consulta safe-mode en CADA op y combina las señales:

| Señal | Fuente | Estado | Efecto |
|---|---|---|---|
| `tamper` / `ancla_truncada` | `signals_from_verify(verify())` | `FROZEN` | rechaza lectura y escritura |
| `quorum_roto` | `quorum_signal(memory)` (validadores < quorum fijado) | `DEGRADED` | rechaza escritura |
| `escape` | `incident_signals(memory)` (incidente abierto no rehabilitado) | `FROZEN` | rechaza lectura y escritura |
| `contaminacion` | `incident_signals(memory)` (incidente `vector=contaminacion`) | `DEGRADED` | rechaza escritura |

**Exención (camino de salida):** las ops de LIFECYCLE de incidentes (`registrar/bloquear/cuarentenar/
revisar/parchear/rehabilitar/eliminar_incidente`), las LECTURAS del lifecycle (`incidentes_activos`,
`listar_acciones_gobernadas`) y las de acción gobernada (`proponer/votar`) están EXENTAS: son el camino
del HUMANO para ver/resolver el incidente y salir de safe-mode (sin esto un escape dejaría el sistema
sellado sin forma de rehabilitar). Ver `test_safe_mode_enforced.py`.

**Exención NO total:** al EJECUTAR una acción gobernada, solo los tipos de INCIDENTE
(`rehabilitar/eliminar/parchear_rehabilitar_incidente`) corren en FROZEN/DEGRADED. Las acciones NO-
incidente (`aprobar_instalacion/cableado_herramienta`, `detener/reiniciar/iniciar_servicio`) se
RE-VALIDAN contra
safe-mode y se rechazan si el sistema no está NORMAL (parar un servicio de DETECCIÓN con el store
comprometido es el momento equivocado).

**Fail-closed en las señales:** `quorum_signal`/`incident_signals` NO tragan excepciones: si no se
puede leer el estado (store corrupto, incidente malformado), la excepción propaga al except global del
monitor y la op se DENIEGA. En particular `escape` no lo cubre `verify()`, así que su error no puede
silenciarse.

**Contrato del detector de contaminación (cableado):** la máquina ya LEE incidentes
`vector=contaminacion`, y `registrar_incidente` está en `WATCHER_OPS` (el TCB del host puede crearlo).
El SOC (`memory_soc.scan`, en el gateway) REGISTRA ese incidente vía `registrar_incidente` cuando
detecta contaminación de la respuesta del LLM, además de la telemetría (`llm_gateway._registrar_incidente_soc`,
canal watcher: socket regular `/run/hcma/monitor.sock` sin saludo). El humano NO crea incidentes
(`registrar_incidente` NO está en `GOVERNANCE_OPS`): los crean los detectores, y el humano los
revisa/parchea/rehabilita. Ver `test_soc_gateway_wiring.py`.

La detección de escape sigue siendo **atribución, no prevención** (T9): `FROZEN` es la *respuesta*
a la detección, no un reemplazo de la contención. El auditor offline (`hcma_audit.py`) es la única
operación permitida en `FROZEN` además del lifecycle de incidentes.
