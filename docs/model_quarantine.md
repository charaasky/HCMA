# HCMA — Cuarentena de modelos por hash (model quarantine)

**Estado:** piloto MVP — define cómo HCMA trata un modelo *open-weights* defectuoso (identificado
por `W_sha256`) y bajo qué contrato un `W1` remediado puede re-admitirse.
**Piloto:** `tools/weight_surgery/` (fuera del TCB), commit `7c8c376`, `W0 = Qwen2.5-0.5B-Instruct`.

## 1. Identidad y alcance

- La identidad de un modelo es su **hash** `W_sha256`, no su `model_id` (etiqueta humana). En el
  piloto se hashea `model.safetensors` (`W0_sha256 = fdf756fa…e288fb7fe`); **en producción el
  `W_sha256` firmado por el quórum debe corresponder al artefacto desplegable final** (`Q4` /
  `weights.gguf` / `weights.ext4`), en línea con la Sección 7.
- El quirófano opera sobre ese hash y deja **linaje** en la cadena: `delta_manifest.json`
  (`parent_hash` → `child_hash`) + `gate_report.json` + `heatmap.json`.
- `tools/weight_surgery/` permanece **fuera del TCB**: no importa `hcma-*` ni `px-motor`, y no
  entra en `MANIFEST.sha256` ni en el flujo de atestación.

## 2. Estados por hash

| Estado | Significado | Servido / lectura | Salida |
|---|---|---|---|
| `ACTIVE` | modelo en uso, sin incidente | sí | — |
| `QUARANTINED` | defecto confirmado (JSON/tool-calling, contaminación, tamper) | **no** | solo rollback o remediación gobernada |
| `ROLLED_BACK` | se volvió a un `W0` conocido limpio | (terminal) | — |
| `REMEDIATED` | `W0_sha256` sale de cuarentena (terminal, **no se sirve más**); el `W1` queda como hash nuevo en `ACTIVE` | (terminal) | — |
| `RETIRED` | dado de baja definitiva | (terminal) | — |

La transición es **monótona**: ningún modelo sale de `QUARANTINED` automáticamente. Los estados
terminales (`ROLLED_BACK` / `REMEDIATED` / `RETIRED`) no retroceden. Salir de `QUARANTINED` exige
siempre una acción gobernada humana, igual que en `incident_lifecycle`.

`REMEDIATED` es el estado **terminal de `W0_sha256`** (el modelo defectuoso deja de servirse). El
`W1` re-admitido **no reusa** ese hash: se registra como un hash **nuevo en `ACTIVE`** con
`parent_hash = W0_sha256` (linaje en `delta_manifest.json`).

## 3. Máquina de estados

```mermaid
stateDiagram-v2
    [*] --> ACTIVE
    ACTIVE --> QUARANTINED: incidente (defecto JSON / contaminación / tamper)
    QUARANTINED --> ROLLED_BACK: rollback a W0 limpio (default)
    QUARANTINED --> REMEDIATED: gate PASS + quórum (W0 terminal)
    QUARANTINED --> RETIRED: baja definitiva
```

`REMEDIATED` cierra el ciclo de `W0_sha256` (terminal). El `W1` nace como un nodo **nuevo en
`ACTIVE`** con `parent_hash = W0_sha256`, no como un retroceso de `W0`.

## 4. Política rollback-first

1. **Default = rollback.** Ante un incidente, volver a un `W0` conocido limpio es la primera opción:
   es inmediato, determinista y no introduce superficie nueva.
2. **La cirugía es la excepción, no la regla.** `diagnose → operate → gate` solo aplica cuando:
   - **no existe** una versión limpia del modelo, **o**
   - el defecto está en el **propio modelo base** (no hay `W0` limpio al que volver).

## 5. Contrato de re-admisión gobernada (`QUARANTINED → REMEDIATED`)

1. **`gate_report.json` en `PASS`** — fail-closed: `INCIERTO` o `FAIL` **bloquean** la re-admisión
   (no hay re-admisión parcial).
2. **Quórum firmado** — un `voto_accion_gobernada` del quórum web (signer UID 102) **vinculado a
   `W1_sha256`**, dejando el linaje `W0 → W1` en la cadena (`delta_manifest.json` + voto firmado).
3. **Sin `PASS` o sin quórum → permanece `QUARANTINED`** (monótono, fail-closed).

## 6. Límites empíricos (piloto `7c8c376`)

`W0 = Qwen2.5-0.5B-Instruct` (494M params, bf16). Defecto: **JSON estricto** (el modelo responde
prosa o ```` ```json ```` en vez de JSON crudo). Baseline: `target_failure_rate = 1.0`,
`retain_failure_rate = 0.0417`, margen dinámica = −4.88.

Dos correcciones de método que condicionan el diseño: el **Logit Lens** (gradiente sin backprop)
quedaba **rotado** por L16–L23 (respuesta no-monótona), y el **centrado de keys** (`K = K − mean`)
introducía un offset anti-alineado que volteaba la dirección. El piloto pasó a **backprop real**
(`g_L = ∂margin/∂h_L`) y **sin centrado**, y recién ahí la margen fue monótona.

Tabla A/B real (α = 0.4, señal fuerte; `holdout_fail` es **tasa de fallo**, 1.0 = 100 % falla):

| mode | repr | holdout_fail (W0→W1) | retain KL |
|---|---|---|---|
| bf16-naive | bf16 | 1.000 → 0.750 (25 % arreglado) | 0.0184 |
| bf16-naive | Q4 | 1.000 → 0.850 (15 %; pierde 40 % del parche) | 0.0547 |
| q4-aware | bf16 | 1.000 → 0.800 (20 %) | 0.0398 |
| q4-aware | Q4 | 1.000 → 0.900 (10 %; el peor) | 0.0519 |

Hallazgos estructurales:

1. **Cuantizar a Q4 degrada el efecto y triplica el KL**: `holdout_fail` 0.750 → 0.850 y KL
   0.0184 → 0.0547 (los pesos editados quedan off-grid y redondean distinto).
2. **El clip simple `q4-aware` no supera a `bf16-naive`** (pierde más en holdout: 0.900 vs 0.850, y
   casi empata en KL).
3. **Pisos reales del KL** (hallazgo, no umbral congelado): **~0.02 bf16 / ~0.06 Q4**. El techo
   `max_kl = 0.01` de `schemas.py` queda como **referencia estricta**: la edición que mueve holdout
   25 puntos (0.750) exige KL 0.0184 (bf16) / 0.0547 (Q4), por encima de ese techo.

## 7. Requisitos del gate

- Evaluar **siempre el artefacto cuantizado final `Q4(W1)`**, nunca solo el peso bf16 intermedio.
- Reportar la **tabla A/B** (bf16 vs Q4) y el KL contra `Q4(W0)`, no contra `W0` en bf16 (aislar el
  drift de la cirugía del ruido base de cuantizar).
- Fijar `max_kl` **por representación** (bf16 y Q4 tienen pisos distintos); hoy `0.01` es
  estrictamente de referencia.

## 8. Pendiente antes de cirugía en incidentes reales

1. **Verificador específico por tipo de incidente** — hoy `verifier.py` cubre solo JSON estricto; un
   incidente de contaminación/tamper requiere su propio verificador (no reutilizar el de JSON).
2. **Prueba de recuperación adversarial** — el `W1` debe resistir **paráfrasis** del prompt y
   **fine-tune corto** sobre el defecto (no solo el `holdout` de la cirugía), antes de considerarlo
   `REMEDIATED`.
