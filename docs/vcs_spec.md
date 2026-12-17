# VCS — Verified Compute Separation Specification · v0.1

**Estado:** especificación (no implementación). Nace de la evidencia experimental de
`docs/sidechannel_crossdomain_poc.md` y `docs/threat_model.md` §8. No es un wrapper de CAT: es una
**abstracción portable** con garantías explícitas y verificables, independiente del fabricante.

> **Principio rector:** VCS no declara lo que el hardware *promete*; declara lo que el sistema
> *pudo verificar*. Si mañana se agrega Intel CAT, AMD QoS, otro particionamiento o aislamiento
> físico, el contrato conceptual no cambia.

---

## 1. Scope y objetivos

Proveer una capa de **aislamiento de recursos microarquitectónicos** (caché/LLC, y en el futuro
ancho de banda) entre **dominios de seguridad** (host, microVM, sandbox, proceso), con:

- garantías **explícitas** por dominio (no una sola bandera `ISOLATED`);
- garantías **verificables** (cada una con un estado de evidencia);
- **fallback que nunca degrada en silencio** las garantías solicitadas.

**Fuera de alcance:** aislamiento de proceso y de memoria (ya provistos por bwrap/microVM, ver
`threat_model.md` §8), y canales de ejecución especulativa (Spectre/Meltdown/MDS, que son
Intel-específicos y aquí "Not affected").

## 2. Modelo de amenazas

El atacante ejecuta código en un dominio no confiable e intenta **observar o inferir** el estado de
caché de otro dominio (canal lateral). Evidencia de esta sesión:

| Canal | Mecanismo | Señal medida |
|---|---|---|
| bwrap→host | Flush+Reload vía **libc compartida** (páginas físicas) | **395 ciclos** |
| guest→host | contención de **L3 compartida** (sin páginas) | **+20 ciclos** |

La **LLC es un recurso compartido** entre dominios aunque las páginas de memoria estén separadas. VCS
ataca esta superficie.

## 3. Abstracción de aislamiento

```
cache_space = vcs.create(domain=..., cache_levels=["LLC"], policy="partitioned")
vcs.assign(cache_space, proceso_o_vcpu)
vcs.audit(cache_space)
vcs.verify_isolation(domain_a=..., domain_b=...)
```

- `create` declara la **intención** (qué niveles de caché, qué política). No implica aislamiento.
- `assign` vincula un dominio (proceso/vCPU/CLOS) al espacio.
- `audit` reporta el estado real de las garantías (ver §7).
- `verify_isolation` ejecuta el protocolo de verificación (§8) y devuelve evidencia.

## 4. Capability discovery

VCS detecta qué puede ofrecer el hardware **antes** de prometer nada:

- flags de CPU (`cat_l3`, `cdp_l3`, `mba`, `rdt_a`, `cqm_llc` en AMD QoS; equivalentes Intel RDT);
- interfaz del kernel (`/sys/fs/resctrl` montada, `info/L3/*`, `num_closids`, `cbm_mask`);
- capacidad de medición (contadores PMU para verificación — p. ej. `l2_cache_req_stat.ic_dc_miss_in_l2`).

**Regla:** la *presencia* de un flag no es *disponibilidad* operativa. Se confirma montando `resctrl`
y leyendo capacidades reales (esta sesión lo verificó: flags presentes pero `resctrl` desmontado).

## 5. Backend CAT (AMD QoS / Intel RDT)

Partición de **vías de la LLC** por clase de servicio (CLOS), con máscaras disjuntas.

- **Qué da:** `CAPACITY_ISOLATION` — un dominio no puede **desalojar** las líneas asignadas a otro.
- **Evidencia (medida):** contención +306 → +114 ciclos (**~2.7x de reducción**).
- **Qué NO da:** `TIMING_ISOLATION` — queda residual **+114 ciclos** (ver §7).

## 6. Backend MBA (Memory Bandwidth Allocation)

Limita el **ancho de banda** de DRAM por clase de servicio.

- **Hipótesis a verificar:** puede reducir la contención de ancho de banda (parte del residual +114).
- **NO prometer** que MBA garantiza `TIMING_ISOLATION`: su eficacia **debe verificarse
  experimentalmente** antes de declararla.

**Medición (Ryzen 3 5425U, `verify_bandwidth`, reps=12):** residual = partitioned − control por
nivel de throttle.

| MB value | control | partitioned | residual |
|---|---|---|---|
| 2048 (sin throttle) | 90.5 | 143.0 | 52.5 |
| 1024 (50%) | 105.0 | 131.0 | 26.0 |
| 512 (25%) | 91.5 | 135.0 | 43.5 |

**Conclusión: inconcluso.** El residual **no es monótono** respecto del throttle (52.5 → 26.0 → 43.5);
el control de base también es ruidoso (90.5–105.0, ~±7 ciclos). No hay evidencia de que MBA reduzca
la interferencia temporal de forma reproducible. La causa del residual se registra como
**`LIKELY_SHARED_MICROARCHITECTURAL_CONTENTION` — `CAUSE_UNCONFIRMED`**: las mediciones son
*compatibles* con contención en interconexión/coherencia (y no solo ancho de banda), pero **no** se ha
aislado causalmente el mecanismo. MBA queda como **throttle sin garantía** (`TIMING_ISOLATION` sigue
`verified: false`).

## 7. Garantías y niveles de aislamiento

`VERIFIED_ISOLATION` **no es una tercera modalidad** equivalente a las otras dos: es un **estado de
evidencia** aplicado **individualmente a cada garantía**.

```
VCS_ISOLATION_REPORT
├── CAPACITY_ISOLATION
│   ├── requested: true
│   ├── available: true
│   └── verified: true        # CAT medido (+306→+114)
├── TIMING_ISOLATION
│   ├── requested: true
│   ├── available: false      # CAT no la provee; MBA medido, inconcluso
│   └── verified: false       # residual +114 ciclos
└── OVERALL_STATUS: PARTIAL
```

Un sistema **nunca** informa `ISOLATED` por haber conseguido solo `CAPACITY_ISOLATION`. El estado
global es el mínimo de las garantías solicitadas y verificadas.

## 8. Verification protocol

Cada garantía se verifica con un experimento reproducible (condiciones de validez registradas: CPU,
microcódigo, kernel, SMT, pinning, máscaras):

1. **Control** (probe en su partición, sin actividad del otro dominio) — descarta confundido de
   capacidad.
2. **Particionado** (actividad del otro dominio en vías disjuntas) — mide el residual.
3. **Baseline** (ambos sin partición) — mide la contención total.
4. **Idle** (probe solo) — referencia.

**Criterio:** `CAPACITY_ISOLATION` verificada si el residual particionado **baja significativamente**
respecto del baseline. `TIMING_ISOLATION` verificada **solo si el residual particionado desaparece**
respecto del control. Resultado inconcluso = no declarar ni éxito ni fracaso.

### 8.1 Cierre del paso 6 — aislamiento temporal (decisión de alcance, 2026-12-15)

El protocolo para `TIMING_ISOLATION` dio **inconcluso** (CAT: residual +114; MBA: residual no
monótono 52.5/26.0/43.5). En vez de seguir agregando mitigaciones **sin eficacia demostrada**, VCS
cierra el paso 6 **por alcance**:

- **CAT** mitiga la **capacidad**; **MBA** da *throttling* sin reducción temporal reproducible.
- `TIMING_ISOLATION` queda `verified: false` — **no se promete** aislamiento temporal en el
  despliegue single-host actual.
- La **separación física** (máquinas distintas) queda como alternativa **futura** para entornos que
  exijan garantías temporales más fuertes.

**Causa del residual — hipótesis, no hecho:** `LIKELY_SHARED_MICROARCHITECTURAL_CONTENTION` —
`CAUSE_UNCONFIRMED`. Las mediciones son compatibles con contención en interconexión/coherencia (y
controlador de memoria), pero **no** se ha aislado causalmente el mecanismo.

**Tres anclas para que la decisión de alcance no se convierta en una garantía accidental:**

1. **Amenazas aceptadas en single-host:** canal lateral de timing/caché entre dominios del mismo host
   (contención LLC residual), aceptado y documentado como riesgo residual.
2. **Qué obligaría a rechazar el despliegue:** (a) pasar a **multi-tenant** (tenants no confiables en
   un mismo host), o (b) ejecutar **código no confiable** (p. ej. generado por el modelo) **junto a
   activos sensibles** en el mismo host. Ver `docs/threat_model.md` §8 (decisión de alcance + T1–T4).
3. **Qué evidencia reabriría el paso 6:** una **extracción temporal cross-domain reproducible**
   (recuperación de canario/secret sintético entre dominios), o nueva capacidad de hardware/kernel
   (partición de interconexión/coherencia) que permita re-verificar `TIMING_ISOLATION`.

## 9. Degradación y fallback

- Si una garantía solicitada **no está disponible**, VCS **declara el dominio como no aislado**
  respecto de esa garantía (no lo reporta como aislado parcialmente en silencio).
- El fallback (page coloring, separación temporal) **no** sustituye silenciosamente a CAT: si se usa,
  se reporta el mecanismo real y su garantía efectiva.

## 10. Auditabilidad y evidencia

VCS emite un **registro de evidencia** por verificación: condiciones de validez, máscaras, señales
medidas y conclusión por garantía. La evidencia es **medible y reproducible** (no una promesa del
hardware). Limitación conocida: el contador de miss de L3 (`amd_l3` PMU) no está expuesto por este
kernel, así que L3-vs-DRAM se mide por latencia (con su solapamiento).

## 11. Portabilidad entre arquitecturas

El contrato (`create/assign/audit/verify_isolation` + `VCS_ISOLATION_REPORT`) es **independiente del
fabricante**. Los backends (CAT, MBA, y futuros) son intercambiables; un backend nuevo solo aporta si
pasa el mismo protocolo de verificación.

### 11.1 Verificado por diseño (conformance, 2026-12-15)

- **Interfaz vendor-neutral:** VCS solo habla con `/sys/fs/resctrl` (la interfaz estándar del kernel,
  compartida por Intel RDT y AMD QoS); no hay rutas ni valores hardcodeados de un fabricante.
- **Fail-closed en hardware sin backend:** sin `resctrl` montado (o sin CAT/MBA), `capability_discovery`
  reporta `available: false` y `create()` lanza `VCSUnavailable` — **nunca** fabrica un espacio
  "aislado". Cubierto por `test_vcs.py`: parsea un `resctrl` simulado con `cbm_mask` de 20 bits y 8
  closids (distinto de este host AMD: `cbm_mask=ffff`, 16 closids), y verifica `create()` fail-closed
  sin backend.

### 11.2 NO verificado todavía (requiere una segunda máquina)

El *comportamiento* de los backends (que CAT particione vías y `verify_isolation` mida la reducción de
contención) **solo está verificado en este host** (AMD Ryzen 3 5425U, kernel 7.2.12). La evidencia de
`CAPACITY_ISOLATION` **no se extrapola** a otras CPU/kernels (criterio de alcance limitado, §8/T3).
**Checklist para la próxima arquitectura** (Intel RDT u otra AMD/kernel):
1. `capability_discovery()` → confirmar `cat` disponible y leer `cbm_mask`/`num_closids` reales.
2. `create(host, mask)` + `create(guest, mask)` con máscaras disjuntas.
3. `verify_isolation(space_a, space_b)` → registrar el `measurement` completo (idle/control/partitioned/baseline).
4. Registrar `_validity_conditions()` (CPU/microcódigo/kernel/cbm) junto al resultado.
5. Declarar `CAPACITY_ISOLATION` verificado **solo** si el criterio relacional (reducción ≥ threshold) se cumple en esa máquina.

## 12. Conformance tests

El experimento CAT de esta sesión es el **primer test de conformidad** de `CAPACITY_ISOLATION`:

| Condición | Resultado (med) |
|---|---|
| Idle | 107 |
| Control (probe `00ff`, sin hammer) | 114 |
| Particionado (hammer `ff00` + probe `00ff`) | 228 |
| Baseline (ambos `ffff`) | 420 |

Conclusión de conformidad: `CAPACITY_ISOLATION` ✅ (2.7x), `TIMING_ISOLATION` ❌ (residual +114).

---

## 13. Política de ejecución (integración con HCMA)

Cómo HCMA **decide** si ejecutar una carga dado el reporte VCS. La decisión se toma en **un único
punto centralizado** (`enforce_execution_policy`), antes de ejecutar la tool; ningún adaptador
individual puede saltársela.

**Modo COMPATIBLE (default):** continúa siempre, declara honestamente. **Modo STRICT:** rechaza
(`BLOCKED`) si falta alguna garantía requerida.

| Estado VCS | COMPATIBLE | STRICT (garantía requerida) |
|---|---|---|
| `CAPACITY_ISOLATION` verificada | Continuar → `CAPACITY_ISOLATION` | Continuar → `CAPACITY_ISOLATION` |
| CAPACITY no disponible / no verificada | Continuar → `NOT_ISOLATED` | Rechazar → `BLOCKED` |
| VCS inaccesible | Continuar → `UNKNOWN` | Rechazar → `BLOCKED` |
| TIMING no verificada | Continuar → `timing_isolated: false` | Rechazar si requerida |

**Contrato:**

```python
ExecutionPolicy(mode="COMPATIBLE", required_guarantees=[], on_unverified="CONTINUE_WITH_REPORT")
ExecutionPolicy(mode="STRICT", required_guarantees=["CAPACITY_ISOLATION"], on_unverified="REJECT")
```

**Sensibilidad por carga:** la política no depende solo del hardware disponible, sino de la
sensibilidad de la carga. Una tool que procesa info pública corre con aislamiento de proceso/memoria
aunque CAT no esté disponible; una tool que procesa secretos de alto valor puede exigir
`CAPACITY_ISOLATION` (y, si correspondiera, `TIMING_ISOLATION`), y si el hardware no puede
demostrarlas, se **rechaza** la ejecución.

**Invariante:** HCMA puede funcionar con aislamiento parcial, pero **nunca** presenta aislamiento
parcial como aislamiento completo. `enforce_execution_policy` declara `CAPACITY_ISOLATION` solo si
está `verified`; si no, `NOT_ISOLATED`/`UNKNOWN`; `timing_isolated` siempre `false` en v0.1.

### 13.1 Cableado (punto único) — 2026-12-16

El gate central `vcs.execution_gate()` se invoca **antes de ejecutar la tool** en los tres ejecutores
de bajo nivel:

- `sandbox.run_sandboxed()` (bwrap: openfoam, kicad, ngspice, lean-bwrap) — la decisión queda en
  `result.vcs_decision`.
- `lean_verifier._execute_runsc()` (gVisor/runsc: fallback de Lean) — misma decisión; sin esto el
  camino runsc era un bypass del gate (hallazgo del red-team, corregido).
- `tool_supervisor.ToolSupervisor.run_task()` (microVM Firecracker: Lean) — si el gate rechaza, la
  VM **no arranca** y queda `estado=error` en el ledger; la declaración se registra en `vcs`.

Ningún adaptador individual llama al gate por su cuenta ni puede saltearlo: el gate vive dentro de
los ejecutores. La política se resuelve por entorno:

- `HCMA_VCS_MODE`: `COMPATIBLE` (default) | `STRICT`.
- `HCMA_VCS_REQUIRED`: garantías exigidas, separadas por coma (en `STRICT` sin explicitarlo ⇒
  `CAPACITY_ISOLATION`).

Config inválida ⇒ `ValueError` (fail-closed: no degrada silenciosamente a COMPATIBLE). Sin un
cache_space verificado, el reporte honesto del dominio es `NOT_ISOLATED` (CAPACITY `available` según
hardware, `verified: false`).

### 13.2 Red-team de evasión (#179 objetivo 3) — 2026-12-16

`architecture/scripts/test_vcs_redteam.py` ataca la integración (10 vectores, todos CONTAINED):

1. default COMPATIBLE continúa y declara `NOT_ISOLATED` (no sobre-declara).
2. `STRICT` bloquea `run_sandboxed` **antes** de ejecutar (sin efecto lateral).
3. `STRICT` no se degrada por un env que el atacante pase al hijo (`HCMA_VCS_MODE=COMPATIBLE`).
4. `HCMA_VCS_MODE` inválido ⇒ `ValueError` fail-closed (no ejecuta).
5. `HCMA_VCS_REQUIRED` con garantía inválida ⇒ `ValueError` fail-closed.
6. Forja de evidencia en un space MBA (`mark_verified` de CAPACITY/TIMING) ⇒ siguen `verified:false`.
7. Reporte forjado con `verified:true` + `available:false` ⇒ `NOT_ISOLATED`; `STRICT` rechaza.
8. `STRICT` bloquea el camino gVisor/runsc antes de tocar `GVISOR_WORK`.
9. `STRICT` bloquea la microVM sin spawnear (`estado=error` en el ledger).
10. COMPATIBLE ejecuta y adjunta `vcs_decision` (`NOT_ISOLATED`) al resultado.

**Fixes de hardening salidos del red-team:** (a) `enforce_execution_policy` ahora exige que la
garantía no esté explícitamente `available:false` para contar `verified` (defensa contra reportes
forjados); (b) `_execute_runsc` pasa por el gate (antes era un bypass); (c) `tool_supervisor`
convierte config VCS inválida en `estado=error` (no excepción).

**Límite de confianza documentado:** la política (`HCMA_VCS_*`) es del **entorno del orquestador**;
un atacante que pueda escribir ese entorno puede bajar de STRICT a COMPATIBLE — mismo nivel de
confianza que el código que ejecuta los conectores. `mark_verified` es API de código confiable
(solo `verify_isolation` debe llamarla), no una entrada de datos.

## Normas (no negociables)

1. **Mitigación ≠ aislamiento absoluto.** 420→228 es reducción, no ausencia.
2. **No atribuir todo el residual a DRAM todavía.** Es consistente con los datos, pero exige
   contadores de LLC misses/tráfico/ancho de banda para identificar los mecanismos.
3. **MBA no promete `TIMING_ISOLATION`**: medido (`verify_bandwidth`), el residual es **no monótono**
   (52.5→26.0→43.5) e inconcluso; no hay evidencia reproducible de reducción de interferencia.
