# PoC cross-domain de canal lateral de cache — diseño y estado

Estado: **escenario A implementado y verificado** (`sidechannel_crossdomain_bwrap.py`); escenario B
sigue como diseño. Cierra el último hueco experimental del frente "aislamiento" (#179).

## 1. Objetivo y alcance

Demostrar que un proceso en un **dominio no confiable** (bwrap o guest Firecracker) puede observar,
vía cache timing, el acceso a un **canario sintético** que hace un proceso en **otro dominio**
(host), recuperando el valor del canario por encima del azar.

- **Canario sintético** (no secretos reales), registrando condiciones de validez.
- **Alcance limitado**: resultado válido solo para este host y esta configuración; no se extrapola.
- Resultado a conservar como evidencia **independiente** de los otros dos tipos (capacidad de
  explotación / eficacia de una mitigación / regresión) — §8.

## 2. Prerequisito (ya hecho)

`architecture/scripts/sidechannel_flush_reload.py` (Flush+Reload self-observation) fija el baseline
de que el canal existe en este host. Este diseño **reusa** el mismo primitivo C (`clflush`+`rdtscp`)
pero lo parte en **dos procesos en dominios distintos**.

## 3. Dos escenarios, por tipo de frontera

| Frontera | Comparten | Canal | Costo |
|---|---|---|---|
| **A. bwrap ↔ host** | páginas físicas de libc (vía `--ro-bind /usr /usr`) | Flush+Reload | bajo |
| **B. guest Firecracker ↔ host** | solo L3 (sin páginas compartidas) | Prime+Probe | alto |

**Empezar por A** (barato, y directamente relevante: `run_sandboxed()` ya ro-bindea `/usr`, o sea
libc). **B** es el follow-up pesado (requiere geometría de cache y pinning).

## 4. Escenario A — Flush+Reload bwrap↔host (diseño detallado)

### 4.1 Hecho habilitante

`run_sandboxed()` monta `--ro-bind /usr /usr` y `/lib`, `/lib64`. Por tanto, un proceso **dentro**
de bwrap y un proceso **en el host** mapean las **mismas páginas físicas** de `libc.so.6`. Flushear
una línea de libc desde bwrap invalida esa línea para ambos; el reload timeado revela si el host la
re-cargó (victim la tocó).

### 4.2 Roles

- **Victim (host)**: proceso que, según el bit del canario, invoca una función objetivo de libc
  (p. ej. `puts`) o no hace nada. Es el "secreto" sintético.
- **Attacker (bwrap)**: corre vía `run_sandboxed()`; flushea la línea de la función objetivo y mide
  el reload. `rápido` = victim tocó (bit 1), `lento` = no tocó (bit 0).

### 4.3 Sincronización (sin red — bwrap no tiene net)

Ambos procesos corren en el mismo reloj físico. Sincronización por **cadencia fija**:
- El victim hace su acceso (o no) en cada ventana de `T` ms.
- El attacker, en fase, flushea → espera `T/2` → mide reload.
- El orquestador (Python) lanza ambos y fija `T`; sin IPC (bwrap no comparte `/dev/shm` con el host
  salvo que se ro-bindee explícitamente — no se hace).

Alternativa más robusta (opcional): coordinar con un **archivo de turno** en el `run_dir` (bind a
`/work`), que ambos leen/escriben; pero eso amplía la superficie, así que el PoC inicial usa cadencia.

### 4.4 Esqueleto (attacker, dentro de bwrap)

```c
// resolve &puts via dlopen/dlsym o un offset fijo de libc (PIE => dlsym)
void *target = dlsym(RTLD_DEFAULT, "puts");
for (trial) {
    clflush(target);            // invalida la línea en AMBOS dominios
    mfence();
    spin(T/2);                  // ventana donde el victim puede tocar 'target'
    uint64_t d = reload(target); // rápido => victim accedió
    hits += (d < threshold);
}
```

### 4.5 Criterio de aceptación (escenario A)

- Bit recovery **>> azar** (50% por bit): p. ej. ≥ 80% de bits correctos sobre N trials, con
  condiciones de validez registradas (CPU/microcódigo/kernel/SMT/pinning).
- Si el resultado es indistinguible del azar, **no** se concluye "no hay canal" (PoC negativo ≠
  ausencia, §8): se reporta "no reproducible en estas condiciones".

## 5. Escenario B — Prime+Probe guest↔host (diseño + hallazgos de factibilidad)

Sin páginas compartidas, el guest solo comparte **L3** con el host. El attacker (guest) usa su
propio buffer (Prime+Probe):
1. **Prime**: llenar un buffer que cubra los sets de L3.
2. El **victim (host)** accede un canario → evicción en un set.
3. **Probe**: el attacker mide qué set quedó más lento → infiere el acceso del victim.

Requisitos adicionales: geometría de L3 (sets/ways/slicing de la LLC de Zen 3), pinning de cores,
y control de ruido/SMT.

**Hallazgos de factibilidad (medidos 2026-12-15, no asumidos):**
- **Contención L3 naïve (host↔host) ≈ 10 ciclos** (79 idle vs 89 con hammer de 32MB). Un orden de
  magnitud más débil que Flush+Reload (395 ciclos). La contención por ocupación es una señal
  **gradual**, no binaria (hit vs miss), así que no sirve para recuperar un canario sin eviction set.
- **El guest no tiene primitivo de timing preciso** (resuelto, prerequisito 1): `rootfs-lean` trae
  busybox + python3 + Lean, **sin gcc**. Solución: binario C **estático** `sidechannel_probe` (rdtsc)
  compilado en el build e instalado en el guest.

**Geometría de cache caracterizada (host):** L3 = **8 MiB, 16-way, 64B líneas → 8192 sets, 4 slices**
(4 cores), THP `always`. Curva de latencia: L1 ~76, L2 ~90, L3 ~106-270, DRAM ~350-400 ciclos.

**Eviction set: CONSTRUÍDO y validado.** Reducción por halving (group testing) sobre un pool de 8MB
encontró 16 direcciones que evacuan el target con **100/100 fiabilidad**, sin conocer el slice hashing.

**Calibración PMU (medida 2026-12-15, `perf` + contadores):**
- El contador **`l2_cache_req_stat.ic_dc_miss_in_l2` distingue L2 de L3/RAM de forma DEFINITIVA**:
  buffer 256K → **52K misses (2.6%)**; buffer 4M → **1.82M misses (91%)**; buffer 32M → 2.24M misses.
  Esto **explica el fallo del Prime+Probe**: mi eviction set (16 líneas = 1KB) cabe en L1/L2, así que el
  `probe` relee de L1/L2 y NUNCA mide L3. Para medir L3, el buffer del probe debe **exceder L2 (512K)**
  → monitorear ~512+ sets a la vez.
- El contador **de miss de L3 (`amd_l3` PMU) NO está expuesto** por este kernel de `perf` (tanto los
  eventos nombrados `l3_cache_accesses`/`l3_misses` como los raw `amd_l3/event=N/` fallan con "not
  supported"). Para L3 vs RAM hay que usar latencia (que se solapa), no contador.

**Prime+Probe de un solo set: NO funciona en Zen 3.** Dos intentos medidos: (a) prime inclusivo
clásico → **0/100 señal**; (b) víctima-cache-aware (prime E + flush L2 con dummy 4MB + probe) →
**7/150 vs 4/150 ≈ ruido**. El `prime` deja las líneas del eviction set residentes en L1/L2 y el
`probe` las relee de ahí, enmascarando la evicción de L3. Consistente con que la **L3 de Zen 3 es
víctima** (la L2 es la primaria; la L3 se puebla con víctimas de L2), no inclusiva como Intel.

**Detección cross-domain (medida 2026-12-15, validación estadística):** la contención guest↔host
**SÍ se detecta**. 15 muestras por condición, **distribuciones no solapadas**: idle med **70** (69-72)
vs guest martillando 32MB med **90** (85-97) = **+20 ciclos**. Control negativo: martillo **host** en
otro núcleo (mismo LLC) da med **87** (87-91) = +17 ciclos → confirma que la señal es **contención de
L3 compartida**, no ruido de scheduler/frecuencia. Es ~20x más débil que el canal bwrap→host
Flush+Reload (395 ciclos), pero es una **detección preliminar consistente**, no una extracción de
información. La recuperación de canario (Prime+Probe multi-set) sigue sin reproducirse.

**Experimento CAT (AMD QoS) vs contención (medido 2026-12-15):** partición de vías de L3 con
`resctrl` (`host=00ff`, `guest=ff00`), probe de 1MB (sin confundido de capacidad). Resultados:
IDLE 107 · CONTROL (probe en 00ff, sin hammer) 114 · **PARTITIONED (hammer ff00 + probe 00ff) 228** ·
BASELINE (ambos ffff) 420. **CAT da `CAPACITY_ISOLATION`** (+306→+114, ~2.7x de reducción) pero **NO
`TIMING_ISOLATION`** (residual +114 ciclos por controlador de memoria/interconexión compartidos).
Para VCS: la partición de vías mitiga capacidad, no timing — el límite es de hardware, no de API.

**Interpretación (honesta, §8):** esto es un resultado **NEGATIVO** — el Prime+Probe estándar no se
reproduce en este hardware. **NO** demuestra ausencia de canal (un PoC que no logra explotar no
demuestra que esté mitigado, §8); demuestra que las técnicas estándar (diseñadas para L3 inclusiva
de Intel) no se trasladan directo a la L3 víctima de Zen 3. La víctima-cache es defense-in-depth
(hace el canal más difícil), pero el riesgo residual queda documentado, no "descartado".

**Estado de los prerequisitos:**
1. ✅ **Timing en el guest**: resuelto — binario C estático `sidechannel_probe` (rdtsc) en `rootfs-lean`
   + re-pin `LEAN_IMAGE_SHA256=dfaa9876` (validado en el guest, avg 88 ciclos).
2. ⏳ **Eviction set**: CONSTRUÍDO (100/100), pero el **Prime+Probe de un solo set no funciona en Zen 3**
   (víctima cache). Falta un Prime+Probe **víctima-cache-aware**: llenar L3 forzando evicciones de L2
   (acceder >L2 por set monitoreado), no el prime clásico inclusivo. Y para cross-domain, **set
   alignment** guest↔host.

## 6. Condiciones de validez (común a ambos)

Registrar siempre: modelo/revisión de CPU, microcódigo, kernel, SMT (on/off), pinning de cores,
topología LLC, y versión/límites del PoC. Ver criterios de cierre de §8.

## 7. Limitaciones honestas

- **Ruido alto** (ya medido en el baseline: 10–93%). Requiere N trials + mediana, y umbral
  estadístico, no un threshold fijo optimista.
- **SMT**: el host tiene 8 threads; para medición limpia conviene pinear victim/attacker a núcleos
  distintos del mismo CCX (comparten L3) y, si hace falta, `isolcpus` o SMT off.
- **Hardware-específico**: el resultado no se extrapola a otro host (alcance limitado, §8).

## 8. Siguiente paso

✅ **Escenario A implementado y verificado**: `sidechannel_crossdomain_bwrap.py` (victim host +
attacker `run_sandboxed`, Flush+Reload vía `puts` de libc compartida). Resultado: gap 395 ciclos
(bit1=114 vs bit0=509), canal cross-domain **observable**.

⏳ **Escenario B (guest↔host) bloqueado** en dos prerequisitos concretos (ver §5): (1) binario C
con `rdtsc` dentro del `rootfs-lean` (rebuild + re-pin de `LEAN_IMAGE_SHA256`); (2) eviction set +
set mapping de la LLC de Zen 3 (la contención naïve da ~10 ciclos, insuficiente). No se finge un
PoC que no se puede medir todavía.
