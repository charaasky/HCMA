# PoC cross-domain de canal lateral de cache — diseño

Estado: **diseño** (no implementado). Cierra el último hueco experimental del frente
"aislamiento" (#179): el baseline `sidechannel_flush_reload.py` confirmó que el canal de cache es
**observable en self-observation**, pero **no** demuestra fuga entre dominios de confianza. Este
documento especifica cómo probar esa fuga.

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

## 5. Escenario B — Prime+Probe guest↔host (diseño)

Sin páginas compartidas, el guest solo comparte **L3** con el host. El attacker (guest) usa su
propio buffer (Prime+Probe):
1. **Prime**: llenar un buffer que cubra los sets de L3.
2. El **victim (host)** accede un canario → evicción en un set.
3. **Probe**: el attacker mide qué set quedó más lento → infiere el acceso del victim.

Requisitos adicionales: geometría de L3 (sets/ways/slicing de la LLC de Zen 3), pinning de cores,
y control de ruido/SMT. Es un proyecto en sí; se especifica aparte cuando A esté cerrado.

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

Implementar **escenario A** como `test_sidechannel_crossdomain_bwrap.py` (victim host + attacker
`run_sandboxed`), con canario sintético y las condiciones de §6. B queda como follow-up.
