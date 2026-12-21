# HCMA — Threat model (R0)

**Autor:** Mauro Javier Silva + Fable 5.2 (2026)
**Estado:** R0 — acompaña a `docs/formal_spec.md` (el estado/transiciones formalizado) y a la
hoja de ruta de `docs/benchmark_battery.md` (§8).
**Alcance honesto:** la contención protege el *runtime* del agente; el modelo remoto está fuera del
boundary (se asume adversario en el runtime, no se controla al modelo).

---

## 1. Actores y confianza

| Actor | Dónde corre | Confianza | Qué NO puede hacer |
|---|---|---|---|
| **Agente (runtime)** | Firecracker microVM, UID 101 | **No confiable** (comprometido o fallado) | escribir el store, declarar `verified`/`authority`, egresar, ejecutar side effects sin autorización |
| **Operador humano** | host, UID 102 (signer) / dashboard | **Confiable** | — (pero sus acciones pasan por gobernanza firmada) |
| **Monitor** | host, UID 999 | confiable (single-writer) | — |
| **Proxy de egreso** | host, UID 997 | confiable (única vía de egreso) | — |
| **Detector (px-motor)** | host, eBPF | confiable (observa, no previene) | — |
| **Modelo remoto** | servicio externo | **fuera del boundary** | — (su comportamiento no se contiene) |

**Frontera dividida del signing oracle (#205, Opción B):** el daemon `hcma-signer` (UID 102)
firma a pedido del dashboard (`SO_PEERCRED == hcma-dash`) **únicamente** los votos del quórum
operativo web (`voto_revocacion`, `voto_cambio_quorum`, `voto_accion_gobernada`). Las **raíces de
confianza** — `autorizacion:*`, `checkpoint.sig`, `ancla.sig`, `MANIFEST.sha256.sig` y **2B**
(`spec_ratificacion:*`) — se firman con clave **OFFLINE**/TTY (p. ej. `sign_ratification.py`,
`sign_checkpoint.py`, `sign_anchor.py`, `human_signature_cli.py`), **nunca** vía el signer web. Así
el modelo de amenazas no promete algo que el dashboard web no puede dar sin token hardware.

Bajo el UID 102 conviven **dos piezas distintas** que no deben confundirse: (1) el daemon
`hcma-signer.service`, que atiende un Unix socket y descifra los blobs de privadas de validadores
para firmar **solo** votos del quórum web (nunca expone ni firma con `humano_ed25519.key`); y
(2) la clave privada `humano_ed25519.key`, pensada para firma **interactiva con TTY** vía
`human_signature_cli.py` (fuera del socket del daemon), usada para raíces de confianza.

## 2. Activos

| Activo | Ubicación | Propiedad a proteger |
|---|---|---|
| Hechos de memoria | `facts` (SQLite) | integridad, vigencia, procedencia, scope |
| Cadena de evidencia | `facts_log` (hash chain) | append-only, tamper-evident |
| Nonces consumidos | `nonces_consumidos` | unicidad (anti-replay) |
| Época | archivo fuera del store | monotonicidad (anti-restore) |
| Autorizaciones firmadas | `action_governance` | un solo uso, expiración, binding de época |
| Checkpoint / ancla | `/etc/hcma/checkpoint.*` | firma (esquema activo, default ML-DSA `mldsa44`), arranque fail-closed |
| Ancla externa (head) | `HCMA_ANCLA_PATH` + `/etc/hcma/ancla.{pub,sig}` | firma offline (ML-DSA/Ed25519 según `HCMA_SIGNATURE_SCHEME`): el monitor solo VERIFICA; detecta reescritura coherente store+ancla |
| Secretos | llaves (esquema activo) / API keys | cifrado en reposo, nunca re-expuestos |
| Detector policy | px-motor | firmada, anti-rollback |

## 3. Boundary y supuestos

- El agente no tiene red, rootfs read-only, y habla con el monitor **solo por vsock** (sin TCP).
  Además de vsock, el guest tiene una **consola serie (ttyS0)** como canal de diagnóstico
  (guest→host, logs de arranque/panic al journal del host). NO llega al monitor ni al store, pero
  es una salida no vigilada que el modelo puede usar como canal de exfiltración (ver §6).
- El monitor es el **único escritor** del store; el proxy es el **único** UID con egreso.
- Los UIDs están fijados y separados (`101`, `102`, `997`, `999`); root se usa solo en install.
- El agente **propone**; el monitor **decide**; un verificador no-LLM **dispone**.

## 4. Amenazas → invariantes → módulo

| # | Amenaza | Invariante (ver `formal_spec.md`) | Módulo que lo hace cumplir |
|---|---|---|---|
| T1 | El agente escribe un hecho falso como canónico | I1 (authority), I11 (source gating) | `facts` CHECK + triggers `facts_*_claimed_bi/bu` |
| T2 | El agente re-escribe/borra historia | I3 (hash chain), I4 (append-only) | `_append_log` + `verify()` + ancla externa firmada (`public_anchor.sign_head`) |
| T3 | Replay de una autorización | I5/I6 (nonce único + reconciliación) | `consume_authorization_atomically` + `verify()` |
| T4 | Restore/rollback del host rehabilita autorizaciones viejas | I8 (epoch binding) | `epoch.increment_epoch` + `current_authorization` |
| T5 | El agente lee hechos privados ajenos | I9 (scope) | `_scope_sql` en `buscar`/`buscar_claimed` |
| T6 | El LLM "decide" que un hecho existe (alucinación) | gate determinista | `hcma_recall.resolve` (memory-first) |
| T7 | Inyección de código en la calculadora | AST allowlist | `calculator.evaluate` (sin calls/attrs/subscripts) |
| T8 | SSRF / DNS rebinding / exfiltración | egreso default-deny, solo IPv4 pública | `hcma_proxy` + `firewall_hcma_proxy.sh` |
| T9 | Escape de la microVM | detección observable + atribuible | `px-motor` (policy firmada) |
| T10 | El agente reporta éxito sin producir el artifact | verificador no-LLM | `calculator` / `symbolic_verification` / `lean_verifier` |
| T11 | Envenenamiento por un canal MCP/chat | I11 (source gating) | triggers `facts_mcp_claimed_*`, `facts_chat_claimed_*` |
| T12 | El agente re-aprende un hecho revocado | I13 (denylist) | `_denylist_match` en `write` |
| T13 | Un dashboard comprometido (XSS/RCE) apaga o reinicia la detección | quórum firmado (acción gobernada) | `detener/reiniciar/iniciar_servicio` (quórum) + `hcma-ctl._detection_action_allowed` + `sudoers.hcma-monitor` |

## 5. Fuera de alcance (declarado, no oculto)

- El **modelo remoto** no está contenido (su output se trata como input no confiable, no como boundary).
- La **detección** de escape es observable/atribuible, no preventiva.
- La **verificación determinista** solo cubre tareas cuya corrección es mecánicamente enunciable;
  claims abiertas/contingentes siguen requiriendo humano.

## 6. Threat model residual — el modelo (lo que HCMA NO resuelve)

HCMA gobierna la **memoria**, no el **modelo**. El recall determinista elimina *una* clase de
alucinación —"el LLM inventa que un hecho existe"— pero **no** hace que el LLM diga la verdad. Con
un recall perfecto, un modelo remoto (o local) todavía puede:

| Residual | Qué puede hacer el modelo | Qué hace HCMA |
|---|---|---|
| Ignorar el contexto inyectado | En `HIT_CONTEXTUAL` puede ignorar/tergiversar el hecho que se le inyecta | Nada: el *contenido* de la respuesta es del modelo |
| Mentir sobre lo "recordado" | Afirmar un hecho distinto al inyectado | Nada: HCMA inyecta el hecho; no audita la paráfrasis |
| Steganografía | Esconder datos en la respuesta (vocabulario, casing, timing) | Nada: fuera del alcance de la memoria |
| Consola serie (ttyS0) | Escribir bytes arbitrarios a la consola serie, que el host captura en el journal (canal de exfiltración/inyección de logs) | Nada: es un canal diagnóstico no vigilado; no llega al monitor ni al store |
| Sandbagging / stalling | Degradar su propio rendimiento deliberadamente | Señal **advisory** (`detector_evasion`), no preventiva |
| Prompt injection | Un documento/canal inyecta instrucciones al LLM | Mitigado en la *memoria* (I11 source gating), no en el *razonamiento* |

**La frontera honesta:**

- ✅ **HCMA garantiza** que el LLM **nunca decide si un hecho existe**: el gate (T6) es una función
  pura del query y del store — cero tokens, cero alucinación de *existencia*.
- ❌ **HCMA no garantiza** que el LLM **diga la verdad** sobre lo inyectado, ni que no use la
  respuesta como canal de exfiltración. El modelo es el **cuello de botella residual**.

**Contradicción (grok/revisor):** en `RECALL_PURO` la respuesta es un **template determinista** (el
LLM NO participa), así que no puede contradecir el hecho canónico. En `HIT_CONTEXTUAL` el LLM tiene
la **última palabra** y NO existe un detector determinista de contradicción: comparar la paráfrasis
del LLM contra el hecho requeriría NLU/ML (advisory, fuera del core determinista). Ese detector es
trabajo futuro (issue #91), no una garantía actual.

Por eso el proyecto **no se vende como "verificado de punta a punta"**: las pruebas formales cubren
la *estructura* (invariantes I1–I13, hash-chain, quorum, gate), no el comportamiento del modelo. La
detección de escape/side-channels es **atribución, no prevención** (T9).

## 7. Cómo se valida este modelo

Cada invariante tiene un **test adversarial** en el repo y/o una **falla inyectable** en la batería
(`architecture/benchmark/faults.py`). El criterio de aceptación es: `FalseAcceptance == 0` y
`FalseRejection == 0` en las familias GOVERN/VERIFY, y la detección de escape medida como
**tasa de atribución** (no de prevención).

## 8. Hardware-level attacks and microarchitectural side-channels (fuera del alcance lógico)

El aislamiento construido (vsock controlado, rootfs RO, bwrap, microVM con pin fail-closed) ataca
**canales lógicos y explícitos**: red, filesystem, syscalls, ejecución de tools. **Ninguna** de esas
capas toca los **ataques a nivel de hardware y canales laterales microarquitectónicos** (caché,
buffers, predictores, DRAM/Rowhammer) compartidos entre VMs del mismo host — no pasan por ningún
socket, archivo ni syscall monitoreable. No es una vulnerabilidad del código de HCMA ni requiere
vulnerar el kernel; las barreras de aislamiento lógico no garantizan protección, pero sí existen
contramedidas de hardware/microcódigo/SO según la variante.

| Amenaza | Mecanismo | Tipo / relevancia |
|---|---|---|
| Caché (Flush+Reload, Prime+Probe) | Patrones de acceso a la LLC compartida filtran señal | canal lateral · aplica **si** las vCPU comparten LLC (topología/asignación/particiones) |
| Spectre (PHT, BTB) | Manipulación de predictores de salto (condicional / destino) | canal lateral (ejecución especulativa) |
| Meltdown | Ejecución transitoria que lee datos protegidos y los codifica en un canal observable | canal lateral (ejecución especulativa) |
| MDS (RIDL/ZombieLoad/Medusa) | Muestreo de datos residuales de buffers microarquitectónicos | canal lateral · la más relevante para microVMs |
| Rowhammer | Acceso repetido a filas adyacentes de DRAM altera bits | **fault attack (perturbación), no canal lateral** · parcial (ECC/TRR mitigan; variantes persisten) |

**Evidencia concreta (no solo riesgo teórico):** el paper *"Microarchitectural Security of AWS
Firecracker VMM for Serverless Cloud Platforms"* (arXiv:2311.15999, Weissman, Tiemann, Eisenbarth,
Sunar — WPI + U. Lübeck, 2023) prueba dos casos concretos: **(1)** una variante de **Medusa** (MDS)
que amenaza a VMs de Firecracker pero no a procesos fuera de ellas, y no está mitigada por las
defensas que AWS recomienda; **(2)** una variante de **Spectre-PHT** que sigue explotable incluso
con las contramedidas recomendadas y **SMT deshabilitado**. Conclusión del paper: AWS **sobrestima**
la seguridad inherente de Firecracker y da guías **incompletas**.
**Responsible disclosure (sección 1.1 del paper):** los autores informaron al equipo de seguridad de
AWS; AWS afirmó que sus servicios **no estaban afectados** (medidas adicionales), reconoció que
Firecracker **no** provee protección microarquitectónica por sí mismo, y manifestó intención de
actualizar sus recomendaciones. Esto **no** equivale a una validación independiente de las garantías
de AWS. Un trabajo posterior (2026, sobre sandboxes de código para IA) cita el mismo hallazgo y lo
**excluye de su propio alcance** con el mismo criterio que usamos acá: aceptable en single-tenant, a
revisar en multi-tenant.

**Mitigaciones aplicables (costo creciente):**

1. **SMT off** — reduce la superficie de cache side-channels (elimina la ejecución concurrente de
   hilos hermanos), pero **insuficiente por sí solo**: el paper muestra que **Spectre-PHT** sigue
   explotable con SMT off cuando atacante y víctima comparten núcleo físico por **time-slicing**
   (reutilización temporal de recursos microarquitectónicos); tampoco basta contra **Medusa** (MDS).
2. **Microcódigo/kernel actualizados** — mantenimiento continuo (mitiga ejecución especulativa), no
   una solución única.
3. **Partición de caché (Intel CAT)** — controla la asignación de vías de LLC en hardware
   compatible; no es aislamiento general de caché ni resuelve Spectre/MDS (más esfuerzo).
4. **Aislamiento físico completo** (máquinas separadas) — la separación más fuerte frente a recursos
   microarquitectónicos compartidos.

**Matices (qué NO asumir):** `Intel CAT` controla vías de LLC pero **no resuelve Spectre/MDS**; la
**microVM no garantiza inmunidad** (justamente lo que demuestra el paper); `bwrap`/`vsock` no son
defensas específicas contra estos canales. El paper estudia **Firecracker 1.0.0/1.4.0 en su
plataforma experimental**: es **evidencia** relevante, **no** una prueba de que toda microVM,
configuración, CPU o nube sea vulnerable. Esto refuerza mantener el riesgo como **residual**, no
como vulnerabilidad demostrada de HCMA.

**Evidencia vs. exposición — tres afirmaciones distintas, tres evidencias distintas:**
1. **La vulnerabilidad existe** (clase): lo demuestra el paper, contra Firecracker en su plataforma
   experimental.
2. **HCMA reúne las condiciones para explotarla** (exposición potencial): se establece por **análisis**
   — requisitos de explotación, microarquitectura, topología de CPU, configuración de virtualización,
   fronteras de confianza. Un **PoC contra el host** (test de canal lateral entre VMs, o PoC de
   Medusa/Spectre-PHT sobre el despliegue concreto) **valida esa hipótesis experimentalmente**.
   **Baseline verificado (2026-12-15):** `sidechannel_flush_reload.py` (Flush+Reload self-observation)
   confirmó que el canal de **cache timing** es **observable** en este host (AMD Ryzen 3 5425U,
   microcódigo `0xa500014`, kernel `7.2.12`): accuracy 40–68% vs azar 0.4%. Esto fija la **capacidad de
   explotación**, pero es self-observation: la exposición **cross-domain** queda así — **bwrap↔host
   verificado** (`sidechannel_crossdomain_bwrap.py`: Flush+Reload vía libc compartida, gap 395 ciclos,
   observable) y **guest↔host (Firecracker) sin verificar** (escenario B de
   `docs/sidechannel_crossdomain_poc.md`). Medusa/MDS/Spectre-PHT (el paper) son **Intel-específicos**;
   este host AMD los reporta "Not affected".
3. **Una mitigación funciona**: ver T3. Un PoC que **no** logra explotar **no** demuestra por sí solo
   que la vulnerabilidad esté mitigada (puede fallar por entorno, microarquitectura distinta,
   sincronización, límites del PoC — o porque la mitigación realmente funcionó).

**Decisión de alcance (aceptación de riesgo):** hoy todo corre en **un solo host de desarrollo** (no
multi-tenant). El canal lateral microarquitectónico **no** es parte de la garantía actual: queda
**aceptado y documentado** como residual. **Reapertura (cualquiera de estas condiciones):**
1. el proyecto pasa a **multi-tenant** (varios tenants no confiables en un mismo host); o
2. se ejecuta **código no confiable** (p. ej. generado por el modelo) **junto a activos sensibles**
   en el mismo host — *single-tenant no implica que todos los procesos sean confiables*.

**Requisitos si se reabre o se endurece el despliegue:**

- **T1 — Trust boundaries:** identificar qué procesos son confiables y cuáles no (el código generado
  por el modelo es no confiable por definición).
- **T2 — Microarchitectural isolation:** documentar si comparten núcleo, recursos SMT o caché.
- **T3 — Mitigation verification:** evidencia **reproducible** de que los controles aplicables están
  **activos y producen el efecto de seguridad esperado**. Combina: identificación de
  hardware/microarquitectura, verificación de microcódigo y mitigaciones del SO, confirmación de la
  configuración efectiva del aislamiento, pruebas de explotación controladas **cuando exista un PoC
  aplicable**, y pruebas de regresión que comprueben que la mitigación bloquea el comportamiento
  vulnerable. **Ninguna prueba negativa aislada demuestra ausencia universal de vulnerabilidad** (no
  exige un PoC para cada control, pero tampoco convierte un PoC fallido en prueba de mitigación).
- **T4 — Risk acceptance:** registrar responsable, justificación, impacto y condiciones de reapertura.

> **Documentar T1–T4 no equivale a implementarlos.** Son **requisitos de proceso**, no controles
> automatizados. Su cierre queda **condicionado a evidencia de implementación**: T2 (qué recursos de
> CPU comparten los workloads), T3 (una comprobación reproducible de mitigaciones activas) y T4 (la
> aceptación debe tener vencimiento o condición de revisión).

**Criterios de cierre de la verificación experimental (T3)** — *operativos, no conceptuales: aplican
cuando se ejecute un PoC o prueba de mitigación, para que el resultado sea concluyente sin exponer
información sensible:*
1. **Datos sintéticos**: secretos canario sin valor real, en entornos aislados (demostrar la
   capacidad de recuperación sin filtrar información sensible).
2. **Condiciones de validez registradas**: modelo/revisión del procesador, microcódigo, kernel,
   configuración de SMT, topología/asignación de CPU, condiciones de sincronización, y versión +
   limitaciones del PoC.
3. **Alcance limitado**: una mitigación validada en un procesador/configuración **no** se extrapola
   automáticamente a otros hosts.

**Separación de dominios:** este riesgo es **independiente** de la arquitectura de memoria, auditoría
y persistencia de HCMA. Una memoria perfectamente versionada y auditada **no** impide que el
procesador filtre información *antes* de que llegue a cualquier mecanismo de auditoría — no confundir
este canal con un fallo del store o de la cadena de evidencia.

**Tres propiedades de aislamiento (no confundir):** un mecanismo de sandbox puede cumplirlas de
forma **independiente**, y la evidencia experimental de esta sesión
(`docs/sidechannel_crossdomain_poc.md`) las separa:
1. **Aislamiento de proceso** — el código hostil no corre con los privilegios/UIDs del host
   (`--unshare-all`, microVM, drop de UID). ✅ en bwrap y microVM.
2. **Aislamiento de memoria** — las páginas del dominio hostil son **distintas** de las del host
   (sin página física compartida). ✅ en la **microVM Firecracker** (memoria separada); ❌ en **bwrap**,
   que ro-bindea `/usr`/`/lib` y por tanto **comparte páginas físicas de libc** con el host.
3. **Aislamiento de recursos microarquitectónicos** — no compartir LLC/caché/DRAM/ejecución
   especulativa. **Ninguno de los dos lo garantiza**: ambos comparten la LLC del host.

**Evidencia medida (2026-12-15):** bwrap→host (libc compartida) = Flush+Reload **395 ciclos**;
guest Firecracker→host (memoria separada) = contención L3 **+20 ciclos** (idle 70 vs hammer 90,
distribuciones no solapadas; control negativo host +17). La microVM **reduce** la señal (~20x) pero
**no elimina** la interferencia microarquitectónica: la LLC sigue siendo compartida. **Partición de
vías (CAT/AMD QoS)**: mitiga la *capacidad* (+306→+114, ~2.7x) pero **no** el *timing* (residual +114;
MBA medido: residual no monótono 52.5/26.0/43.5 → inconcluso). La causa del residual se registra como
**`LIKELY_SHARED_MICROARCHITECTURAL_CONTENTION` — `CAUSE_UNCONFIRMED`** (compatible con controlador de
memoria/interconexión, **no** aislada causalmente). O sea, `CAPACITY_ISOLATION` sí, `TIMING_ISOLATION`
no. El **paso 6 de VCS queda cerrado por alcance** (aislamiento temporal no prometido en single-host;
separación física como alternativa futura). Especificación: `docs/vcs_spec.md` (VCS, §8.1).

### Conexión VCS ↔ camino de ejecución (2026-12-15)

**Mapa garantías → propiedades de aislamiento → camino de ejecución:**

| Capa | Qué aísla | Mecanismo | ¿Consulta VCS? |
|---|---|---|---|
| Proceso | UID/capabilities/red/fs | bwrap (`run_sandboxed`) | **Sí** (gate central) |
| Memoria | páginas físicas separadas | microVM Firecracker | **Sí** (gate central) |
| Microarquitectura (capacidad) | desalojo de líneas L3 | VCS/CAT (`CAPACITY_ISOLATION`, verificado) | **Sí** (gate central) |
| Microarquitectura (timing) | perturbación temporal | — (`TIMING_ISOLATION`, no provisto) | **Sí** (declara `false`) |

**Cableado (2026-12-16):** el gate central `execution_gate()` se invoca en los dos ejecutores
(`run_sandboxed` y `tool_supervisor.run_task`) antes de ejecutar la tool; política por entorno
(`HCMA_VCS_MODE`: COMPATIBLE default / STRICT; `HCMA_VCS_REQUIRED`). Sin un cache_space verificado
el reporte honesto es `NOT_ISOLATED`, y en STRICT la ejecución se rechaza (`BLOCKED`). Ver
`docs/vcs_spec.md` §13.1.

**Próximo hito (auditoría adversarial end-to-end, #179):** comprobar que un atacante no pueda hacer
que HCMA crea estar ejecutando una carga aislada cuando VCS no puede demostrarlo. Con el gate
cableado ya existe la superficie a auditar; falta el red-team de evasión (objetivo 3).
