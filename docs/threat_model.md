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

## 2. Activos

| Activo | Ubicación | Propiedad a proteger |
|---|---|---|
| Hechos de memoria | `facts` (SQLite) | integridad, vigencia, procedencia, scope |
| Cadena de evidencia | `facts_log` (hash chain) | append-only, tamper-evident |
| Nonces consumidos | `nonces_consumidos` | unicidad (anti-replay) |
| Época | archivo fuera del store | monotonicidad (anti-restore) |
| Autorizaciones firmadas | `action_governance` | un solo uso, expiración, binding de época |
| Checkpoint / ancla | `/etc/hcma/checkpoint.*` | firma Ed25519, arranque fail-closed |
| Ancla externa (head) | `HCMA_ANCLA_PATH` + `/etc/hcma/ancla.{pub,sig}` | firma offline (Ed25519/ML-DSA): el monitor solo VERIFICA; detecta reescritura coherente store+ancla |
| Secretos | llaves Ed25519 / API keys | cifrado en reposo, nunca re-expuestos |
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

## 8. Hardware side-channels (fuera del alcance lógico)

El aislamiento construido (vsock controlado, rootfs RO, bwrap, microVM con pin fail-closed) ataca
**canales lógicos y explícitos**: red, filesystem, syscalls, ejecución de tools. **Ninguna** de esas
capas toca los **canales físicos** entre VMs del mismo host, que no pasan por ningún socket, archivo
ni syscall monitoreable — viven en el hardware compartido (caché, DRAM, buffers internos de la CPU).

| Canal | Mecanismo | Relevancia para microVMs |
|---|---|---|
| Caché (Flush+Reload, Prime+Probe) | Dos VMs en el mismo host comparten L3; patrones de acceso filtran señal | ✅ aplica a microVMs colocalizadas |
| Rowhammer | Acceso repetido a filas adyacentes de DRAM altera bits | ⚠️ parcial (ECC/TRR mitigan; variantes persisten) |
| Ejecución especulativa (Meltdown, Spectre, MDS/RIDL/ZombieLoad) | Leer memoria de otro contexto vía buffers internos de la CPU | ✅ la familia más relevante: cruza contextos sin canal monitoreable |

**Evidencia concreta (no solo riesgo teórico):** el paper *"Microarchitectural Security of AWS
Firecracker VMM for Serverless Cloud Platforms"* (arXiv:2311.15999, Weissman, Tiemann, Eisenbarth,
Sunar — WPI + U. Lübeck, 2023) demuestra **Medusa**, una variante de MDS explotable **desde dentro
de VMs de Firecracker** aunque el host no la tenga presente, y que la mitigación de kernel
correspondiente **no figura** en las recomendaciones de configuración de host de AWS para
Firecracker. Conclusión del paper: la virtualización de Firecracker tiene **poco efecto** sobre los
ataques microarquitectónicos y las guías de seguridad de AWS son **insuficientes**. **No se encontró
respuesta pública formal de AWS** al paper; un trabajo posterior (2026, sobre sandboxes de código
para IA) cita el mismo hallazgo y lo **excluye de su propio alcance** con el mismo criterio que
usamos acá: aceptable en single-tenant, a revisar en multi-tenant.

**Mitigaciones aplicables (costo creciente):**

1. **SMT off** — reduce la superficie de cache side-channels, pero **insuficiente por sí solo** (el
   propio paper de Medusa muestra que deshabilitar SMT no basta contra las variantes de MDS).
2. **Microcódigo/kernel actualizados** — mantenimiento continuo (mitiga ejecución especulativa), no
   una solución única.
3. **Partición de caché (Intel CAT)** — aísla L3 entre VMs (más esfuerzo).
4. **Aislamiento físico completo** (máquinas separadas) — el techo, solo si el riesgo lo justifica.

**Decisión de alcance (aceptación de riesgo):** hoy todo corre en **un solo host de desarrollo** (no
multi-tenant). El canal físico entre VMs del mismo host **no** es parte de la garantía actual: queda
**aceptado y documentado** como residual. Si el proyecto pasa a multi-tenant (varios tenants no
confiables en un mismo host), este modelo debe **revisarse**: el canal físico deja de ser un riesgo
teórico y se vuelve el ataque primario.
