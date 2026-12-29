# HCMA — Modelo de Amenazas (R1)

**Autor:** Mauro Javier Silva (2026)
**Estado:** R1 — acompaña a `docs/formal_spec.md` (invariantes `I1–I13` + transiciones), `docs/workshop_paper_hcma_architecture.md` (§4–§9), `docs/adr-consolidacion-verificador.md` / `docs/consolidacion-verificador-diseno.md` (Carriles 1 y 2) y `docs/vcs_spec.md` (§8).
**Alcance del catálogo:** 80 vectores tácticos (`V1–V80`), 35 debilidades estructurales (`S1–S35`) y piso de sustrato/microarquitectura documentado con evidencia experimental.

---

## 1. Promesa Central, Frontera de Confianza y Oráculo de Firma Dividido

> **Afirmación central de HCMA (fiel a `workshop_paper_hcma_architecture.md` §4–§5):**
> Ningún documento, salida de herramienta o mensaje no confiable puede convertirse en hecho canónico (`verified=1, authority=1`), eludir el aislamiento por propietario (`I9`) ni revivir un hecho revocado (`I13`) sin atravesar el **Monitor single-writer** y satisfacer una **raíz de autoridad determinista**:
> 1. **Carril 1 (deducible, sin intervención humana por ítem):** verificador no-LLM determinista aprobado y pineado una sola vez en `verifier_config` (`verifier:calculator`, `verifier:symbolic`, `verifier:lean`) cuyo predicado cerró en sandbox sobre linaje canónico vigente (`_lineage_ok`) o `proof_digest` verificable;
> 2. **Carril 2 (cuarentena + voto ortogonal asimétrico):** umbral `#(+1) ≥ θ ∧ #(-1) = 0` en `quarantine_votes` sobre clases independientes no-LLM (`verifier:*` / fuentes preregistradas firmadas `source:<id>`), donde `agent` (`base`, `chat:*`, `resp:*`) y `observed` (`mcp:*`, `forecast:*`) tienen peso **0**; o
> 3. **Gobernanza humana verificable:** promoción explícita de claim (`promocion:humano`), ratificación firmada (`ratificacion:humano`) o autorización/quórum criptográfico para acciones con efectos externos, revocaciones y casos `STOP-AND-ASK`.

HCMA es una arquitectura de memoria **gobernada en escritura** (*write-governed*) y determinista con separación de privilegios: **el agente propone; el monitor decide; un verificador no-LLM o el operador humano dispone**. Las garantías de aislamiento de seguridad de este documento aplican únicamente al despliegue en **modo `full`** con procesos y UIDs separados (`hcma-monitor`, `hcma-proxy`, `hcma-signer`, `hcma-dashboard`, y ejecución del agente/herramientas en microVM Firecracker o sandbox + `px-motor` eBPF).

> **Advertencia explícita sobre modo librería (`mode="research"`):** importar `hcma` (`GovernedMemory` / `Operator`) dentro del mismo proceso del agente ofrece trazabilidad, hash-chain e invariantes lógicos (`I1–I13`), pero **no constituye una frontera de seguridad** frente a código malicioso o comprometido con acceso directo al archivo `.db` en ese mismo proceso.

### 1.1 Actores y separación de privilegios

| Actor | Dónde corre | Confianza | Qué NO puede hacer |
| --- | --- | --- | --- |
| **Agente (runtime)** | Firecracker microVM, UID sin privilegios (`101` preferido) | **No confiable** (comprometido o manipulado) | abrir/escribir el store, declarar `verified`/`authority`/`source`, leer `u:<dueño>:*` o `inventario:*`, egresar a red o ejecutar side effects sin autorización vigente |
| **Monitor** | host, UID dedicado (`999` preferido) | **Confiable (TCB, single-writer)** | — (único escritor de `facts`, `facts_log`, `nonces_consumidos`, `staging_events` y `quarantine_votes`) |
| **Proxy / daemons de egreso** | host, UIDs dedicados (`997` / `llm-egress` / `mcp-egress`) | **Confiable (única vía de red)** | — (confinados por `nftables skuid`, TLS sin redirects y `SO_PEERCRED`) |
| **Detector (`px-motor`)** | host, eBPF / LSM | **Confiable (observa y atribuye)** | no previene escapes del hipervisor; emite señal firmada/atribuible hacia el ciclo de incidentes |
| **Oráculo de firma (`hcma-signer`) + Operador** | host, UID dedicado (`102` preferido) + CLI/TTY offline | **Confiable (frontera dividida)** | el daemon web nunca firma raíces de confianza offline (ver §1.2) |
| **Modelo LLM remoto** | proveedor externo | **Fuera del boundary** | su razonamiento libre no está contenido; su salida entra siempre como input no confiable (§6) |

### 1.2 Frontera dividida del signing oracle (#205, Opción B)

Bajo el plano de firma humana conviven **dos mecanismos separados** para no prometer en una UI web garantías que sin token de hardware solo existen fuera de banda:

1. **Daemon web `hcma-signer.service` (`architecture/scripts/signer_service.py`):** atiende un Unix socket autenticado por `SO_PEERCRED == hcma-dash` y descifra blobs AES-256-GCM de validadores **únicamente** para los 3 dominios del quórum operativo web (`_WEB_VOTE_DOMAINS`: `voto_revocacion`, `voto_cambio_quorum`, `voto_accion_gobernada`). Rechaza fail-closed cualquier otro dominio.
2. **Raíces de confianza offline / TTY (`human_signature_cli.py`, `sign_ratification.py`, `sign_checkpoint.py`, `sign_anchor.py`, `hcma_attest.py --sign`):** firman `autorizacion:*`, `spec_ratificacion:*` (2B), `rotar_pubkey`, `checkpoint.sig`, `ancla.sig` y `MANIFEST.sha256.sig` fuera del socket web, bajo el esquema asimétrico activo (**post-cuántico ML-DSA-44 / FIPS 204 `mldsa44` por defecto**, o `ed25519` vía `HCMA_SIGNATURE_SCHEME`; ver `docs/PQC-MIGRATION.md`).

---

## 2. Activos, Adversarios y Supuestos Base

| Dimensión | Definición oficial en HCMA |
| --- | --- |
| **Activos protegidos** | Integridad y autoridad de `facts` (`I1`, `I2`, `I11`), cadena append-only `facts_log` (`I3`, `I4`, `I7`), grafo `lineage`, subespacio de cuarentena `staging_events` + `quarantine_votes` y whitelist `verifier_config`, confidencialidad por scope `u:<dueño>:` (`I9`), registro `nonces_consumidos` (`I5`, `I6`) y archivo externo de `epoch` (`I8`), barreras HMAC de no-revival (`I13`, clave externa al store), ancla externa firmada (`HCMA_ANCLA_PATH`), claves ML-DSA-44 / Ed25519 y blobs AES-256-GCM en `hcma-signer` / `llm_config`, política firmada de `px-motor` y atestación `MANIFEST.sha256(.sig)`. |
| **Adversarios en alcance** | **(1)** Contenido externo hostil (documentos, PDFs, respuestas web/MCP, turnos de chat con prompt injection); **(2)** Runtime del agente LLM comprometido dentro de la microVM/sandbox; **(3)** Servidor MCP o herramienta sandboxeada maliciosa o con deriva (*rug-pull*); **(4)** Proceso local no privilegiado en el host intentando abusar de sockets Unix, symlinks, permisos o `/tmp`; **(5)** Atacante de red/navegador intentando explotar el Dashboard local (`app.py`) o los daemons de egreso (`DNS rebinding`, `CSRF`, `SSRF`). |
| **Supuestos de confianza** | Kernel Linux, KVM/Firecracker, `systemd` y toolchain base (`CPython`, `libsqlite3`, `cryptography`, kernel de Lean 4) íntegros; operador humano honesto (o mayoría honesta del quórum `k`-de-`n` de validadores distintos); estación del revisor sin compromiso total del navegador/SO; reloj del host razonablemente sincronizado para expiración de votos/autorizaciones hasta completar las cotas de monotonía de Fase B (`S19`). |

---

## 3. Principios de Diseño del TCB (Filtros de Admisión)

Toda mitigación propuesta —tanto en el TCB actual (§5) como en Fase B (§7)— debe superar **dos filtros obligatorios** antes de entrar al plano confiable. Una defensa que viole cualquiera de los dos degrada la seguridad real del sistema en lugar de fortalecerla.

### Filtro 1 — Determinismo Estricto

* **Regla:** Toda decisión de autoridad (`I1`/`I11`), consolidación (Carriles 1 y 2), promoción, revocación, aislamiento (`I9`), gate de recall (`T6`: `RECALL_PURO` / `HIT_CONTEXTUAL` / `HIT_CLAIMED` / `NO_HIT` / `STORE_UNAVAILABLE`), bloqueo (`I12`, `I13`) o degradación (`safe_mode`: `NORMAL` / `DEGRADED` / `FROZEN`) dentro del TCB debe ser **100 % determinista, reproducible y verificable** mediante reglas exactas (hashes, firmas con separación de dominio, predicados SQL, esquemas, canonicalización pura y grafos explícitos).
* **Prohibición:** No se admiten embeddings, rerankers neuronales, clasificadores ML, LLMs como jueces ni umbrales estadísticos opacos con poder de promoción a canónico, bloqueo autónomo de escrituras o disparo directo de `safe_mode` dentro del TCB.
* **Patrón de separación (proponer vs. decidir):** Cualquier componente semántico, probabilístico o heurístico (`dense_retrieval_service`, reranker `mmarco` en `NO_HIT`, `detector_evasion`, `forecast_signal`, `memory_soc` heurístico) vive **fuera del camino de autoridad del TCB**: solo puede recuperar contexto advisory atribuido, etiquetar riesgo o sugerir revisión; jamás promover a `verified=1` ni silenciar hechos canónicos por cuenta propia.

### Filtro 2 — Presupuesto de Atención Humana (Anti-Rubber-Stamping)

* **Regla:** La atención del operador humano es un recurso de seguridad escaso y agotable. Un endurecimiento que interrumpe al humano con confirmaciones frecuentes o rechaza entradas cotidianas válidas induce fatiga y aprobación en piloto automático (*rubber-stamping*), vaciando de valor real la firma criptográfica humana.
* **Cuatro reglas operativas obligatorias contra la fatiga:**
  1. **Gobernar reglas y fuentes, no cada evento:** El humano aprueba y pinea **una sola vez** la configuración de un verificador (`verifier_config`), un servidor/herramienta MCP o una fuente preregistrada firmada (`source:<id>`), en lugar de firmar cada hecho individual producido bajo esa política.
  2. **Delegar lo deducible en verificadores no-LLM (Carril 1):** Donde exista prueba mecánica (`calculator`, `symbolic_verification`, `lean_verifier` sin `sorry` ni axiomas extra sobre insumos con `_lineage_ok`), el Monitor consolida automáticamente `verified=1` sin interrumpir al humano (`docs/workshop_paper_hcma_architecture.md` §4–§5).
  3. **Consolidar lo multi-fuente por voto asimétrico y lotes con *blast radius* (Carril 2 + `promote_batch`):** Los eventos externos se aíslan en `staging_events`; las contradicciones verificadas (`-1`) sin conflicto fuerte se descartan/vetan solas, y las promociones masivas o de Día 1 se revisan como un único lote atómico (`promote_batch`) con vista previa de descendientes afectados, nunca como cascadas de popups unitarios.
  4. **Reservar `STOP-AND-ASK` para cruces irreversibles o conflictos reales:** La interrupción humana queda restringida a: (a) promoción de hechos contingentes sin fuente preregistrada, (b) choque entre vías fuertes (`+1` vs. `-1`) o contradicción contra un hecho ya canónico (`needs_clarification`: `supersede` vs. `relearn`), (c) desclasificación explícita fuera de `u:<dueño>:`, y (d) acciones externas con side effects (`pedir_egreso`, ciclo de herramientas, quórum de borrado/rehabilitación). Todo el flujo conversacional ordinario entra como `claimed` (`verified=0, authority=0`) con **cero clics de aprobación**.

---

## 4. Resumen Cuantitativo del Catálogo

| Categoría | Vectores tácticos (`V`) | Debilidades estructurales (`S`) | Total | Política |
| --- | ---: | ---: | ---: | --- |
| **1. In-Scope del TCB actual (§5)** | 60 | 8 | **68** | Mitigado en código actual o en cola activa de hardening (`#280–#291`) bajo Filtro 1 + Filtro 2 (cero fricción nueva). |
| **2. Non-Goals y modelo residual (§6 y §8.1)** | 5 | 10 (+ 4 clases de sustrato/HW) | **15** | Fuera del perímetro lógico del TCB; mitigación operativa, de host o de frontera externa documentada con honestidad. |
| **3. Fase B y arquitectura futura (§7)** | 15 | 17 | **32** | Hoja de ruta evolutiva; separa explícitamente qué puede entrar al TCB determinista y qué queda excluido (§7.4). |
| **Total mapeado** | **80 (`V1–V80`)** | **35 (`S1–S35`)** | **115** | Cobertura completa y trazable a `docs/refinement.md` (`I1–I13`, `T6`). |

---

## 5. In-Scope del TCB Actual (60 vectores + 8 estructurales)

Cualquier brecha confirmada en esta sección constituye un ítem válido de hardening sobre el código cubierto por `MANIFEST.sha256`, sujeto a parche determinista, test de regresión y **cero incremento de clics o rechazos falsos para el operador humano** (Filtro 2).

### 5.1 Memoria, Gate Determinista, Linaje y SQLite (17 vectores)

| ID | Ref. | Superficie real | Requisito de seguridad del TCB (curado bajo Filtros 1 y 2) |
| --- | --- | --- | --- |
| **V1** | `#283` | `_denylist_match` / `_normalize_value` (`I13`) | Canonicalización determinista estricta (NFKC, espacios colapsados, JSON canónico, formato numérico estable) antes de evaluar HMAC de denylist; la evasión por paráfrasis semántica abierta queda fuera del TCB (`V56`). |
| **V2** | `#287` | `_sqlite_search.py::_fts_query` / `hcma_recall.py` | Tokenización por `word_tokens` + entrecomillado estricto `"..."` en `MATCH ?` (neutralizando operadores FTS5 `NOT`, `OR`, `NEAR`, `^`, `col:`) y separación física entre `facts_fts` (`authority=1`) y `facts_fts_claimed` (`verified=0`) para que *keyword stuffing* en claims jamás desplace canónicos. |
| **V3** | `#282` | `_sqlite_helpers.py::_scope_sql` / `canonical_owner_id` (`I9`) | Predicado exacto y *case-sensitive* con `substr(col, 1, len) = ?` (sin `LIKE` ni comodines `_`/`%`), defensa `casefold` ante `U:` y rechazo explícito de bytes nulos (`\x00`) entre Python y SQLite. |
| **V7** | T4 | SQLite WAL / `retract` / `promote_batch` | `busy_timeout` acotado, transacciones explícitas `BEGIN IMMEDIATE` en escritores y comportamiento fail-closed (`MemoryReadError` → `STORE_UNAVAILABLE` cuando `strict=True`) sin degradar silenciosamente un fallo de lectura a `NO_HIT`. |
| **V10** | T2 | `_sqlite_schema.py` / `HCMA.lean` | `CHECK` explícitos de tipo/rango (`verified/authority/stale IN (0,1)`, `json_valid(...)`) y manejo sin `NULL` ambiguos para mantener paridad con el modelo tipado de Lean 4. |
| **V20** | `#280` | `calculator.py` / `TRUSTED_SOURCES` / `verifier_config` | Anti-*Oracle Laundering* **sin fricción en chat**: ningún verificador en `TRUSTED_SOURCES` o `verifier:*` emite `verified=1` sin `_lineage_ok(derived_from)` sobre insumos canónicos vigentes (o `proof_digest` pineado). En consultas aritméticas libres del chat, la calculadora responde en el acto sin pedir aprobación, pero persiste como `claimed` (`verified=0`) si los insumos no son canónicos. |
| **V26** | T2 | `sqlite_memory.py` (`read_only`) / `hcma_audit.py` | Forzar `PRAGMA query_only=ON`, `PRAGMA trusted_schema=OFF` y `PRAGMA foreign_keys=ON` en conexiones de lectura, dashboard y auditoría independiente. |
| **V28** | T4 | `hcma_recall.py` / `_sqlite_search.py` | Tronco `stem_token` compartido entre FTS y gate `T6`, precedencia de `private_alias` del propio usuario sobre alias públicos ajenos y prohibición de que un alias o claim eclipse un `RECALL_PURO` canónico. |
| **V31** | T2 | `agent_policy.py` / `lineage.py` / `skill:*` | Bloqueo en tres capas (invisibles, prefijo ASCII, homoglifos) para impedir que el agente escriba `skill:*`, `verifier:*` o namespaces reservados tratados como especificación o raíz de linaje. |
| **V37** | T2 | `sqlite_memory.py` (`meta`) | Sanitización/derivación en el Monitor de campos sensibles de `meta` (`conflicts_with`, `consolidation_receipt`, `proof_digest`, `promovido_por`) para que un claim no confiable no degrade ni suprima hechos canónicos. |
| **V38** | T3 | SQLite / ciclo de procesos | Prohibición de compartir conexiones SQLite abiertas a través de `fork()` (cada worker/subproceso abre su propia conexión) y verificación consistente de path/inodo en reaperturas críticas. |
| **V45** | T2 | `objective.py` / `task_pool.py` | Exigir al cierre de objetivos y tareas el mismo gate mecánico de evidencia hasheada (`registrar_evidencia`) y separación de canales que a `facts` (*"lo pendiente nunca se auto-cierra"*). |
| **V46** | `#288` | `_invalidate_descendants` / `delete` / FTS5 | Invalidación transitiva en SQL/lotes acotados que nunca exceda `SQLITE_MAX_VARIABLE_NUMBER` en cláusulas `IN (...)`, manteniendo triggers FTS5 sincronizados sin *ghost hits*. |
| **V60** | T2 | SQLite temporales | Configurar `PRAGMA temp_store=MEMORY` para evitar que ordenamientos o joins intermedios sobre hechos `u:<dueño>:` vuelquen fragmentos temporales en `/tmp`. |
| **V65** | T2 | Identificadores (`agent_id`, `tool_id`, `canonical_owner_id`) | **Cero fricción en nombres humanos:** `canonical_owner_id` acepta cualquier username humano real proyectando caracteres fuera de `^[a-z0-9][a-z0-9._-]{0,63}\Z` a `~<sha256[:24]>` (jamás `:`, preservando el particionado `u:<dueño>:<key>`). Allowlist ASCII estricto (`^[a-z0-9_-]{1,128}\Z`) obligatorio para `agent_id`, `tool_id` y `server_id`. |
| **V67** | T2 | Apertura SQLite | Prohibir `load_extension`, `ATTACH DATABASE` dinámicos y cualquier parámetro URI controlado por el llamador; `uri=True` se permite **exclusivamente** en el constructor interno `file:<quote(path, safe='/')>?mode=ro` para garantizar solo-lectura a nivel motor. |
| **V70** | T4 | `_transitive_descendants` / `_auto_dependency` / `lineage.py` | Recorridos iterativos (pila explícita + conjunto `seen` o CTE recursivo con `UNION` cycle-safe) y cotas explícitas para impedir `RecursionError` o explosión cuadrática. |

### 5.2 Criptografía, Promoción Humana y Atestación (10 vectores)

| ID | Ref. | Superficie real | Requisito de seguridad del TCB (curado bajo Filtros 1 y 2) |
| --- | --- | --- | --- |
| **V4** | `#281` | `promote_claim` / `memory_soc.py` / `app.py` | Atar la promoción humana a `(claimed_version, expected_value_sha256)` enviada automáticamente por la UI (**mismo clic, cero pasos extra**, cierra TOCTOU visual) y bloquear controles BiDi (`U+202A..U+202E`, `U+2066..U+2069`) e invisibles engañosos sin rechazar `ZWJ` (`U+200D`) legítimo en texto/emojis del usuario. |
| **V5** | `#286` | `signer_service.py` (#205) | Mantener la frontera dividida `_WEB_VOTE_DOMAINS`, `SO_PEERCRED`, sockets `0600`/`0700`, `FD_CLOEXEC`, rate-limit y binding al `proposal_hash` **sin pedir TOTP por cada voto operativo** (Filtro 2). |
| **V8** | `#284` | `_append_log` / `_sqlite_verify.py` / `signature_scheme.py` | Serialización JSON canónica (`sort_keys=True, allow_nan=False`) sin ambigüedad en el fold SHA-256 (`I3`) y separación estricta de dominios criptográficos (`attestacion`, `ancla`, `manifiesto`, `autorizacion`, `voto_*`, `rotar_pubkey`, `spec_ratificacion`) bajo ML-DSA-44 y Ed25519. |
| **V9** | `#285` | `_sqlite_quorum.py` / `multisignatures.py` / `auth.py` | Deduplicación tanto por `author` como por `pubkey_hex` en quórums `k`-de-`n` (impidiendo dos cuentas con la misma clave pública), exclusión del proponente y persistencia de `last_totp_counter` contra replay TOTP en la misma ventana de 30 s. |
| **V12** | T2 | `nonces_consumidos` (`I5`) / `epoch.py` (`I8`) | Persistencia transaccional/atómica (`BEGIN IMMEDIATE` + `WAL FULL`; `flock` + `fsync` + `os.replace` en `epoch`), fail-closed si el archivo de época falta y uso de reloj monotónico para duraciones locales en proceso. |
| **V42** | T3 | `signature_scheme.py` / `register_pubkey` | Rechazo de downgrade silencioso de esquema asimétrico, validación de longitud exacta de clave pública (32/1312/1952/2592 bytes) y rotación post-bootstrap gobernada por firma de la clave vigente o endoso de validador activo. |
| **V44** | `#289` | `hcma_attest.py` | Verificación inline sin importar el shim criptográfico del árbol auditado (#182), ejecución recomendada desde copia *out-of-tree* (`--root`), modo fail-closed ante archivos extra no listados bajo `BASES` y detección de `.py`/`.pth` inesperados en raíz. |
| **V51** | T2 | Dominios de firma / ancla | Vincular `db_id` / `instance_id` (o génesis del store) en autorizaciones y checkpoints para impedir *Cross-Instance Replay* entre entornos de prueba/staging y producción. |
| **V53** | T2 | `auth.py` / `_app_handler_actions.py` | Comparación en tiempo constante (`hmac.compare_digest`) para tokens de sesión, gateway keys, HMACs y códigos TOTP. |
| **V80** | T3 | Custodia de secretos | Claves privadas fuera del repo (`0600`), API keys cifradas con AES-256-GCM bajo master key separada y prohibición de pasar secretos o semillas por argumentos CLI visibles en `ps`. |

### 5.3 IPC, Procesos, Concurrencia y Sistema Operativo (16 vectores)

| ID | Ref. | Superficie real | Requisito de seguridad del TCB |
| --- | --- | --- | --- |
| **V11** | T2 | `monitor_ipc.py` / `monitor_facade.py` | Límite duro de frame antes de parsear (`MAX_OP_BYTES = 1 MiB`), rechazo de `NaN`/`Infinity`, tope de profundidad JSON y timeouts explícitos de socket. |
| **V15** | T3 | `deploy_monitor_lib.sh` / filesystem | Código desplegado `root:hcma-monitor` `0640`/`0750` no escribible por el daemon (#226), limpieza de `__pycache__` y módulos obsoletos en upgrades, y `O_NOFOLLOW` en aperturas sensibles. |
| **V24** | T3 | `writeback_queue.py` / `monitor_multiplex.py` | **Sin amnesia de chat:** `writeback_queue` aplica cotas de cola y backoff para `chat:*` (`verified=0`) sin disparar auto-DoS de `safe_mode` ni descartar notas conversacionales cuando rota `epoch` (la revalidación estricta de `epoch` `I8` se aplica a `autorizacion:*` y acciones con side effects). |
| **V27** | T4 | Logging / errores | No volcar secretos, API keys, TOTP ni valores privados `u:<dueño>:` en logs de error/egreso y sanitizar controles CRLF/ANSI en entradas de auditoría. |
| **V29** | T4 | `memory_soc.py` / `_is_sentinel` / `connectors.py` | Expresiones regulares lineales (sin backtracking exponencial ReDoS) y cotas de tamaño (`MAX_FACT_BYTES`, `MAX_OP_BYTES`) antes de escanear en el Monitor. |
| **V34** | T3 | Persistencia / `signer_service.py` | `PRAGMA wal_checkpoint(TRUNCATE)` al cerrar/rotar, `PRAGMA secure_delete=ON` en stores sensibles y `PR_SET_DUMPABLE=0` (sin core dumps) en `hcma-signer`. |
| **V41** | T2 | `monitor_channels.py` / `monitor_multiplex.py` / `monitor_facade.py` | `session_id` y `canal` asignados por el transporte del Monitor (jamás leídos del payload), allowlists disjuntas (`AGENT_OPS`, `GOVERNANCE_OPS`, `WATCHER_OPS`) y aislamiento físico de handlers `AGENT_OPS` verificado por AST (`tools/audit_tcb.py`). |
| **V49** | T4 | `safe_mode.py` / `_monitor_ops_incidents.py` | Degradación estrictamente fail-closed (`DEGRADED` bloquea escrituras; `FROZEN` bloquea lecturas y escrituras salvo `_SAFE_MODE_EXEMPT_OPS` de recuperación humana) conservando evidencia inmutable en `facts_log` al rehabilitar. |
| **V54** | T3 | Sockets Unix / concurrencia | Identificación de peer por `SO_PEERCRED` en el fd aceptado (sin lecturas racy de `/proc/<pid>`) y tope de conexiones simultáneas contra agotamiento de descriptores. |
| **V59** | T2 | Cachés en RAM vs. SQLite | Invalidación explícita de `_revocaciones_cache` ante `delete`/`restore`/conexiones concurrentes y reconstrucción determinista desde SQLite ante cualquier `ROLLBACK` o excepción. |
| **V61** | T3 | Creación de claves/sockets | Creación atómica con `os.open(..., 0o600)` o dentro de directorios `0700`/`0750` propietarios antes de `bind()`, eliminando ventanas previas a `chmod`. |
| **V66** | T3 | Cuotas de disco y sesión | Cuota por sesión para el agente (`MAX_AGENT_WRITE_BYTES_PER_SESSION`, `MAX_AGENT_WRITE_OPS_PER_SESSION`, `MAX_TASK_ID_LEN`) y fallo cerrado limpio ante `ENOSPC` sin truncar `facts_log`. |
| **V68** | T2 | Ingesta / assets estáticos | `realpath` + confinamiento estricto al directorio permitido y mapa cerrado `STATIC_ASSETS` contra *path traversal* (`../`, `%2e%2e`). |
| **V69** | T2 | Subprocesos (`sandbox.py`, `lean_verifier.py`, `connectors.py`, `hcma-ctl`) | `shell=False` siempre, argumentos tipados/separador `--` contra inyección de flags y entorno mínimo limpio (sin `LD_PRELOAD`, `PYTHONPATH` no confiable ni `PYTHONSTARTUP`). |
| **V71** | T3 | `sandbox.py` (`bwrap`) / `tool_supervisor.py` | `--die-with-parent` / grupo de procesos / cgroup (`MemoryMax`, `TasksMax`) para garantizar que ningún subproceso sobreviviente quede huérfano tras vencer un timeout. |
| **V72** | T3 | Directorios de runtime | Sockets Unix (`/run/hcma/`, `/run/hcma-signer/`), locks de `epoch` y archivos `.tmp` de reemplazo atómico ubicados en directorios de servicio con permisos restringidos, nunca en `/tmp` mundialmente escribible. |

### 5.4 Dashboard Web (`architecture/dashboard/app.py`) (4 vectores)

| ID | Ref. | Superficie real | Requisito de seguridad del TCB |
| --- | --- | --- | --- |
| **V17** | T2 | `app.py` / `dashboard.js` | CSP sin `'unsafe-inline'` ni `'unsafe-eval'` en `script-src` (#119/#178), escapado estricto HTML/DOM al renderizar claims/linaje, y protección CSRF transparente (validación `Origin`/`Host` + `SameSite=Strict` + token de sesión inyectado automáticamente por `dashboard.js`, **cero pasos manuales**). |
| **V35** | T2 | `auth.py` / `_app_handler_actions.py` | Gate `_require_admin` / `_can_act` + bloqueo `must_change_password` en primer login, destrucción de sesiones activas al deshabilitar o degradar usuario, rate-limit global y por IP en login/TOTP (#31/H6), e ignorar `X-Forwarded-For` no confiable. |
| **V73** | T2 | `app.py` (`_host_ok`, `_origin_ok`) | Bind `127.0.0.1` por defecto, allowlist estricta `_ALLOWED_HOSTS` en `Host` y `Origin`, y ausencia de `Access-Control-Allow-Origin: *` contra DNS Rebinding. |
| **V74** | T2 | `app.py` (`_cookie_header`, `_send`) | Token de sesión nuevo al autenticar, cookie `HttpOnly; SameSite=Strict` (`+ Secure` bajo TLS), tope `MAX_BODY_BYTES = 1 MiB` y `Cache-Control: no-store` en respuestas autenticadas con datos privados. |

### 5.5 Herramientas, Parsers, Caché, Red, Firecracker y eBPF (13 vectores)

| ID | Ref. | Superficie real | Requisito de seguridad del TCB |
| --- | --- | --- | --- |
| **V13** | T3 | `hcma_proxy.py` / `llm_egress_daemon.py` / `_gateway_transport.py` | Pinning atómico de IP resuelta en `connect()` (`_PinnedHTTPSConnection`), `_NoRedirect` (cero redirecciones HTTP que filtren credenciales o salten a RFC1918) y firewall `nftables` por UID. |
| **V14** | T2 | `mcp_catalog.py` / `connectors.py` | Pinning criptográfico (`sha256`) de esquemas/manifiestos de tools MCP (`marcar_deriva_mcp_tool` ante cambio) y cálculo recursivo `effective_risk = max(estático, argumentos, declarado)`. |
| **V16** | T3 | `px-motor` / Firecracker vsock | Política firmada con serial monotónico anti-rollback, detección de drops del ring-buffer como anomalía observable y límites de frame/cuota en `vsock`. |
| **V19** | T2 | `llm_gateway.py` / `memory_context.py` | Caché advisory `resp:*` siempre `verified=0` (`I11`), scopeada por usuario/época cuando corresponda, y delimitadores escapados al inyectar contexto para que un claim nunca suplante un bloque canónico. |
| **V21** | T2 | `symbolic_verification.py` / `fitz_worker.py` / `calculator.py` | Evaluador AST cerrado en `calculator.py`, ejecución aislada en `bwrap` para verificación simbólica y extracción PDF (`fitz_worker`), y límites duros de tamaño/páginas. |
| **V30** | T3 | `connectors.py` / `simulator.py` (`ngspice`) | Allowlist estricta de directivas SPICE (bloqueo de `.control`, `shell`, `.include`, `.lib`, `wrdata` arbitrario) y ejecución confinada en `run_sandboxed` con límites `RLIMIT`/timeout. |
| **V33** | T3 | `lean_verifier.py` | Verificación en microVM/sandbox con imagen pineada (`LEAN_IMAGE_SHA256`), prohibición de `sorry`, axiomas no autorizados, `#eval`, `native_decide` e `IO` arbitrario. |
| **V47** | T3 | `architecture/firecracker/` | MicroVMs efímeras o limpias por tarea de verificación (`tool_guest.py` ejecuta una tarea y apaga) y `virtio-rng` habilitado para entropía fresca del guest. |
| **V55** | T2 | `_app_doc_ingest.py` / `mcp_ingestor.py` | Prohibición total de `pickle` / `yaml.load` inseguro (`defusedxml` para XML) y topes estrictos de bytes descomprimidos (`MAX_PDF_BYTES`, `MAX_URL_BYTES`, `max_bytes_total`) contra *zip/PDF bombs*. |
| **V64** | T2 | `action_governance.py` / `provenance.py` | Vinculación 1:1 de cada autorización consumida a `(nonce, hash_accion, epoca, session_id)` y registro externo en `execution_ledger.py` para impedir reuso o atribución cruzada. |
| **V75** | T3 | `ip_global_v4.py` / `_gateway_transport.py` | Bloqueo completo de IPv4 no global (loopback, RFC1918, link-local/metadata `169.254.0.0/16`, CGNAT, multicast) e IPv6 mapeado (`::ffff:127.0.0.1`), aceptando HTTP local solo cuando el proveedor LLM está explícitamente configurado como loopback. |
| **V76** | T3 | TLS en egreso y anclas | `ssl.create_default_context()` con verificación obligatoria de cadena y `server_hostname` idéntico al host validado (sin `CERT_NONE` en egreso). |
| **V77** | T3 | `architecture/px-motor/` | Uso de hooks LSM (`file_open`, `inode_unlink`, `inode_rename`, `socket_connect`, `bprm_check_security`) y cobertura de variantes `execveat`/`openat2` para evitar bypass por syscall alternativo. |

### 5.6 Debilidades Estructurales In-Scope del TCB Actual (8 ítems)

* **S5 — Autenticación upstream de `caller_id` / `usuario`:** derivar siempre identidad, `session_id` y `canal` desde la sesión autenticada del Dashboard (`hcma_session`), `SO_PEERCRED` o la tabla de peers del multiplexor; jamás confiar en `usuario` o `session_id` declarados por el agente.
* **S8 — Parsers nativos en C aislados y lockfile con hashes:** ejecutar parsers complejos (`pymupdf`, `lean`, `ngspice`) en subproceso sandboxeado (`bwrap`/microVM) fuera del proceso del Monitor, e instalar dependencias Python con `pip install --require-hashes -r requirements.lock`.
* **S9 — Crash-consistency (`SIGKILL`/`ENOSPC`) y vista previa de *blast radius*:** validar consistencia entre SQLite WAL, `epoch`, `hcma-signer` y `public_anchor` ante cortes abruptos, y mostrar en el Dashboard el árbol `document_tree` / descendientes afectados antes de confirmar una revocación destructiva.
* **S15 — Paradoja forense vs. `I9`:** impedir que logs de rechazo, `errores.log` o alertas del SOC almacenen en claro valores privados `u:<dueño>:` revocados o rechazados (usar hashes HMAC o claves redactadas).
* **S16 — Brecha de refinamiento Lean 4 ↔ Python:** complementar `test_refinement_lean.py` (`50/50 PASS`) y `test_lean_differential.py` con tests de mutación por punto de enforcement (incluyendo `I11` y los triggers `facts_verifier_bi/bu` del Carril 1).
* **S27 — Cero deriva entre Lean, Python y documentación:** **activo en CI** — las referencias en `docs/AUDITOR_GUIDE.md`, `docs/refinement.md` y `docs/transitions_pseudocode.md` usan anclas simbólicas `archivo.py::Símbolo` verificadas contra el AST y `HCMA.lean` por `tools/audit_tcb.py --check` (`tests/test_auditor_map.py`).
* **S32 — Contrato de adaptadores (anti-*Adapter Blindness*):** verificar mediante tests de contrato que ningún adaptador (`llm_gateway`, MCP, SDK `hcma`) trate `STORE_UNAVAILABLE` (`MemoryReadError`) como `NO_HIT` vacío, ni aplane bloques `HIT_CLAIMED` atribuidos como si fueran hechos canónicos.
* **S33 — Sin fuga por observabilidad:** los endpoints `/api/*`, métricas de egreso (`egress_metrics.py`, que registra solo host/path/latencia sin query ni body) y `estado` del agente filtran claves privadas `u:*` e `inventario:*`.

---

## 6. Modelo Residual del LLM y Non-Goals de Perímetro (lo que HCMA NO resuelve)

*(Sección referenciada como `docs/threat_model.md §6` desde `README.md` y `architecture/firecracker/`.)*

HCMA gobierna la **memoria y los efectos**, no los pesos ni el razonamiento interno de un LLM remoto o local. El gate determinista (`T6`) elimina una clase exacta de alucinación —*"el LLM inventa que un hecho existe en memoria"*— y en `RECALL_PURO` responde por template determinista sin invocar al LLM. Fuera de `RECALL_PURO`, persisten los siguientes riesgos residuales declarados:

### 6.1 Riesgos residuales del modelo y canal serie (`ttyS0`)

| Residual | Qué puede hacer el modelo | Qué hace HCMA |
| --- | --- | --- |
| **Ignorar o tergiversar contexto (`HIT_CONTEXTUAL`)** | Contradecir o parafrasear mal el hecho canónico inyectado en el prompt (`S1`) | En `RECALL_PURO` el LLM no participa; en `HIT_CONTEXTUAL` HCMA garantiza la integridad del bloque inyectado (y ofrece evaluación HHEM/Best-of-N opt-in fuera del TCB), pero no promete fidelidad semántica absoluta del texto libre. |
| **Esteganografía en la respuesta** | Codificar datos vistos durante la sesión en la elección de palabras, formato o longitud de su salida | Fuera del alcance de la capa de memoria (`V58`). La frontera dura es no inyectar hechos `sens="secret"` a proveedores externos (`_egress_facts`) ni dar acceso a `u:<dueño>:*` al runtime del agente. |
| **Consola serie de diagnóstico (`ttyS0`)** | Escribir bytes arbitrarios a `ttyS0` dentro de la microVM, capturados por el host como log de arranque/panic | `ttyS0` no conecta al Monitor ni al store SQLite, pero es una salida unidireccional guest→journal del host que debe tratarse como no confiable (sanitizada contra log-injection, #189). |
| **Sandbagging / stalling deliberado** | Degradar su rendimiento o fingir incapacidad | Señal **advisory** (`detector_evasion.py`, `sandbagging_probe.py`); para tareas verificables, la única señal concluyente es el verificador no-LLM (Carril 1). |
| **Prompt injection sobre el razonamiento** | Seguir instrucciones maliciosas leídas de un chunk o respuesta externa dentro del turno actual | Mitigado en **escritura de memoria** (`I11` source gating) y en **acciones** (`I5/I8` autorización humana firmada + default-deny egress), no en el texto libre del turno. |

### 6.2 Vectores tácticos fuera del perímetro del TCB (5 Non-Goals: `V25, V50, V58, V63, V79`)

| ID | Vector | Por qué es Non-Goal del TCB y control externo esperado |
| --- | --- | --- |
| **V25** | Superficie del SO fuera de `MANIFEST.sha256` (`site-packages`, `/etc`, `systemd`, `PATH`) | `hcma_attest.py` atesta el árbol de HCMA y los archivos `PINNED` (`hcma-ctl`, `sudoers.*`, configs Firecracker), no la distribución Linux completa. Mitigar con imágenes de SO inmutables y `requirements.lock --require-hashes`. |
| **V50** | Ejecución de código no auditado bajo el UID humano poseedor de claves offline | Correr `pip`/`pytest` arbitrarios bajo el usuario que custodia claves privadas offline es un error operativo. Mitigar aislando desarrollo/CI en VMs sin claves de producción (`setup_users.sh`). |
| **V58** | Sesgo de recencia y dinámica interna de atención en el chat template del LLM | Propiedad interna de los pesos del modelo fuera de `RECALL_PURO`. HCMA separa y etiqueta bloques canónicos vs. claims atribuidos, pero no controla los pesos remotos. |
| **V63** | Canal lateral por *Prefix Caching* (TTFT) en servidores de inferencia multi-usuario | Propio del motor de inferencia compartido (`vLLM`/`SGLang`/API externa). Mitigar aislando instancias locales o desactivando prefix-cache compartido entre tenants. |
| **V79** | Compromiso de CI/CD externo, `.git/hooks` locales o espejos PyPI | Seguridad de cadena de suministro previa al despliegue; se mitiga con GitHub Actions pineadas por SHA de commit (`.github/workflows/ci.yml`), instalador `elan` pineado por SHA-256 y `hcma_attest.py` *out-of-tree*. |

### 6.3 Debilidades estructurales fuera del perímetro del TCB (10 Non-Goals: `S1, S11, S17, S23–S26, S28, S34, S35`)

* **S1 — Fidelidad de última milla del LLM en generación libre:** cubierta en §6.1.
* **S11 — Memorias paralelas fuera de HCMA:** historiales guardados por clientes externos (IDE, navegador, logs del proveedor LLM) escapan al `delete()` del Monitor.
* **S17 — *Shadow memory* voluntaria del usuario:** si un sistema impone fricción excesiva, el humano anota fuera de HCMA; se previene arquitectónicamente respetando el **Filtro 2** (§3), no bloqueando al usuario.
* **S23 — Multi-tenancy hostil entre organizaciones en un mismo archivo SQLite:** `u:<dueño>:` aísla usuarios de un despliegue compartido, pero metadatos globales (`seq`, `epoch`, tamaño WAL) no están diseñados para organizaciones mutuamente hostiles; multi-tenant duro exige instancias y stores separados.
* **S24 — Atestación de pesos/código de APIs remotas:** `MANIFEST.sha256` no puede auditar cambios silenciosos del lado de un proveedor LLM o servidor MCP remoto (solo pinea el esquema visible en `mcp_catalog.py` y hashes locales de modelos/pesos en `docs/model_quarantine.md`).
* **S25 — Valores copiados dentro de artefactos externos ya exportados:** revocar un hecho en SQLite invalida su linaje dentro de HCMA, pero no reescribe PDFs o scripts externos ya descargados por el usuario.
* **S26 — *Echo-chamber evaluation*:** requiere auditoría humana y red-teaming independiente como proceso externo (`docs/AUDITOR_GUIDE.md`), nunca auto-certificación del propio autor/modelo.
* **S28 — Contrabando esteganográfico en píxeles hacia VLMs:** los guards textuales (`I12`, `memory_soc.py`) inspeccionan UTF-8, no imágenes crudas enviadas a modelos de visión.
* **S34 — Compromiso del navegador o estación de trabajo del revisor:** salvo defensas HTTP del Dashboard (`CSP` con `frame-ancestors 'self'`, `connect-src 'self'`, `HttpOnly`), un malware local en la máquina del operador escapa al servidor HCMA.
* **S35 — Certificación regulatoria formal:** HCMA aporta primitivas técnicas de trazabilidad, borrado gobernado y auditoría independiente (`hcma_audit.py`), pero no sustituye asesoría ni certificación legal (GDPR/HIPAA).

---

## 7. Fase B y Arquitectura Futura (15 vectores + 17 estructurales)

Frentes evolutivos planificados para siguientes versiones. Aplicando la Sección 3, se distingue de antemano qué entrará al TCB determinista, qué exige diseño anti-fatiga y qué tiene **prohibido** tomar decisiones autónomas dentro del TCB (§7.4).

### 7.1 Bi-temporalidad, Compactación y Evolución del Store (5 vectores, 8 estructurales)

* **Vectores compatibles con TCB determinista (5):**
  * **V6 (Abuso de cascadas de invalidación / cuarentena):** cotas deterministas de profundidad y ramificación máxima sobre ancestros compartidos en `lineage`.
  * **V23 (Rollback contra `public_anchor`) y V52 (*Genesis Swap*):** fijado inmutable de `genesis_hash` en el primer checkpoint firmado y política fail-closed determinista ante desconexión prolongada del testigo externo.
  * **V32 (Endurecimiento de `_value_hash`):** HMAC ligado explícitamente a `(domain, scope, key, normalized_value)` con rotación de clave asistida.
  * **V62 (Independencia de versión de `unicode61`/ICU del SO):** tabla de normalización/tokenización pineada en Python independiente de cambios menores de `libsqlite3`.
* **Estructurales (8):** **S4** (crypto-shredding por clave de artefacto/usuario compatible con `I3` mediante compromisos de hash), **S6** (primitiva auditada de desclasificación `u:<dueño>:` → público bajo regla firmada o confirmación única, cero popups rutinarios), **S7** (ceremonia auditada de recuperación ante pérdida de clave/quorum deadlock), **S13** (versionado de época de esquema `pv` en `facts_log` y `verify()`), **S18** (backup/restore firmado por quórum alineado con `public_anchor`), **S19** (cotas de *clock skew* y monotonía con testigos externos para intervalos bi-temporales), **S21** (respuestas deterministas de ausencia sin filtrar existencia de claves privadas bajo `I9`), y **S30** (herencia determinista `min(valid_to)` a lo largo del DAG de `lineage`).

### 7.2 Flujo de Información (IFC), Tainting y Control de Acciones (9 vectores, 4 estructurales)

* **Vectores para el TCB determinista / anti-fatiga (5):**
  * **V22 (*Stale-Read / Action Race*):** revalidación automática de `(expected_epoch, head_hash)` justo antes de despachar la herramienta en el supervisor (**cero clics humanos**).
  * **V36 (*Boundary smuggling* entre chunks):** solape determinista fijo y registro de fronteras de corte en `escribir_chunk`.
  * **V40 (*Action Smurfing*):** presupuestos acumulados deterministas por ventana/sesión para evitar fragmentación de acciones bajo umbral sin bombardear al humano con re-autorizaciones paso a paso.
  * **V48 (Diferencial BPE vs. UTF-8):** cotas deterministas de longitud de tokens/caracteres además de bytes en `llm_gateway.py`.
  * **V57 (Amplificación de cómputo / *Denial of Wallet*):** cuotas duras por turno y sesión sobre invocaciones a verificadores pesados (`lean_verifier`, `simulator`) y llamadas Best-of-N.
* **Vectores excluidos del TCB determinista (4):** **V18**, **V39**, **V43**, **V78** (ver §7.4).
* **Estructurales (4):** **S3** (política declarativa de egreso por sensibilidad/destino), **S10** (*session read-set tainting* automático en el Monitor con reglas pre-firmadas para no exigir desclasificación manual por turno), **S14** (patrón `dry-run` + ventana de cancelación + ledger compensatorio atado a `epoch` para efectos externos irreversibles), y **S31** (identidad persistente anti-Sybil para cuotas más allá de `session_id` efímero).

### 7.3 Epistemología Tipada y Bootstrapping Humano sin Fatiga (1 vector, 5 estructurales)

* **Vector excluido del TCB determinista (1):** **V56** (ver §7.4).
* **Estructurales (5):** **S2** (restricciones algebraicas/de unidades explícitas en TCB; contradicción semántica abierta queda externa), **S12** (*Trust Bootstrapping* Día 1 vía `promote_batch` y manifiestos firmados por lote, jamás aprobación manual hecho por hecho), **S20** (niveles epistémicos tipados explícitos en esquema además de `verified ∈ {0,1}` y `epistemic_kind ∈ {'contingent','deducible'}`), **S22** (separación de deberes por dominio y revocación en bloque desde timestamp `T` por validador comprometido en TCB; anomalías de conducta quedan como alerta externa), y **S29** (contratos mecánicos de unidad/moneda/fecha ISO por namespace de clave).

### 7.4 Exclusiones Explícitas del TCB Determinista (prohibición por Filtro 1)

Los siguientes ítems **no pueden** bloquear escrituras en silencio, promover hechos a `verified=1` ni disparar `safe_mode` por sí solos:

| ID | Frente | Por qué viola el Filtro 1 si entra al TCB | Rol único permitido (capa auxiliar externa) |
| --- | --- | --- | --- |
| **V18** | *Split-payload* semántico entre varios claims | Detectar intención distribuida en lenguaje natural requiere heurística o LLM. | Etiquetar en panel SOC para revisión; nunca bloquear en silencio. |
| **V39** | Deriva estadística lenta (`forecast_signal`) | Umbrales estadísticos son sensibles a distribución y explotables para auto-DoS. | Señal `observed` (`forecast:*`, `verified=0`) y alerta; prohibido disparar `safe_mode` automáticamente. |
| **V43** | Inyección indirecta en texto libre HTTP/stdout | Clasificar prosa adversarial abierta es probabilístico. | El TCB aplica *source gating* (`I11`, peso 0 en Carril 2); escáneres semánticos solo alertan. |
| **V56** | Paráfrasis / traducción multilingüe de un revocado (`I13`) | Equivalencia semántica entre oraciones distintas depende de embeddings/LLM. | Sugerir candidatos o `intent='relearn'` asistido; en TCB `I13` sigue siendo HMAC exacto + `intent` gobernado. |
| **V78** | *Sleeper payloads* en docstrings/errores MCP | Indecidible determinísticamente sobre texto libre. | En TCB solo vive el pin SHA-256 del esquema (`V14`) y `I11` (`mcp:*` nunca canónico). |
| **S2** | Contradicción semántica entre claves con distinto nombre | Detectar sinonimia abierta requiere inferencia no determinista. | Sugerir alias/conflicto al operador; en TCB solo viven alias gobernados y cheques dimensionales/algebraicos. |
| **S22 (anom.)** | Anomalías estadísticas en ritmo de aprobación humana | Perfilado conductual tiene falsos positivos que bloquearían emergencias reales. | Alerta fuera de banda; en TCB solo viven quórum `k`-de-`n`, separación de dominios y rate-limits duros. |

---

## 8. Piso de Sustrato y Canales Laterales Microarquitectónicos (Evidencia & VCS)

*(Sección referenciada como `docs/threat_model.md §8` desde `docs/vcs_spec.md` y `architecture/scripts/sidechannel_flush_reload.py`.)*

### 8.1 Piso de sustrato fuera de alcance del software en espacio de usuario

1. **Compromiso de `root`, kernel Linux o hipervisor KVM/Firecracker:** escalada local a `root`, bugs de escape en KVM, lectura directa de `/proc/<pid>/mem` o `ptrace` como `root`, o alteración privilegiada de `systemd`/`nftables`/eBPF (en modo GPU passthrough se suman IOMMU/VFIO y firmware de GPU; ver `docs/gpu_mode_plan.md`).
2. **Toolchain base (*Trusting Trust*):** binarios comprometidos a nivel distribución en `CPython`, `libsqlite3`, `OpenSSL`/`cryptography`, `gcc` o el kernel verificador de Lean 4.
3. **Ataques físicos y de DRAM:** acceso físico al host desbloqueado, DMA externo o *fault attacks* de memoria como **Rowhammer** (mitigados parcialmente por ECC/TRR en hardware, fuera de las garantías lógicas del Monitor).
4. **Coerción o colusión humana fuera de banda:** compromiso simultáneo de la totalidad del quórum `k`-de-`n` fuera del sistema.

### 8.2 Canales laterales microarquitectónicos en microVMs y sandboxes

El aislamiento lógico de HCMA (`vsock`, rootfs RO, `bwrap`, microVM con pin fail-closed) controla **canales explícitos** (red, filesystem, syscalls). Ninguna de esas barreras elimina por sí sola canales laterales sobre recursos de CPU compartidos (LLC/L3, predictores de salto PHT/BTB, buffers MDS):

| Amenaza | Mecanismo | Relevancia para HCMA |
| --- | --- | --- |
| **Caché (Flush+Reload, Prime+Probe)** | Tiempos de acceso a líneas de LLC compartida filtran actividad | Relevante cuando dominios comparten páginas físicas (`bwrap`) o vías de L3 (microVM en el mismo CCD/socket). |
| **Spectre (PHT, BTB) / Meltdown** | Ejecución transitoria especulativa codificada en caché | Depende de microcódigo, kernel y topología SMT/time-slicing del host. |
| **MDS (RIDL / ZombieLoad / Medusa)** | Muestreo de buffers microarquitectónicos entre hilos | Crítico en CPUs Intel vulnerables (ver arXiv:2311.15999 sobre Firecracker). |

**Referencia científica y tres propiedades distintas de aislamiento:** Weissman et al. (*"Microarchitectural Security of AWS Firecracker VMM for Serverless Cloud Platforms"*, arXiv:2311.15999, 2023) demuestran que Firecracker no provee aislamiento microarquitectónico inherente (variantes de Medusa y Spectre-PHT incluso con SMT deshabilitado por *time-slicing*). Siguiendo `docs/sidechannel_crossdomain_poc.md`, HCMA distingue tres propiedades independientes:

1. **Aislamiento de proceso (UID/capabilities/namespaces):** ✅ cumplido tanto en `bwrap` (`--unshare-all`) como en microVM Firecracker.
2. **Aislamiento de memoria física (sin páginas compartidas):** ✅ cumplido en **microVM Firecracker**; ❌ **no** en `bwrap` (que bind-monta `/usr` y `/lib` en solo-lectura, compartiendo páginas físicas de `libc` con el host).
3. **Aislamiento microarquitectónico (LLC / timing):** ❌ ninguno de los dos lo garantiza por defecto mientras compartan L3/controlador de memoria en un mismo host.

**Evidencia experimental medida en host de referencia (2026-12-15, AMD Ryzen 3 5425U, microcódigo `0xa500014`, kernel `7.2.12`):**

* `bwrap ↔ host` (`libc` compartida, `sidechannel_crossdomain_bwrap.py`): **Flush+Reload observable con gap de 395 ciclos** (self-observation 40–68 % vs. azar 0.4 % en `sidechannel_flush_reload.py`).
* `guest Firecracker ↔ host` (memoria física separada): contención L3 de **+20 ciclos** (idle 70 vs. hammer 90; reducción ~20× respecto de `bwrap`, pero interferencia no nula).
* **Partición de caché (CAT / AMD QoS, `docs/vcs_spec.md` §8.1):** provee **`CAPACITY_ISOLATION`** (+306 → +114 ciclos, ~2.7×), pero **no `TIMING_ISOLATION`** (residual clasificado honestamente como `LIKELY_SHARED_MICROARCHITECTURAL_CONTENTION — CAUSE_UNCONFIRMED`).

### 8.3 Decisión de alcance, criterios de reapertura (`T1–T4`) y gate VCS

* **Decisión vigente:** en despliegue *single-host / single-tenant*, el canal lateral temporal microarquitectónico se declara **riesgo residual aceptado** (separado de la integridad lógica del store `I1–I13`).
* **Condiciones de reapertura obligatoria:** **(1)** paso a operación *multi-tenant* con tenants mutuamente no confiables en el mismo host físico, o **(2)** ejecución continua de código nativo arbitrario no confiable junto a secretos de alta sensibilidad sin separación de máquina física. Al reabrir, aplican los requisitos de proceso **T1** (inventario de fronteras), **T2** (topología de núcleos/SMT/LLC), **T3** (verificación reproducible con canarios sintéticos y registro de CPU/microcódigo/kernel) y **T4** (aceptación firmada con vencimiento).
* **Conexión con el camino de ejecución (`vcs.execution_gate()`):** tanto `sandbox.run_sandboxed` como `tool_supervisor.run_task` consultan `vcs.execution_gate()` antes de ejecutar (`HCMA_VCS_MODE=COMPATIBLE` por defecto; en `STRICT` rechaza fail-closed con `BLOCKED` si no puede demostrarse el nivel de aislamiento requerido, declarando siempre `TIMING_ISOLATION = false` en single-host; ver `docs/vcs_spec.md` §13.1).

---

## 9. Validación Continua y Reglas de Mantenimiento

1. **Criterio de aceptación empírico:** cada invariante del TCB tiene correspondencia ejecutable en `architecture/scripts/test_refinement_lean.py` (`50/50 PASS`), `architecture/scripts/test_lean_differential.py` y `architecture/benchmark/faults.py` (`FalseAcceptance == 0` y `FalseRejection == 0` en familias `GOVERN`/`VERIFY`), verificable en un paso con `python3 tools/audit_tcb.py --check`.
2. **Criterio de promoción desde Fase B:** ningún vector de la Sección 7 puede presentarse como garantía activa en `README.md` sin cumplir simultáneamente los **Filtros 1 y 2** (§3), contar con implementación determinista, test adversarial y entrada verificada por AST en `docs/refinement.md`.
3. **Triaje de reportes y auditorías externas:** todo hallazgo reproducible sobre la Sección 5 se gestiona como issue de seguridad priorizado (`#280–#291`) exigiendo **cero fricción humana adicional**; los reportes sobre las Secciones 6 y 8.1 se documentan contra la frontera residual correspondiente salvo prueba de impacto directo sobre invariantes del TCB.
4. **Sincronización criptográfica:** cualquier cambio en el código del TCB cubierto por este modelo exige pasar la suite completa, `tools/audit_tcb.py --check`, regenerar y firmar offline `MANIFEST.sha256(.sig)` (`python3 hcma_attest.py --sign`) y validar con copia *out-of-tree* de `hcma_attest.py --check`.
