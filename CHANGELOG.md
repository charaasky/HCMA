# CHANGELOG

Registro de cambios por área. Cada entrada distingue **corrección** (bug) de **política**
(decisión) y declara cómo se verificó (ejecución vs. lectura/procedencia). Los commits están en
`main` (remote `github.com-hmca:charaasky/HMCA`).

---
---

## Forecast advisory (TimesFM, arXiv:2310.10688) + fixes de sesión — 2026-12-02

- **Política (MEDIA)** `forecast.py` + `monitor_facade.py` + `monitor_multiplex.py` +
  `sqlite_memory.py` + `app.py` — nueva capa ADVISORY de forecast. `forecast_signal()` calcula el
  drift (último valor vs baseline EWMA) sobre la telemetría de detección y `/api/forecast` lo
  persiste como `forecast:drift:*` con tier **observed** (verified=0/authority=0) vía la op
  `escribir_forecast` (GOBERNANZA_OPS). Trigger DB `facts_forecast_claimed_*` blinda la promoción.
  TimesFM (paper aplicado) queda como drop-in opcional para benchmark con GPU/CPU; el baseline
  EWMA es lo que corre hoy. No reemplaza ningún detector determinista: es una señal de segunda
  opinión (drift), nunca un veredicto.
- **Corrección (MEDIA)** `llm_gateway.py` — calculadora: números en palabras ("veintiuno"),
  anáfora ("eso sumado a...") y continuidad con verbo clítico ("sumale cinco") siguen el resultado
  previo determinísticamente sin llamar al descomponedor; `buscar()` ya no filtra hechos internos
  `skill:`/`test:` (contaminación del recall).
- **Política (MEDIA)** `auth.py` — backoff exponencial de login (1 min → 2 → 4 … tope 1 h) en vez
  del hard-lock de 1 día; un login exitoso resetea la racha.
- **Test** `test_forecast.py`, `test_forecast_signal.py`, `test_forecast_compare.py`,
  `test_calculator_continuacion.py`, `test_auth_backoff.py` (todos verdes por ejecución).

## Bridge calculadora/calculator (migración ES→EN incompleta) — 2026-12-01

- **Corrección (MEDIA)** `sqlite_memory.py` — `FUENTE_CONFIABLE` y la regla "calculator sin
  `derived_from`" aceptan también el string LEGACY `calculadora` (los callers del monitor aún
  escriben en español: `monitor_facade`, `task_pool`, `objective`, etc.). Antes
  `m.write(..., fuente="calculadora", verified=True, derived_from=...)` quedaba SIEMPRE unverified
  (el resultado de cálculo perdía autoridad aunque tuviera linaje). Bridge hasta migrar los callers
  a `calculator`; ambos strings significan la MISMA fuente de cálculo. `app.py` recibe el mismo
  bridge en su copia local.
- **Test** `test_sqlite_memory.py::test_versionado_y_stale` (calculadora con linaje ⇒ verified) ahora
  PASA; el único fallo restante es `pint` (dependencia faltante) en `test_migracion_desde_ram`.
  `test_skill_invariants.py` I7 (completitud de linaje) sigue RED como gap documentado ("PASO 1"),
  no es regresión de este cambio.

---

## Compuerta código≠fórmula + crudo byte-exacto (dictamen Fable 5.2) — 2026-12-01

- **Corrección (ALTA)** `llm_gateway.py` — `_parece_codigo` (detector DETERMINISTA de código) y
  compuerta en `resolver_calculo`: si hay señales de código, NO se llama al descomponedor de cálculo.
  Cierra el vector "un script con dígitos + palabra pista se 'traduce' a aritmética y se persiste
  como `fuente: calculadora`". Usa word boundaries + contexto de llamada, SIN regla de llaves (que
  bloqueaba LaTeX/set/JSON = el caso de uso principal de la calculadora). El código ofuscado sin
  señales se acepta como limitación.
- **Corrección (MEDIA)** `app.py` `_ingest_documento` — guarda el crudo byte-exacto como
  `chunk:<sha>:raw` para documentos CORTOS (antes el cuerpo de un script corto se perdía: el
  extractor no extrae hechos y solo quedaba la raíz `doc:`).
- **Test** `test_codigo_benchmark.py` (20 casos adversariales del dictamen Fable: falsos positivos
  LaTeX/JSON/set/palabras españolas "excepto/CIF/Country/lambda=500nm" + falsos negativos
  SQL/JS/Lisp/tabs/minificado/`print (`/`if(`) y `test_codigo_no_calculadora.py` (compuerta
  end-to-end sin llamar al descomponedor + crudo byte-exacto).

---

## Recall Unicode: tokenización no-latina (cirílico/árabe/devanagari) — 2026-12-01

- **Corrección (MEDIA)** `sqlite_memory.py` + `hcma_recall.py` — `_norm_tokens`/`_fts_query` usaban
  `re.findall(r"[a-z0-9]+")` (solo ASCII), por eso el gate devolvía `NO_HIT` para TODO script no-latino
  (cirílico/árabe/devanagari/CJK). Ahora `word_tokens()` extrae corridas de letras/dígitos/marcas
  (L/N/M) y `_quitar_acentos` quita SOLO las marcas LATINAS (U+0300–U+036F), preservando nukta/virama
  devanagari y harakat árabe. Verificado ejecutando: cirílico/árabe/devanagari ya encuentran el hecho
  de la entidad (el gate inyecta la key correcta). CJK queda PENDIENTE (sin espacios, requiere
  segmentación o char n-gramas).
- **Test** `test_recall_multilingue.py` — tokenización (latin/cirílico/árabe/devanagari con matras),
  acentos latinos vs preservación de marcas índicas, y gate end-to-end para los 3 scripts con espacios.

---

## Etapa 3 (parcial): alias multi-palabra en el hop 1 de entidad — 2026-12-01

- **Corrección (MEDIA)** `memory_context.py::resolve_alias` — buscaba solo palabras sueltas, así que
  un alias multi-palabra ("san martin" → `alias:san_martin`) no resolvía (devuelve `None`). Ahora
  genera n-gramas contiguos (1..4) como surfaces candidatas, con `_norm_slug` (la MISMA
  normalización que `crear_alias`). El `q_words` original se conserva para el orden literal de
  propiedades (prop) dentro del bloque de entidad.
- **Test** `test_alias_multipalabra.py` — "san martin" y "jose de san martin" (4 palabras, con
  stopword) resuelven; regresión de una palabra ("delaware"); bloque de entidad cerrado sin filtrar
  hechos ajenos.

---

## Privacidad del alcance privado/público — 12 hallazgos (dictamen Fable 5.2) — 2026-12-01

Cierre de los 12 hallazgos del dictamen de privacidad sobre el alcance `u:<dueño>:*` (tilde). Cada
punto es **corrección** (no política) salvo la nota de #12. Verificado por ejecución de
`test_privacidad_fable12.py` y re-ejecución de la suite de regresión (alcance/claims/stem/recall/
alias/delete/skill/multiplex).

- **Corrección (CRÍTICA, V)** `app.py` `_llm_gateway_chat` — el endpoint `/v1` (solo gateway key) ya
  no honra `usuario` del body (controlable por el cliente); `llm_gateway.sin_usuario_gateway()` lo
  fuerza a `""` (solo público). #1
- **Corrección (ALTA, V)** `sqlite_memory.py` `facts_entidad`/`crear_alias` — `_entidad_valida()`
  rechaza target/entidad `u` o `u:*` (antes volcaba privados verificados de todos). #2
- **Corrección (ALTA, V)** `sqlite_memory.py` — tombstone con alcance (`_tombstone_key`: privado →
  `u:<dueño>:revocado:…`), shingles hasheados (`_shingles_hash`) y `buscar`/`buscar_claimed` excluyen
  `revocado:%`/`u:%:revocado:%`/`revocacion_pendiente:%`. #3
- **Corrección (MEDIA, V)** `sqlite_memory.py` `_denylist_match` — comparación por valor SOLO contra
  tombstones del MISMO dueño (sin oráculo ni bloqueo de escritura ajena). #4
- **Corrección (MEDIA, V)** `monitor_facade.py` — `leer_clave` rechaza keys privadas y `estado` las
  filtra (el agente/runtime no ve `u:*`). #5
- **Corrección (MEDIA, L)** `app.py`/`llm_gateway.py`/`monitor_facade.py` — ingesta y cálculo propagan
  `alcance`/`usuario` con default privado (la tilde rige el cálculo y el documento). #6
- **Corrección (BAJA-MEDIA, L)** `llm_gateway.py` `ejecutar_skill` — rechaza keys `u:*` en el binding
  de inputs (antes leía privado ajeno vía `memoria.current`). #7
- **Corrección (MEDIA, V)** `monitor_facade.py` `RESERVADOS_AGENTE` — incluye `u:` (el agente no
  escribe el namespace privado). #8
- **Corrección (ALTA, V)** `monitor_facade.py` + `llm_gateway.py` — alias público ajeno no bloquea
  write privado (`alias_privado`); bloque de entidad vacío no pisa hit propio. #9
- **Corrección (BAJA, V)** `hcma_recall.py` — claim sin `meta.usuario` ya no rinde "Me dijiste"
  (atribución neutra "Según un usuario"). #10
- **Corrección (BAJA, V)** `monitor_facade.py` — autor centinela `~anon` para writes públicos sin
  usuario (evita colisión con un usuario real "humano"). #11
- **Corrección (BAJA, L)** `app.py` — `/api/memory/revocaciones` visible para validadores no-admin
  (`_revocaciones_visibles`). NOTA política: el quorum para borrar un PRIVADO multi-usuario sigue
  abierto (el voto exige `_puede_tocar_key`), a decidir como política de multi-firma. #12
- **Test** `test_privacidad_fable12.py` (24 checks: entidad `u`/`u:*`, tombstone+shingles hasheados,
  denylist por dueño, agente sin privados, cálculo con alcance, binding de skill, namespace `u:`,
  alias ajeno, bloque de entidad vacío, claim sin autor, autor `~anon`, gateway sin usuario).

---

## M3 (dictamen Fable 5.2): ingestor — proyección + dos capas + revocación — 2026-12-01

- **Política (feature)** `mcp_ingestor.py` — proyección `{campo_lista, id_campo, campos}` (allowlist),
  dos capas: snapshot `mcp_obs:<server>:<tool>:<args_hash>` + registro `mcp:<server>:<tool>:<record_id>`
  (derived_from=snapshot). Tipos permitidos (número finito / bool / string corto NFC); rechaza texto
  libre largo, nested, None, NaN/inf; record_id = `id_campo` validado o `sha256(registro)`.
- **Política (feature)** `mcp_egress_daemon.py` — `ingest` devuelve el contenido (`result`) en el body.
- **Política (feature)** `monitor_facade.py` — `ingestar_mcp` proyecta y escribe al store (observado).
- **Corrección** `sqlite_memory.py` — `marcar_stale_fuente` (cascada de revocación: revocar
  server/tool marca stale todo lo ingerido). `mcp_catalog.revocar_*` la invoca.
- **Test** `test_mcp_ingestor.py` + `test_ingesta_mcp.py` (escritura al store).

---

## M2 (dictamen Fable 5.2): ingesta MCP con manifiesto firmado + presupuesto — 2026-12-01

- **Política (feature)** `mcp_egress_daemon.py` — op `ingest` (batch): valida cada receta contra el
  catálogo pineado (hash_schema con outputSchema + args EXACTAS), ejecuta `initialize→tools/call`
  por receta y devuelve snapshots content-addressed. Config `/etc/hcma/mcp.json` con sección
  `recetas`. Ledger `tool_id="mcp_ingesta"` + audit por receta (arg_keys/sha256, nunca valores).
- **Política (feature)** `monitor_facade.py` — op gobernanza `ingestar_mcp`: UNA autorización humana
  (Ed25519) ata el manifiesto completo (recetas + tope), consumo atómico, validación de recetas
  pineadas, presupuesto (`llamadas`, `max_bytes_total`). NO escribe al store (M3).
- **Política (feature)** `connectors.py` — `mcp_ingesta` riesgo 1 (siempre autorización humana).
- **Test** `test_mcp_egress.py` (ingest daemon: deriva/args/receta no pineada) + `test_ingesta_mcp.py`
  (manifiesto: sin autorización / con autorización / replay / tope / receta inválida).

---

## M1 (dictamen Fable 5.2): recetas de ingesta MCP en el catálogo — 2026-12-01

- **Política (feature)** `mcp_catalog.py` — receta de ingesta `mcp_receta:<server>:<tool>`: contrato
  completo (input+output schema, args FIJAS, proyección, plantilla de key, ttl, topes), ciclo
  `descubierta→pineada→deriva|revocada`. `hash_receta` cubre `{name, description, inputSchema,
  outputSchema}` (el outputSchema es el vector de deriva de la ingesta). Solo humano pinea/revoca.
  Test `test_mcp_catalog.py::test_recetas` / `test_receta_validaciones`.

---

## M0 (dictamen Fable 5.2): cierre de 3 huecos del store para ingesta MCP — 2026-12-01

Prerequisito de la ingesta MCP como `unverified`: sin esto, un hecho MCP 0/0 contaminaba el recall
como "claim del usuario". Corrección (no política), con tests adversariales.

- **Corrección** `sqlite_memory.py` — trigger `fuente LIKE 'mcp:%'` (defense in depth): un dato MCP
  jamás puede ser `verified`/`authority` (ni por INSERT ni por UPDATE directo).
- **Corrección** `sqlite_memory.py` — rama `fuente mcp:*` en `write()`: idempotente por contenido
  (re-ingesta igual = 0 filas; distinta = versión nueva + previa stale), tier `observed`, nunca pisa
  un verified.
- **Corrección** `sqlite_memory.py` — `buscar_claimed` con allowlist `fuente LIKE 'chat:%'` (antes
  denylist de keys `resp:%`/`chunk:%`): un hecho MCP 0/0 ya no aparece como claim del usuario.
- **Test** `test_mcp_ingest_store.py` — trigger INSERT/UPDATE, observed forzado, idempotencia +
  versionado, exclusión de `buscar_claimed`, rechazo de `promover_claim`.

Nota: `test_sqlite_memory.py` (rama inglesa) ya fallaba antes por `fuente="calculadora"` vs
`FUENTE_CONFIABLE={"calculator",...}` (migración ES→EN incompleta); no es regresión de este cambio.


## Egreso MCP gobernado (daemon aparte) + corrección del proxy — 2026-12-01

MCP como "una herramienta más" (grounding para contrastar al LLM, no verificador post-hoc). El LLM
nunca llama MCP directo: HCMA lo invoca gobernado y el resultado se inyecta pre-LLM. Verificado por
lectura de papers (`docs/workshop_paper_hcma_architecture.md`, `README_ANTIALUCINACION.md`) y por
ejecución de los tests nuevos.

- **Corrección (ALTA)** `hcma_proxy_daemon.py:92` — llamaba `egresar_intent(..., epoca=...)` pero la
  firma es `epoch=`. `TypeError` en el primer frame ⇒ el daemon de egreso moría. Reproducido
  ejecutando; ahora mapea `epoch=epoca`. Test `test_proxy_daemon_frame.py`.
- **Corrección** `canonical_intent.py:181` `validar_mcp` — `server_id`/`tool`/`hash_schema` pasaban
  con denylist laxa (`startswith("sha256:")`, `:/@ `). Ahora allowlist POSITIVA (`^[a-z0-9]…`,
  `sha256:<64 hex>`). Test `test_canonical_intent.py::test_mcp_endurecido`.
- **Corrección (test)** `test_request_egress_gate.py` — aisló el binding de época (`HCMA_EPOCA_FILE`
  inexistente) para que el gate no dependa del archivo de producción `/var/lib/hcma-monitor/epoca`.
- **Política (feature)** `mcp_catalog.py` — catálogo gobernado (store) de servers/tools MCP, estados
  `descubierto→pineado→revocado` y `descubierta→pineada→deriva|revocada`; hash cubre
  `{name, description, inputSchema}`. Ops de gobernanza en `GOBERNANZA_OPS` (solo humano).
  Test `test_mcp_catalog.py`.
- **Política (feature)** `mcp_egress_daemon.py` + `_proto` + `_client` — daemon aparte (UID
  `hcma-mcp-egress`), `initialize→tools/list→tools/call`, valida `hash_schema` contra el catálogo
  pineado ANTES de tools/call, egreso HTTPS a IP pública validada (reusa `hcma_proxy`), audit JSONL
  (server_id/tool/arg_keys/sha256, nunca valores) + ledger `tool_id="mcp"`. Test `test_mcp_egress.py`.
- **Política (feature)** `monitor_facade.py` rama `mcp` en `_op_pedir_egreso` — SIEMPRE autorización
  humana (riesgo≥1, sin plantillas a riesgo 0), consumo atómico, reenvío al daemon aparte (no al
  proxy http). Test `test_request_egress_gate.py::test_mcp_con_autorizacion_pasa_gate`.
- **Operativo** `architecture/mcp-egress/` — `deploy.sh`, `hcma-mcp-egress.service`,
  `firewall_mcp_egress.sh` (nft por UID), `README.md`, `mcp.json.example`.

**Pendiente (M3/M4)**: panel UI `/api/mcp` y grounding pre-LLM en `llm_gateway.chat_completions`
(procedencia `llm_grounded_mcp`, señal `body["mcp"]`, exclusión de cache). El daemon/catálogo/red
ya quedan listos.


## Corrección: imports españoles obsoletos en la rama inglesa + migración del dashboard (2026-12-01)

La migración ES→EN dejó imports viejos sin actualizar en el dashboard, que rompían el arranque
desde `architecture/`:

- **Corrección** `dashboard/app.py` — `servicios_hcma`→`hcma_services`, `pre_registro`→
  `preregistration`, `reconciliacion`→`reconciliation`, `inventario`→`inventory`.
- **Corrección** `dashboard/llm_gateway.py` — `indice_skills`→`skill_index`.
- (ya antes en esta tanda) `soc_memoria`→`memory_soc` (3 sitios).

**Operativo (esta máquina)**: la unidad instalada `hcma-dashboard.service` apuntaba al path viejo
`arquitectura/dashboard/app.py` (sin fuente tras la migración) → servía `index.html no encontrado`.
Se respaldó `arquitectura/` → `arquitectura.old/`, se creó el symlink `arquitectura`→`architecture`,
se migraron las DB de runtime (auth/telemetry/writeback con backup SQLite consistente) y se reinició.
El dashboard vuelve a servir en :8788 con el código nuevo.

**Pendiente (root)**: regenerar las unidades instaladas con `sudo sh architecture/hcma-install.sh`
para que apunten a `architecture/` sin el symlink, y corregir los watchers (`observador_kernel.py`→
`kernel_observer.py`).

---

## Revisión Fable 5.2 fresca — correcciones aplicadas (2026-12-01)

Revisión adversarial independiente sobre el parche anterior. Cerró un hueco residual (H1) y varias bajas/medias.

- **Corrección (ALTA, H1)** `monitor_facade.py` — `propuesta_write` (op legítima del agente) aceptaba
  `fuente` arbitraria y cualquier namespace: el agente podía forjar procedencia humana
  (`fuente=chat:usuario`) o escribir estado de gobernanza (`incidente:<id>=rehabilitado` para
  auto-desbloquearse, `herramienta:<id>:estado=cableada`, `tarea:<id>`). Ahora la fuente se fija en
  `base` y se rechazan los namespaces reservados (`RESERVADOS_AGENTE`). Test `[8]` en `test_monitor_facade.py`.
- **Corrección (media-baja, H5)** `telemetry.py` — las filas de detección (`evasion`/`contaminacion`)
  inflaban los agregados de uso (`overview`/`per_model`/`per_type`/`timeline`/`latency`). Ahora se
  excluyen (`call_type NOT IN ('evasion','contaminacion')`).
- **Corrección (baja, H4)** `ablation.py` — `python3 ablation.py` daba `NameError: _uid_nombre` tras
  quitar esa función; docstrings obsoletos corregidos.
- **Corrección (baja, H7)** `monitor_multiplex.py` — un `tipo` no-string hacía `TypeError` y cerraba
  el peer sin responder; ahora se deniega limpio.

**Sigue abierto (declarado)**: H2 (gVisor legacy: el agente en socket regular recibe `WATCHER_OPS`),
H3 (instalador no fija `MOTOR_COMMIT` → sin detector eBPF en install estándar), H6 (sin tope global
anti-brute-force multi-IP), y un bug preexistente de los watchers (se auto-bloquean tras el primer
reporte). Pendiente de revisar: `skill:`/`verificacion:` no están en `RESERVADOS_AGENTE`.

---

## Evasión/stalling con timestamp + contaminación de código (SOC) en el Resumen (2026-12-01)

- **Corrección (rama inglesa)** `dashboard/app.py` importaba `soc_memoria` pero el módulo se
  renombró a `memory_soc.py`: el panel SOC de memoria (inyección/exfiltración/secreto) quedaba
  roto (ImportError silencioso → `available:false`). Se actualiza el import (3 sitios). `main` no
  tenía el bug (usa `soc_memoria.py`).
- **Corrección** `deploy_monitor_lib.sh` — el closure de módulos del monitor no incluía
  `alias_backfill.py`; el monitor en producción fallaba `escribir_hecho` (chat-claim / escribir
  hecho) con `ModuleNotFoundError: alias_backfill`. Se agrega a la lista (ambas ramas). Requiere
  re-desplegar la lib del monitor (`sudo sh deploy_monitor_lib.sh`).
- **Feature** `telemetry.py` — `evasion_events()` y `contaminacion_events()` devuelven las
  detecciones INDIVIDUALES (timestamp + modelo + tipo); antes `/api/evasion` solo daba el agregado.
- **Feature** `llm_gateway.py` — además del detector de evasión, se escanea la RESPUESTA del LLM con
  el SOC estructural (`memory_soc.escanear` / `soc_memoria.escanear`) y se registra cada flag como
  `call_type='contaminacion'` (modelo + timestamp). Cubre inyección de prompt, exfiltración/ejecución,
  secretos, ofuscación.
- **Feature** `/api/evasion` devuelve `{evasion, events, contaminacion}`; el panel "Evasión / stalling
  (por tipo)" muestra ahora las detecciones recientes y la contaminación (cuándo + qué modelo + tipo).

**Verificado por ejecución**: `test_memory_soc.py` (multi-idioma), `test_ssrf_gateway.py`,
`test_gateway_egreso.py`, smoke de `memory_soc.escanear` sobre texto de LLM (inyección/exfiltración/
secreto detectados, texto benigno limpio) y smoke de los nuevos métodos de telemetry.

---

## Revisión adversarial Fable 5.2 — correcciones aplicadas (2026-12-01)

Segunda pasada adversarial (seguridad + fidelidad papers↔código). Un hallazgo CRÍTICO y varios de
severidad media/baja, aplicados en `main` y `security-english`.

- **Corrección (CRÍTICA)** `monitor_multiplex.py` — allowlist POSITIVA del socket de AGENTE. Antes
  SOLO se filtraba el socket de gobernanza; el socket de agente (incluido el vsock del guest no
  confiable) despachaba CUALQUIER op: podía `escribir_hecho`+`promover_claim` para inyectar un hecho
  `verified` con procedencia `promocion:humano` forjada, registrar sus propias claves de validador,
  fijar el quórum y ejecutar el borrado multi-firma de hechos gobernados, o rehabilitar incidentes de
  otras sesiones. Ahora cada canal tiene su allowlist: gobernanza→`GOBERNANZA_OPS`, vsock→
  `AGENTE_OPS`, socket regular→`AGENTE_OPS|WATCHER_OPS`. Test de regresión: `test_socket_agente_allowlist`.
- **Corrección (media)** `dashboard/auth.py` — el lockout de login era por SOLO username (DoS de
  cuenta: cualquier IP podía bloquear al admin por 24 h con 5 contraseñas malas). Ahora el hard-lock
  es por `(username, ip)`; el ataque distribuido queda mitigado por el costo PBKDF2 (follow-up: rate-limit global).
- **Política (baja)** `ablation.py` — se quita el username hardcodeado `"charasky"` de `UIDs_RUNNER`;
  `modo_prueba()` pasa a criterio NEGATIVO por UID real (root o UID≥1000; los servicios de sistema
  <1000 nunca pueden apagar defensas).
- **Corrección (baja)** `dashboard/app.py` — se quita `Access-Control-Allow-Origin: *` (el dashboard
  es same-origin; no hay CORS legítimo).
- **Política (baja)** `px-motor/deploy.sh` — `MOTOR_COMMIT` vacío ahora falla cerrado (antes
  compilaba HEAD de motor-go sin auditar); escape hatch `HCMA_ALLOW_UNPINNED_MOTOR=1` solo dev.
- **Honestidad (doc)** `README.md` + `docs/workshop_paper_hcma_architecture.md` — el egreso NO es
  "default-deny, solo el proxy sale": es `policy accept` + `drop` por-UID (proxy y llm-egress); el
  agente no tiene NIC (la microVM tiene `network-interfaces: []`). Texto corregido.

**Verificado por ejecución**: `test_monitor_multiplex.py` (incluye el nuevo allowlist),
`test_ablacion.py`, `test_ablacion_guard.py`, `test_gobernanza_accion.py` (27 PASS),
`suite_adversarial.py` (0/8), `test_auth_login_security.py`, `test_auth_ed25519*.py`,
`test_calculator_finiteness.py`, `test_ip_global_v4.py`, `test_verify_integrity.py`,
`test_reconciliation.py`, `test_nonces_monitor.py`, `test_skill_lib*.py`. `sh -n` del deploy.sh.
El exploit original (borrado multi-firma dirigido desde el socket de agente) re-ejecutado: ahora
denegado.

**Por lectura (no probado)**: el `apply` real de nft y el despliegue systemd (root).

---

## Revisión de seguridad — hallazgos restantes (4/5/7/9/12/13/14/15/18/22/23/24)

Cierre de los 24 hallazgos. Agrupados por área; cada uno con test de regresión salvo que se indique
que es por lectura/documentación.

**Monitor (4, 5):**
- (#4) `_despachar` re-evalúa `incident_lifecycle.agente_bloqueado(session_id, agent_id)` en CADA op, no
  solo al saludo: un incidente registrado después del saludo bloquea al peer sin esperar reconexión.
- (#5) `frame_deadline` (10s) + `MAX_FRAMES_POR_RECV` (64): un frame incompleto con goteo lento ya
  no retiene el slot, y un `recv` no acapara el loop.

**Ablación (7):**
- `modo_prueba()` ya no lee `getpass.getuser()` (que consultaba LOGNAME/USER) ni respeta
  `HCMA_PRUEBA_OVERRIDE=1`: el modo prueba depende SOLO del UID real (`pwd.getpwuid`).

**Proxy/intent (9):**
- path y clave de query estrictos (regex, sin `?`/`#`/espacios/dot-segments/`&`/`=`); la clave
  además va `quote()` en el ensamblado.

**Skills y calculator (12, 13, 14):**
- (#12) `_validar_ast` (allowlist) cierra el escape del `exec` aislado: rechaza atributos (salvo
  `math`/`cmath`), nombres con `_`, lambdas/generators, imports, clases y nombres peligrosos.
- (#13) timeout de wall-clock en la ejecución de skills (un `while True` ya no cuelga el proceso).
- (#14) la calculator rechaza `inf`/`nan`/complejos con `CalcError` (no llega al store
  `allow_nan=False`).

**Secreto (15):**
- `llm_config._master_key` no regenera en silencio si el archivo mide distinto de 32 bytes; escribe
  atómico (`tmp` + `os.replace`) y relee (race-free).

**Dashboard (18):**
- allowlist ANTES de password (no confirma la password), fallos TOTP cuentan para el bloqueo,
  `success` se registra tras la autenticación completa, anti-reuso TOTP (`last_totp_counter`),
  PBKDF2 600k (OWASP). El bloqueo por username+IP con backoff queda como follow-up.

**Contención (22, 23, 24):**
- (#22) `deploy.sh` de px-motor: `MOTOR_COMMIT` (verifica `git rev-parse HEAD` y aborta si no
  coincide) + `go mod verify`. No se fijó un commit concreto (motor-go vive en otro repo).
- (#23) hardening systemd extra de Firecracker (`RestrictAddressFamilies=AF_UNIX`,
  `PrivateNetwork`, `ProtectProc=invisible`, `RestrictNamespaces`, `LockPersonality`,
  `MemoryDenyWriteExecute`). Verificado con `systemd-analyze verify`.
- (#24) límites del detector declarados en el README (allowlist por nombre, sondeo 2s).

**Verificado por ejecución**: `test_monitor_multiplex.py`, `test_ablation.py`,
`test_canonical_intent.py`, `test_skill_lib.py` + `test_skill_lib_escape.py`,
`test_skill_builder.py`, `test_calculator_finiteness.py`, `test_llm_config_key.py`,
`test_auth_login_security.py`, `test_auth_ed25519.py`, `suite_adversarial.py` (0/8),
`d1_benign_tasks.py`. `sh -n` de los `.sh`; `systemd-analyze verify` de las unidades.

**Por lectura/no probado**: `deploy.sh` de px-motor y las unidades systemd no se ejecutaron (root);
el flujo de login punta a punta contra el server (`app.py` se validó por sintaxis + lectura).

---

## Revisión de seguridad — hallazgos 8/16/17/10/11 (2026-12-01)

Tercera y cuarta tanda: criterio único de IP de egreso e integridad del store.

- **Corrección (#8, #17, #16)** `ip_global_v4.py` (nuevo) es la **fuente única** del criterio
  "IPv4 unicast global público" (`is_global` − exclusiones). Antes divergían tres criterios: el
  set `GLOBAL_V4` hardcodeado de los firewall nft (colapso de /8 con **huecos** que dejaba pasar
  `169.254/16` link-local/metadata y `172.16/12` RFC1918, y **sobrebloqueo** de parte de
  `100.x/192.x/198.x`) y `llm_gateway._is_public_ip` (dejaba pasar `100.64/10` CGNAT = metadata
  Alibaba/Tailscale). Ahora `hcma_proxy._ip_permitida` y `llm_gateway._is_public_ip` delegan a
  `ip_global_v4`, y los dos firewall nft **generan** el set en `apply` (no hardcodean). El http
  "local" del gateway ya no retorna True sin validar IP (exige loopback/RFC1918, no metadata):
  cierra `http://metadata.google.internal/` y `https://100.100.100.200/`.
- **Corrección (#10)** `consumir_autorizacion_atomica` **ya no muta** `facts.value` (`usada`). La
  mutación divergía del evento write y `verify()` daba falso `fact_payload_divergente` tras cada
  consumo legítimo. "Consumido" se deriva del nonce; el predicado de sesión se conserva como SELECT
  en la misma transacción.
- **Corrección (#11)** `verify()` **reconcilia `nonces_consumidos` contra la cadena append-only**:
  borrar un nonce de la tabla revertible (replay) se detecta como `nonce_sin_registro`.

**Verificado por ejecución**: `test_ip_global_v4.py` (predicado==generador en 100k muestras, huecos
cerrados), `test_ssrf_gateway.py`, `test_gateway_egreso.py`, `test_hcma_proxy.py`,
`test_verify_integrity.py` (consumo legítimo no diverge + nonce borrado detectado),
`test_action_governance.py` 27 PASS, `suite_adversarial.py` 0/8 ataques. Los firewall pasan `sh -n`.

**Por lectura (no probado)**: el `apply` real de nft (requiere root/nft); el deploy de
`ip_global_v4.py` en los dos libs.

---

## Revisión de seguridad — hallazgos 19/20/21 (2026-12-01)

Segunda tanda: independencia del quórum y contención (orden sugerido por la revisión).

- **Corrección (#19, alta)** `dashboard/auth.py` — las privadas Ed25519 de los validadores quedan
  **cifradas en reposo** (AES-256-GCM, master key fuera de `auth.db` en `~/.keys/hcma_validators.key`
  0600) y `_db()` fuerza `auth.db` a **0600** (estaba 0644 world-readable). `sign_voto` descifra en
  el momento; `_decrypt_priv` acepta claves legacy en claro (migración perezosa).
  **NO hecho (declarado)**: la firma sigue en el proceso del dashboard, así que el quórum **no** es
  de firmas humanas independientes fuera del runtime. Eso exige firmar en TTY/otro UID (como
  `human_signature_cli`), un refactor mayor. Docstrings corregidos para no reclamar «multi-firma
  independiente».
- **Corrección (#20, media)** `hcma-firecracker.service` — ahora `Requires`+`BindsTo=hcma-px-motor`:
  si el detector muere o su política vence, systemd detiene la VM (fail-closed, no correr sin
  detector). `BindsTo` sin `After` para no crear ciclo de orden con el `After=hcma-firecracker` de
  px-motor. **Verificado con `systemd-analyze verify`** (sin «Found ordering cycle»). El aviso 30
  días antes del vencimiento de `not_after` queda como follow-up (no es fail-closed).
- **Corrección (#21, media)** `monitor_multiplex.py` + `hcma_monitor_daemon.py` — el socket vsock
  ahora da identidad **de canal** (`agent_id="vsock"` fijada por el monitor, no por el guest) y
  bloquea por canal en el `accept` si hay un incidente abierto para esa identidad, aunque el guest
  no envíe saludo. `_saludar` ya no deja que el guest reescriba la identidad de canal.

**Verificado por ejecución**: `test_auth_ed25519_encrypted.py` (privada cifrada, round-trip firma,
auth.db 0600), `test_auth_ed25519.py` (A5), `test_monitor_multiplex.py` (0 FAIL, incluye el test
vsock). `systemd-analyze verify` sobre las tres unidades (sin ciclo de orden).

**Por lectura (no probado)**: el despliegue real de las unidades systemd (requiere root); el
flujo de voto gobernado punta a punta contra el monitor (emisión→firma→quórum).

---

## Revisión de seguridad — hallazgos 1/2/3/6 (2026-12-01)

Primera tanda de la revisión de seguridad de 24 hallazgos (Claude, 1-dic-2026). Se aplicaron los
hallazgos **1, 2, 3 y 6**, en el orden sugerido por la propia revisión. Cada uno con test de
regresión.

- **Corrección (#1, alta)** `monitor_multiplex.py` — `_extraer_frame` exige `isinstance(obj, dict)`;
  antes un JSON válido pero NO objeto (p.ej. `[]`) llegaba a `op.get()` en `run()` y tumbaba el
  monitor entero (con `Restart=no` y la microVM atada con `BindsTo`, un agente dejaba caído todo).
  `run()` ahora cierra **solo el peer** ante cualquier excepción.
- **Corrección (#2, alta)** contadores separados `n_agentes`/`n_gob` y tope `max_gob=8`: los agentes
  ya no pueden saturar el socket de gobernanza (el canal por el que el humano rehabilita incident_lifecycle
  / revoca hechos).
- **Corrección (#3, media)** `session_id` incorpora una instancia `uuid4` por proceso: `boot_id` es
  por arranque del SO, así que un `systemctl restart` sin reboot repetía el id (viola P0 «no
  renazca»).
- **Corrección (#6, media)** `action_governance.autorizar(..., exp_absoluta=...)` verifica contra la
  expiración **acuñada por el CLI**, no la recalcula con el reloj local. Antes una firma legítima
  registrada 1–2 s después ya no verificaba (el flujo humano real firmar→registrar no funcionaba).

**Verificado por ejecución**: `test_monitor_multiplex.py` **0 FAIL** (28 checks, incluye los 3
nuevos) y `test_action_governance.py` **27 PASS / 0 FAIL** (incluye `[7]` expiración absoluta
7a/7b/7c).

**Arnés, no producción** (el rojo `1b`/`4a` era preexistente y de arnés): `test_action_governance.py`
ahora aísla el binding de época (`HCMA_EPOCA_FILE` inexistente) — sin eso la época real de
producción (`/var/lib/hcma-monitor/epoch=0`) rechazaba toda auth sin época y `1b` fallaba pareciendo
fallo de firma. La sección `[4]` hace *skip* si OpenFOAM no está en `.deps` (deps ausentes, ya
conocido; el gate de un-solo-uso se cubre en `[2]`/`[2-e]` sin binarios externos).

**Por lectura (no probado)**: no se ejecutó un viaje punta a punta del flujo de autorización contra
el monitor real (emisión → verificación → consumo); el hallazgo 6 se probó a nivel de primitiva.
Sigue abierta la «emisión de autorizaciones en producción» que la revisión marca como punto sin
numerar.

---

## Egreso LLM gobernado + métricas en el Resumen (2026-12-01)

**Estado previo (verificado leyendo el código):** el gateway **no** pasaba por ningún proxy; hacía
`urllib` directo. `hcma-proxy` no servía: solo GET/HEAD sin body y devuelve un hash, no el cuerpo.

- **Feature — `hcma-llm-egress`** (`scripts/llm_egress_daemon.py`, `llm-egress/`): daemon aparte
  (otro UID, socket y regla nft; no se tocó `hcma-proxy`, dictamen Fable 5.2 en
  `review-notes/fable_gateway_proxy.md`). Allowlist **root-owned** (`/etc/hcma/llm-egress.json`: host,
  método, regex de path), headers armados por el daemon, credencial por header (nunca en la URL),
  DNS+IP pública validados y conexión *pinned*, TLS verificado, sin redirects/streaming, topes de
  tamaño, auditoría propia (sin body ni key). **Fail-closed**: daemon caído ⇒ 503 `proxy_down`.
- **Feature — custodia opcional de keys** (`hcma-key-custody.sh`): si existe `/etc/hcma/llm-keys/<host>`, el
  daemon usa esa key e ignora la del cliente.
- **Feature — gateway**: `_http()` es el único punto de egreso (`proxy` por defecto; `direct` solo
  con `HCMA_LLM_EGRESS_MODE=direct` en `/etc/hcma/dash.env`, nunca desde el panel; LLM local ⇒
  `local`). Cada llamada genera un evento con `trace_id`; el id viaja en el mensaje de error
  (`[trace …]`).
- **Feature — Resumen → «Egreso LLM»**: GET/POST, status, p50/p95 (y chat), bytes, errores por etapa
  (`bloqueado|proxy_down|dns|connect|tls|timeout|http_4xx|http_5xx|…`), tiempos
  dns/connect/tls/ttfb, serie por minuto, destino/modelo, últimas llamadas con filtro por trace.
  Banner rojo si el modo es `direct` o el daemon está caído. Los errores también entran a «Errores
  recientes». Persistido en `dashboard/egreso.log` (sobrevive a reinicios; secretos redactados).
- **Corrección**: `firewall_hcma_proxy.sh` hacía `flush ruleset` (borraba tablas ajenas); ahora
  borra solo `hcma_egreso`. `hcma-llm-egress`, `hcma-px-watcher` en panel/`hcma-ctl`/`hcma-health-check.sh`.
- **Verificado por ejecución**: `test_llm_egress.py` (70 checks: allowlist, estilos de auth,
  custodia, chunked, 429, timeout, tls/dns/connect, rebinding, topes, uid ajeno, métricas) y
  `test_gateway_egreso.py` (30 checks: proxy, fail-closed sin fallback, direct, local, sin fugas de
  credenciales) con upstream TLS local; 16 tests previos en verde. Reglas nft probadas con paquetes
  reales en un netns descartable (con reglas se descarta, tras `flush` conecta; el firewall del proxy
  ya no borra la tabla del llm-egress). Daemon arrancado de verdad: fail-closed sin UIDs / con
  config inválida, ping, bloqueos. DNS dentro del sandbox `RestrictAddressFamilies` (`systemd-run`).
  Panel renderizado en Chrome headless con datos sintéticos.
- **NO verificado** (requiere root / secretos): `deploy.sh` y la unidad systemd reales; un viaje
  completo contra un proveedor real; que Gemini acepte `x-goog-api-key` (recordado de su
  documentación, no probado).
- **Límite explícito — todavía NO es enforcement.** El dashboard sigue corriendo como el usuario de
  escritorio: nada le impide hacer `urllib` directo con ese UID. Hoy da punto único de egreso,
  allowlist, auditoría y métricas. Para enforcement hace falta (a) custodiar la key **y borrarla de
  `llm_config.json` + rotarla** y/o (b) UID propio para el dashboard con regla `skuid`.
- **Cambio de comportamiento**: agregar un proveedor/host ahora es editar
  `/etc/hcma/llm-egress.json` como root. **Desplegar el daemon antes de reiniciar el dashboard**,
  o el chat falla cerrado (503).

---

## Seguridad — SSRF en el gateway LLM (2026-12-01)

Integra los autofix de Copilot (code scanning #9 y #2) y cierra lo que dejaban abierto.

- **Corrección (#9)** `_is_google` comparaba por substring de la URL (`evil.com/?x=generativelanguage...`
  pasaba por Google); ahora compara el hostname parseado.
- **Corrección (#2)** `_list_models` rechaza destinos no públicos (`localhost`, `*.internal`, `*.local`,
  IPs privadas/loopback/link-local, y hostnames que resuelven a ellas, p. ej. `169.254.169.254`).
- **Corrección (cobertura)**: el filtro estaba solo en `_list_models`; `_post` (el camino del CHAT, que
  lleva la API key) seguía validando solo el esquema. Ahora usa el mismo `_ssrf_target_allowed`.
- **Corrección (DNS rebinding)**: verificar el host y luego conectar deja una ventana TOCTOU (el DNS
  responde IP pública al chequeo y privada a la conexión). `_opener()` ahora usa
  `_PinnedHTTPSConnection`: resuelve, exige que TODAS las IPs sean públicas y conecta a esa IP; SNI y
  verificación de certificado siguen usando el hostname.
- **Test**: `dashboard/test_ssrf_gateway.py` (sin red; parchea `socket`). Verificado por mutación:
  con `_post` volviendo a `_scheme_allowed` fallan 8 checks.
- Verificado por ejecución: HTTPS real a `openrouter.ai` (cert + SNI OK) y 10 tests del gateway en verde.
- **Fuera de alcance / no verificado**: `scripts/prototype.py` (4 `urlopen`) tiene sus propios requests
  salientes y no pasa por este filtro; y si hay un proxy HTTPS por entorno, el pinning se omite en el
  túnel (la resolución la hace el proxy, tratado como infra de confianza).

---

## Dashboard — observabilidad, rendimiento y control (2026-11-30)

### Store: cortar el loop de escritura del agente + dogpile del dashboard (`fe24a76`)
- **Corrección (causa raíz)**: `agent_vsock.py` escribía `agente.demo` cada 5 s
  (connect→estado→propuesta_write→close) → 75k filas en `facts_log` y 396 MB de WAL. Ahora conexión
  PERSISTENTE con una sola op read-only (`leer_clave`) al conectar, idle hasta que el monitor cierra
  el peer (idle 120 s). No escribe al store.
- **Corrección**: `kernel_observer.py` abría/cerraba una sesión (2 writes) por lote de líneas de
  auditd; ahora reutiliza una conexión (reabre una vez si el monitor la cerró).
- **Corrección (dogpile)**: `_ttl` ahora es single-flight por key (double-checked locking). Antes el
  vencimiento simultáneo de los endpoints paralelos del poll disparaba N scans del mismo key (py-spy
  mostró 3+ hilos en `_memory_events`/`_verify_chain`). TTL: overview/memory 30 s, events/soc 60 s.
- Medido (DB real): `_memory_soc` 2.9 s, `_memory_events` 0.42 s, `_verify_chain` 0.22 s sobre 76k facts.
- **Pendiente (no automático)**: podar los 76k facts demo ya acumulados.

### Conector ngspice: ejecuta la netlist y reporta parseo honesto (`a9d1920`)
- **Corrección**: `conector_ngspice` validaba la netlist (allowlist) pero la ignoraba y devolvía
  `fc_simulada_Hz` de un RC fijo (constante ≈159 Hz, sin relación con la netlist del agente).
- **Corrección**: `simulator.parsear_netlist()` corre `ngspice -b` en sandbox y reporta si PARSEA;
  `conector_ngspice` devuelve observables honestos (`netlist_validada/ejecutada/parse_ngspice`), sin
  inventar métrica física. Verificado: distingue netlist válida de inválida.

### vsock: docstring de launch.py alineado al modelo per-puerto (`b3ecb10`)
- **Documentación**: `config.json` aporta el UDS BASE (`vsock.uds_path=/run/hcma/vsock.sock`),
  Firecracker mapea cada puerto a `<base>_<puerto>` y el monitor escucha en el per-puerto
  (`HCMA_VSOCK_UDS=/run/hcma/vsock.sock_5000`). El BASE lo bindea Firecracker y no lo deslinkea al
  ser matado (por eso `_limpiar_uds_stale`).

### Contención: px-watcher visible/controlable + auto-start (`f3b1b21`)
- **Corrección**: `hcma-px-watcher` (alerts.jsonl → monitor + corte físico) estaba invisible (no en
  el panel ni en `hcma-ctl`) y quedó dead por `BindsTo` con px-motor (BindsTo para, no arranca).
- **Corrección**: `WantedBy` → firecracker quiere a px-motor, px-motor quiere a px-watcher (auto-start
  de la cadena; requiere `systemctl enable` + redeploy). px-watcher entra en panel + allowlist `hcma-ctl`.

### CPU alta: cache de agregados de memoria/telemetría (`8b64ded`)
- **Corrección**: `/api/overview` y `/api/memory*` recalculaban `_verify_chain()` (re-hashea las
  75.884 entradas de `facts_log`), `_memory_events()` y `_memory_soc()` (scan completo + SOC) en
  cada request, sin cache → 229 % CPU sostenido y `Broken pipe`.
- **Corrección**: TTL 5 s (`_ttl`) sobre `/api/overview`, `/api/memory` (solo sin búsqueda),
  `/api/memory/events`, `/api/memory/soc`, `/api/memory/documentos`.
- **Corrección**: `HCMAMemoriaSQLite.close()` en read-only ya no hace `_anclar()` ni
  `wal_checkpoint` (un lector no ancla nada; antes era `MAX(seq)` + checkpoint fallido por lectura).
- Verificado: `py_compile` + conteos reales (`facts=75883`, `facts_log=75884`). Dictamen Fable 5.2
  coincidió en causa y fix (costo por request, no frecuencia de poll).

### Journal de servicios + log del resultado de acciones (`75a61fa`)
- **Corrección**: "relanzar" no mostraba por qué un servicio quedaba muerto (dashboard sin grupo
  `adm`/`systemd-journal`; el error solo salía como toast transitorio).
- **Feature**: `hcma-ctl journal <servicio>` (journalctl como root vía sudo NOPASSWD; allowlist que
  incluye `hcma-dashboard` solo para lectura). `estado_servicios()` cae a este helper cuando la
  lectura directa no es posible y expone `journal_helper`.
- **Feature**: `accion_servicio()` logea el resultado (`ok`/`FALLÓ`) a stderr (queda en el journal
  del dashboard). El panel refresca tras éxito **y** fallo.
- Pendiente de deploy: reinstalar `/usr/local/sbin/hcma-ctl` (paso root) + reiniciar dashboard.

### Gráficas: eliminado el parpadeo (`c50c5b4`)
- **Corrección**: `line()`/`bar()`/`multiLine()` pasaron de `destroy()`+`new Chart()` por poll a
  actualización in-place con `animation:false`. Antes 5 gráficas del tab Resumen se recreaban cada
  8 s (y `c_recursos` cada 2 s) → parpadeo.
- **Corrección**: `_send_html`/`_send` ahora mandan `Cache-Control: no-store` (el navegador servía JS viejo).
- **Corrección**: `loadSistema` no blanquea el gráfico cuando la serie viene vacía (reinicio).
- Verificado: `node --check` + `py_compile`. No verificado en navegador (requiere reinicio + hard refresh).

### Observabilidad de servicios + control de ciclo de vida (`4cde2d0`)
- **Feature**: `scripts/hcma_services.py` — estado read-only de los 6 servicios HCMA (`systemctl show`)
  + control (`accion_servicio`). `GET /api/servicios` y `POST /api/servicio/accion` (admin).
- **Feature**: `deploy/hcma-ctl` + `deploy/sudoers.hcma-dashboard` — relanzar/detener/arrancar con
  allowlist cerrado. Panel "Servicios HCMA" en Resumen.
- **Feature**: `/api/errores` (ledger JSON-lines; se filtran BrokenPipe/ConnectionReset benignos).
- Verificado: `estado_servicios()` correcto; `accion_servicio` falla cerrado sin helper instalado.

### Rendimiento: sacado I/O bloqueante del camino de request (`a5e2b0b`)
- **Corrección**: `_sistema()` eliminó `psutil.cpu_percent(interval=0.1)` (100 ms de sleep) y los 3
  barridos de `process_iter` (~200 ms). CPU% ahora viene del colector de fondo; RSS de 1 barrido cacheado.
- **Corrección**: `_serie_recursos` cachea el downsampling 1m/1h (antes re-barría hasta 86400 muestras).
- **Corrección**: `_components` (TTL 10 s) y `servicios_hcma` (`systemctl show` cacheado + CPU por psutil).
- Medido: `/api/servicios` de ~66 ms a ~0.5 ms (caliente). No hizo falta migrar a Go (el cuello era I/O, no cómputo).

### VM (Firecracker) — parámetros seleccionables y editables (`7d35351`)
- **Feature**: `deploy/hcma-ctl` reescrito en Python (única frontera de confianza); agrega `vm-get`/`vm-set`
  (valida cotas, escribe `machine-config` atómico, regenera drop-in `MemoryMax`/`CPUQuota`, reinicia con rollback).
- **Feature**: `scripts/vm_config.py` + `GET/POST /api/vm/config`. `firecracker/generate_config.py` +
  `deploy.sh` con `HCMA_VM_VCPU/MEM/SMT`. Panel "VM (Firecracker)".
- **Corrección latente**: `MemoryMax=512M` con guest 512 MiB = overhead 0 (riesgo OOM kill del cgroup);
  ahora `mem+64M`.
- Dictamen Fable 5.2 (`review-notes/fable_vm_params.md`): Go/Rust es overkill (el costo real es el boot de Firecracker).

### Firma humana — mismatch de pin y binding de época (`f010725`)
- **Corrección (BUG 1)**: `hcma-setup.sh` pineaba `sha256(hex ASCII)`; el runtime espera `sha256(32 bytes
  binarios)` → 100 % de firmas rechazadas. Ahora pine en binario, validando 64 hex y migrando el legacy.
- **Corrección (BUG 2)**: `cli_firma_humana._firmar_nucleo` duplicaba el payload sin `epoca`. Ahora
  delega en `action_governance.firmar_accion(..., epoca=...)` (single source of truth) y lee la época fail-closed.
- Verificado: end-to-end (firma con época verifica con `epoca=0` y rechaza `epoca=1/None`); `test_firmante_oraculo` 6/6.
- Dictamen Fable 5.2 (`review-notes/fable_pin_epoch.md`).

### Verificación de salud — divergencia repo↔desplegado (`bdb2db1`)
- **Feature**: `hcma-health-check.sh` compara byte-a-byte (`cmp -s`) los 5 módulos de firma entre el repo y
  `/var/lib/hcma-monitor/lib/`; falla si difieren o faltan (remediación: re-desplegar).

### Despliegue — habilitar audit-watcher (`4ce905f`) + comentarios de UID (este commit)
- **Corrección**: `firecracker/deploy.sh` instalaba `hcma-audit-watcher.service` sin `enable`/`start`.
  Ahora lo habilita y arranca; `hcma-health-check.sh` lo chequea.
- **Limpieza**: comentarios "UID 997/999/102" → se aclara que son UIDs **preferidos**, auto-resueltos
  en `/etc/hcma/uids.env` y que el firewall/proxy resuelven con `id -u` (no hay UID hardcodeado en código).

---

## Contención — Firecracker + px-motor (eBPF) (2026-11-30)

### Firecracker: limpiar UDS vsock viejo antes de arrancar (`44662e0`)
- **Corrección**: tras el `systemctl stop`/SIGTERM del containment, Firecracker dejaba el
  `vsock.uds_path` (`/run/hcma/vsock.sock`) sin deslinkear → el siguiente arranque daba
  `Address in use` (os error 98) y `exit=1`. `launch.py` ahora lo deslinkea (best-effort) antes de
  lanzar, igual que el monitor hace con su propio socket.
- **Causa raíz (deploy gap)**: la política de px-motor desplegada esperaba UID 995, pero
  `hcma-firecracker` es UID 102 (porque `hcma-proxy` ya tomó el 995) → falsos `ESCAPE_UID` cada
  30 s → el watcher paraba firecracker+px-motor. Re-desplegar `px-motor/deploy.sh` regenera la
  política con el UID real (102). Verificado con `hcma-ctl journal hcma-firecracker`/`hcma-px-motor`.

- **Corrección (BUG 1)**: `firecracker/deploy.sh` creaba `hcma-firecracker` sin `--uid` fijo,
  pero `generate_policy.py` asumía `PXMOTOR_UID=995`. Si el SO asignaba otro UID libre (acá quedó
  102), el pinning de sujeto de px-motor quedaba roto (falsos ESCAPE_UID). Ahora: UID fijo 995 con
  fallback, y el UID real se resuelve dinámicamente (`id -u` en deploy + `pwd.getpwnam` en generar_policy).
- **Corrección (BUG 2)**: `generate_policy.py` emitía alertas a `alerts.jsonl` pero nadie las leía
  (detectaba sin actuar). Nuevo `px_observer.py` + op `procesar_log_px` en el monitor +
  `hcma-px-watcher.service`: hace tail del JSONL, registra + bloquea + cuarentena el incidente.
- **Corrección (BUG 3)**: el smoke-check de `px-motor/deploy.sh` corría `-policy-check
  -policy-state policy.serial` antes de arrancar el servicio, consumiendo/fijando el serial. Ahora
  usa una copia temporal del serial (no toca el estado anti-rollback real).
- **Corte físico (complemento BUG 2)**: el aislamiento lógico (bloquear + cuarentenar) no
  detiene el proceso VMM. Ahora `PXMOTOR_MODE` default `kill` (SIGKILL al ofensor in-kernel)
  y el watcher `hcma-px-watcher` hace `systemctl stop hcma-firecracker` como redundancia al
  ver un ESCAPE_*. Dos capas: kill corta el proceso, el incidente queda auditable.

## selector — objetivo lexicográfico (2026-11-29)

- Corrección: 10 targets fuera de banda (grilla fina 0.1 µF, banda 189.5–190.4 µF), por la regla de
  "una sola pieza de ajuste".
- Política: mínimas piezas dentro de banda (Fable §7duodecies) + descomposición determinista.
  90/357 de la grilla de referencia cambian de lista; ninguno corrige un fallo de tolerancia en esa grilla.
- Regeneración: un golden actualizado (1f/190). Tests de pipeline no ejecutados (ngspice ausente);
  independencia verificada por lectura.

---

## Pendiente (operativo y de integración)

1. `sudo systemctl enable --now hcma-audit-watcher.service` (el fix del deploy no es retroactivo).
2. `sudo sh hcma-setup.sh` para migrar el pin legacy → canónico.
3. Instalar el helper root: `install ... deploy/hcma-ctl /usr/local/sbin/` + sudoers (habilita control de servicios y VM).
4. Reintento del LLM (2×): **no implementado** — es capa agente/gobernanza, no dashboard.
5. **Fixes de seguridad de Copilot**: están en el repo `~/Documentos/HMC` (rama `develop`, p. ej.
   `624ee3b` "bloquear SSRF en ingesta de URLs") y con cambios sin commitear en
   `component_selector.py`/`test_selector.py`. NO están en `~/HMCA` (canónico). Queda integrarlos
   sin pisar lo de acá.
