# SESSION_STATE — estado compartido entre sesiones

> **Regla de uso (obligatoria, vive acá — no depende de que la sesión se acuerde):**
> toda sesión **lee este archivo antes de tocar git** (commit/push/rebase/reset/force-push) y lo
> **actualiza antes de cada push** (cambia los campos y agrega una línea al historial).
> Un solo agente con permiso de push por rama a la vez.

## no-tocar  ←  si no está vacío, FRENÁ: no operes esa rama/acción hasta que se libere

_(vacío)_

## Estado

- **branch:** `main`
- **HEAD:** `3d22ab9`
- **en-vuelo:** **2B COMPLETADA** — 66/66 ratificaciones firmadas (ML-DSA-44, `mauro`) y persistidas; snapshot `spec/lean/HCMA.ratifications.json` commiteado (`3d22ab9`); manifest re-firmado (654 archivos, `f8577224…`); tag `v0.3.0` (re-bootstrap de atestación); fix `deploy_monitor_lib.sh` (`signature_scheme.py`) + `HCMA_RATIFY_PUBKEYS` en Secrets. **Esperando CI 8/8 (run nuevo).** Resta: #231 Parte 2, #117, decisión `session_id`.
- **Próximos frentes (issues abiertos en GitHub):**
  · **#179** — auditoría red-team (5 frentes). El **Objetivo 3** (red-team de evasión en `test_vcs_redteam.py`, 10 vectores `CONTAINED`) ya quedó cerrado 2026-12-16; no duplicar al retomar.
  · **#231 Parte 2** — `hcma-vm-test.sh` sin opt-outs en host con `/dev/kvm` + *nested virtualization*.
  · **#117** — benchmark con prompts naturales + baseline RAG. El harness (`bench_117.py`, `issue117_generate.py`, `issue117_synth.py`) y la ablación determinista de erratas (`char`) YA existen; falta: brazos **modelo**/**humanos** (datos externos), `--freeze` del held-out y baseline RAG completo (BM25 + denso + rerank).
- **pendiente:**
  · _(follow-up #262, supply-chain, RESUELTO #267)_ `elan-init.sh` pineado por commit fijo `a39a93d` + SHA-256 en `ci.yml`. El bootstrap de las Actions externas quedó pineado por SHA en PR A.
  · _(follow-up #179/#264, sin issue propio — asserts chicos)_ (1) `test_restore_rollback_redteam.py`:
  faltan 3 sub-casos (divergencia/truncamiento contra `ancla.log` → `ancla_truncada`, autorización
  expirada dentro del snapshot restaurado, y `nonces.log` bloqueando replay a IGUAL época);
  (2) decidir sobre `session_id` NO firmado en `_action_payload()` (el binding de sesión descansa en
  integridad del store, no en la firma). La carrera `Popen`↔`_assign_pid` de `vcs.py` (#264) quedó
  CERRADA con la barrera `stdin` en PR A.
  · _(residuales operativos, sin issue propio)_ `hcma-llm-egress` key custody + `nftables` de bloqueo de
  egreso directo para `hcma-dash` (hoy opt-in, no default del instalador); ventana manual de
  `ancla_sin_firma` entre checkpoints firmados (`sign_anchor.py`/`sign_checkpoint.py`).
  · _(automatizar `/etc/hcma/mcp.json`)_ cableable vía `hcma-ctl`, PERO guardrail crítico: leer el
  snapshot pineado directo del **store** (no del payload del dashboard) y actualizar SOLO la sección
  `tools`; `servers` (host/port/auth/key_file, root-owned) queda inmutable para el plano web (si no, un
  dashboard comprometido redirige el egreso MCP a un host propio).
  · _(signing oracle → **#205**, CERRADO Opción B)_ el signer web queda acotado a votos del quórum
  (`voto_revocacion`/`voto_cambio_quorum`/`voto_accion_gobernada`); raíces de confianza (`autorizacion:*`,
  `checkpoint.sig`, `ancla.sig`, `MANIFEST.sha256.sig`, `2B`) se firman offline/TTY. Si a futuro se exige
  también el quórum 100 % out-of-band (Opción A), queda como decisión de diseño aparte.
  · _(2B ratificación Lean, **loop humano**)_ snapshot `--export`/`--check-snapshot` **MERGEADO** (#206).
  **PR A MERGEADO desbloquea**: `gateRead` ya tiene `nl` (0/66 obligatorias sin NL) y `ci.yml` pineado por SHA.
  Falta: generar/firmar el snapshot base de Fase 1 (**66** ratificaciones obligatorias, antes 64 por
  `asciiLower`/`asciiPrefix`) y fijar `HCMA_RATIFY_PUBKEYS` en Secrets para pasar el paso CI de
  *informativo* a *gating* (ver sección «2B — política de CI»). **2B NO depende de #205**: se firma con
  `sign_ratification.py` + clave offline (fuera de `hcma-signer`/dashboard), así que no queda expuesto
  al signing oracle del quórum web.
  · `ingest_mcp` fuera del panel (frontera UID). `schematic_svg.svg_to_pdf` in-process (SVG mínimo).
  · _(residual #178, sin issue propio)_ `style-src 'unsafe-inline'` (CSS injection, riesgo menor) pendiente de refactor de hojas de estilo.
  · _(residual `mcp_ingestor`, sin issue propio)_ fase 2 no transaccional: si `sqlite_memory.write()`
  fallara a mitad del lote quedarían escrituras previas; acotado (tier `observed` 0/0 + dedup M0), pospuesto.
  · _(orden P2)_ **auditoría adversarial MCP E2E** primero (corre en el mismo host, sin dependencias
  externas); **validación VCS en segunda máquina** a la espera de otra CPU (Intel L3 inclusiva / MBA).
  · _(siguiente fase, dinámica → **#231**)_ agotado el análisis estático (7 pasadas): (1) instalación
    integrada en VM limpia (`hcma-vm-test.sh`) **sin opt-outs** — reproduce en vivo la colisión
    `hcma-llm` (#226), el desfase `DASH_USER` (#220/#226) y el `setgid 2750` (#228) que #187 enmascaró;
    (2) fuzzing acotado sobre parsers de frontera (`canonical_intent.py`, `monitor_ipc.py`,
    `hcma_proxy._egresar_manual`, `calculator.py`) — valida los bordes de parseo de #229/#230.
  · _(auditoría 7 pasadas → issues consolidados)_ **#209** (quórum monitor + binding de `payload`),
    **#218** (Core/Auditoría: nonces `prev`, `_audit_anchor` truncamiento, checkpoint fail-open,
    `busy_timeout`+URI, `sign_head` atómico, `artifact.py`), **#219** (Dashboard/Auth/DoS: `auth.py`,
    `writeback.db`, deque rate limiter, `_TTL` monotonic, Slowloris, SSRF `_fetch_url_text`), **#220**
    (Deploy/Privilegios/CI: `px-motor` /tmp+UID+sed, `DASH_USER`+`HCMA_DASH_UID`, `hcma-audit`
    SO_PEERCRED, `test_hcma_ctl_vmm` huérfano; `skill_lib` bwrap RETIRADO — ya resuelto en `cdd7c8c`).
    **#221** (Ingesta: SSRF redirects/rebinding + zip-bomb OOM + fitz in-process), **#222**
    (`security_scan._clamscan` fail-open rc>=2), **#223** (tool_supervisor `sweep_orphans` SIGKILL +
    tool_guest retry + estado sin lock), **#224** (sign_checkpoint clave 0600 + write_anchor atómico +
    mcp_egress key_file), **#225** (concurrencia: llm_egress deadline, llm_vsock hilos, lean_verifier,
    hcma_services, `_test_omml.docx`, monitor_multiplex), **#226** (Deploy: colisión `hcma-llm`
    usuario/grupo + `DASH_USER` firecracker + código self-owned monitor/proxy lib), **#227**
    (Deploy/audit: auditd.rules + system_manifest.py + state_cutover.sh nonces.log + firecracker pin +
    provenance.py HMAC), **#228** (Deploy/setup: chown `DASH_USER` dashboard + `/etc` completo en
    `agent_launcher` + setgid 2750 + `dash.env` + key-custody), **#229** (Recall/parsers:
    `hcma_recall.resolve()` vs H3 + `hcma_proxy` `_dechunk`/`_snapshot` + RecursionError egreso),
    **#230** (Daemons/tests: `accept()` bloqueante + `_show_cached` stampede + test_agent_key_guard).
    Orden sugerido: #209 → #218 → #219 → #220 → #221 → #222 → #223 → #224 → #225 → #226 → #227 → #228 → #229 → #230.
  · _(P2, sin issue propio — nota consolidada)_ `memory_soc` (Unicode Bidi/Tags + ReDoS + invisibles);
    `dense_retrieval_service` logging/head-of-line + `retrieve_semantic` O(N) + `llm_config` sobrelectura;
    temp dirs kicad/ngspice; CI `requirements.lock`+`--require-hashes` + bandit coverage + `pyproject` 0.2.0;
    Lean `AGENT_RESERVED_NAMESPACES_EXTRA`; gVisor UIDs hardcodeados + copia silenciosa; typo `HMCA.git` +
    health-check/setup coverage + docs PQC `mldsa44`; metadato de esquema en `ancla.sig`/`checkpoint.sig`/`pubkey:`.
  Cerradas: **#182**/**#183** (P0), **#184** (wire protocol IPC), **#185** (`_memory_stats` O(1) +
  `pending_unverified_count` SQL), **#186** (UID hcma-dash + loopback), **#187** (E2E en VM, 22/1),
  **#188** (ancla_firmada), **#189** (ttyS0), **#190** (Chrome→pymupdf + calculator→bwrap), **#191**
  (atestación contención), **#192** (firmas fuera del dashboard → daemon hcma-signer), **#195**
  (watermark `_memory_soc`/`_memory_events`), **skill_lib** (impl LLM→bwrap, sin issue propio).
  **#209**, **#218**–**#230** (auditoría 7 pasadas, 14 issues cerrados en orden: #209 quórum+payload,
  #218 Core/Auditoría, #219 Dashboard/Auth/DoS, #220 Deploy/Privilegios/CI, #221 Ingesta,
  #222 security_scan, #223 tool_supervisor, #224 sign_checkpoint+mcp key_file, #225 concurrencia,
  #226 colisión hcma-llm, #227 deploy/audit, #228 deploy/setup, #229 recall/parsers, #230 daemons/tests).
- **decisión (pin autoritativo):** `LEAN_IMAGE_SHA256` se genera SIEMPRE por **red**. El cache
  (`HCMA_BUILD_CACHE=1`) es solo dev-local: content-equivalente pero NO bit-idéntico (mtimes +
  `env`/`tmp`), no usar para el artefacto canónico.
- **reserva futura (no pendiente):** microVM/gVisor para kicad solo si aparece una operación real que
  necesite GL/hardware (hoy `sch export pdf`, cubierto por bwrap). · Reproducibilidad **cross-day**
  (pin snapshot Debian + pin `elan-init.sh`) — ✅ verificada a 1 día (red-hoy == `a155d978`); el pin
  de snapshot queda para ventanas más largas (semanas/meses). · **Rotación por CVE**: proceso
  **documentado** en `docs/cve_rotation.md` (disparador manual, registro con formato, flujo de
  actualización que repite el pin inicial, conexión con `inventario:binario:*`). Revisión periódica
  del operador. · **Evidencia experimental de aislamiento:** ✅ bwrap (openfoam/kicad/ngspice) cubierto
  por `test_sandbox_escape.py` (red-team conductual, 7 vectores CONTAINED); ✅ guest Firecracker (Lean)
  cubierto por `test_tool_guest_escape.py` (5 vectores: net/hcma/dev/proc/root CONTAINED). · **Side-channels
  microarquitectónicos (baseline + cross-domain bwrap verificado):** `sidechannel_flush_reload.py`
  (Flush+Reload self-observation, canal OBSERVABLE, accuracy 40-68%) + `sidechannel_crossdomain_bwrap.py`
  (Flush+Reload **bwrap↔host** vía libc compartida, gap 395 ciclos, observable). **Escenario B guest↔host:
  prerequisito 1 CERRADO** (binario C `sidechannel_probe` con rdtsc + re-pin `LEAN_IMAGE_SHA256=dfaa9876`).
  **Prerequisito 2 parcial**: L3 caracterizada (8MiB/16-way/8192 sets/4 slices) + eviction set CONSTRUÍDO
  (100/100), pero Prime+Probe de un set NO funciona en Zen 3 (L3 víctima, L2 enmascara). Falta Prime+Probe
  víctima-cache-aware + set alignment guest↔host. Ver `docs/sidechannel_crossdomain_poc.md` §5. Tres
  resultados a conservar como evidencia **independiente**: capacidad de explotación (✅), eficacia de una
  mitigación, y regresión tras actualizar kernel/microcódigo/configuración.

## Próximo frente: #231 Parte 2 — checklist de VM (host con /dev/kvm)

**Estado:** Parte 1 (fuzzing de frontera) MERGEADO (#252). Parte 2 es la corrida integrada en VM
limpia CON KVM/nested virtualization, que cierra #231 y la auditoría. Requiere un host con
`/dev/kvm` (no disponible en el runner actual).

### 1. Prerrequisitos y pines del host (cero opt-outs)
- Confirmar `/dev/kvm`, *nested virtualization* activa (`kvm_intel`/`kvm_amd`), ~40 GB de disco
  libre y ~8 GB de RAM libre.
- Correr **sin** `HCMA_SKIP_FIRECRACKER`, `HCMA_SKIP_PX_MOTOR` ni `HCMA_SKIP_EGRESS`, proveyendo
  los pines reales (`FIRECRACKER_SHA256` y `MOTOR_COMMIT`).
- Verificar la dependencia `cryptography>=45` dentro de la VM si se prueba con el esquema por
  defecto `HCMA_SIGNATURE_SCHEME=mldsa44` (en #187, Ubuntu 24.04 traía `41.0.7` por `apt` y obligó
  a bajar a `ed25519`); confirmar si el instalador ya lo resuelve o registrar ese gap explícito.

### 2. Ejecución integrada
- Lanzar `cd architecture/vm && bash hcma-vm-test.sh` apuntando al `HEAD` actual de `main`
  (`f57489d` o posterior).
- Verificar `hcma-health-check.sh` en exit `0` con todos los servicios activos (`hcma-monitor`,
  `hcma-proxy`, `hcma-dashboard`, `hcma-signer`, `hcma-firecracker`, `hcma-px-motor`,
  `hcma-audit-watcher`, `hcma-px-watcher`, `hcma-llm-egress`).

### 3. Evidencias puntuales del endurecimiento (#218–#230 + #187)
- `hcma-vm-e2e.sh` 100 % en verde, incluyendo `ttyS0` (`LogNamespace=hcma-firecracker`), que en
  #187 quedó pendiente por skipear Firecracker.
- Permisos y UIDs/grupos:
  · `/var/lib/hcma-monitor/lib` y `/var/lib/hcma-proxy/lib` como `root:hcma-*` (`0750`/`0640`, sin
    `__pycache__` propio del daemon);
  · `/var/lib/hcma-monitor/store` en setgid `2750` (`hcma-monitor:hcma-audit`);
  · `/var/lib/hcma-dashboard` como state dir sin `chown` sobre el repo;
  · `/run/hcma/gobernanza.sock` en grupo `hcma-gov` (`0660`, con `hcma-signer` afuera);
  · usuario `hcma-llm-fwd` sin colisión con el grupo `hcma-llm`.
- `setup_admin.py` inicializando credenciales en `/var/lib/hcma-dashboard/auth.db`; `auditctl -l`
  cargando los watches de secretos nuevos sin abortar por rutas opcionales; `px-motor` pasando un
  segundo `deploy.sh` idempotente sin romper `-policy-check`; reglas `nftables` (`hcma_local_deny`
  IPv4+IPv6 + egresos) activas; `hcma_audit.py --garantia` devolviendo `ancla_firmada` tras
  `sign_anchor.py`.

### 4. Cierre y limpieza
- Volcar las salidas + commit exacto en #231, cerrar #231 y correr
  `sh architecture/vm/hcma-vm-teardown.sh` para liberar los ~40 GB de `.vm/`.

## Próximo frente: hallazgos de auditoría externa (#182, #183)

**Estado:** auditoría Gemini (2026-12-16) **verificada** contra el repo (`docs/external_audit_2026-12-16.md`).
Los dos P0 **cerrados**:
1. **#182 auto-atestación** — `verify_signature()` verifica INLINE con `cryptography` (no importa el
   shim del árbol); `--root <path>` para copias out-of-tree; gate de CI con el `hcma_attest.py` del
   tag anterior. Tests en `test_attest.py`.
2. **#183 flag `ARTIFACT_HASH`** — `current_authorization` exige el `hash_accion` almacenado por
   política propia (independiente del flag); `hcma-setup.sh` con `pipefail` + validación del pin +
   escritura atómica. Test en `test_ablation.py` (`[4]`).
Backlog P1 **con issue propio** (los 7 hallazgos de la primera pasada ya tienen issue):
ttyS0 sin monitoreo (#189, **CERRADO**), checkpoint firmado obligatorio (#188, **CERRADO**),
calculator/chrome subprocess desnudo (#190), E2E real firma/nftables/systemd (#187).

**Segunda pasada (2026-12-17, sección 3 del doc de auditoría):** triage de notas de diseño + tests.
2 hallazgos **ya-cerrados** (época fail-open → `EpochError`/`_EPOCH_UNSET`; Firecracker `MemoryMax`
ya con margen) y 2 **forward-looking** (GPU gate-only; LLM local parcial). Issues nuevos:
- **#186** aislamiento de firmas + UID dashboard (`hcma-dash` + `skuid`) — P1, **CERRADO** (UID+loopback-only; finding #1 firmas → #192).
- **#184** wire protocol IPC español/inglés (congelar/versionar esquema) — P1, **CERRADO** (envelope v1 en inglés + intent schema:1 congelado).
- **#185** `_HEAVY_LOCK` O(n) full-table en dashboard — P2, confirmado.

## Próximo frente: VCS (Verified Compute Separation)

**Estado:** especificación v0.1 completada · **implementación avanzada** (`vcs.py` + `test_vcs.py`):
backend CAT + capability discovery + reporte fail-closed + `verify_isolation` (protocolo 4 condiciones)
+ `verify_bandwidth` (efecto MBA sobre residual de timing). Ciclo crear→asignar→auditar→verificar
validado end-to-end con sudo. **MBA medido: residual no monótono (52.5/26.0/43.5), inconcluso** — sin
evidencia de que reduzca la interferencia temporal. **Paso 6 (aislamiento temporal) cerrado por
alcance**: no prometido en single-host; separación física como alternativa futura. **Paso 7
(portabilidad) cerrado a nivel de conformance**: fail-closed sin backend + parseo vendor-neutral
(`test_vcs.py`); queda residual explícito: validación de comportamiento en una segunda máquina
(`docs/vcs_spec.md` §11.2, checklist de 5 pasos). **Frente VCS cerrado** (7/7).

**Completado**
- Contrato portable `create/assign/audit/verify_isolation`.
- Backend CAT documentado.
- Test experimental de `CAPACITY_ISOLATION` (420→228, ~2.7x).
- Distinción normativa entre capacidad y timing.
- Modelo de evidencia por garantía (`requested/available/verified`).

**Próximos pasos**
1. ✅ Backend CAT (`create/assign/audit`) — implementado.
2. ✅ Capability discovery y detección de backend operativo — implementado.
3. ✅ MBA como backend experimental (`create(backend=MBA, mba_value=...)`, throttle de ancho de banda; no eleva garantía) — implementado.
4. ✅ `verify_bandwidth` (medir efecto del throttle MBA sobre el residual de timing) — **medido** (Ryzen 3 5425U, reps=12): residual 52.5 (2048) / 26.0 (1024) / 43.5 (512) — **no monótono, inconcluso**. MBA queda como throttle sin garantía. Causa del residual: `LIKELY_SHARED_MICROARCHITECTURAL_CONTENTION — CAUSE_UNCONFIRMED` (hipótesis, no hecho). Contadores PMU: solo `l2_cache_req_stat.ic_dc_miss_in_l2` expuesto (`amd_l3` no).
5. ✅ `verify_isolation` (protocolo §8/§12: 4 condiciones, criterio relacional, evidencia auditable) — implementado. La medición completa requiere root (testeable con sudo).
6. ✅ Aislamiento temporal — **cerrado por alcance** (2026-12-15): CAT mitiga capacidad; MBA no reduce timing de forma reproducible; `TIMING_ISOLATION` queda `verified:false` (no prometido en single-host). Separación física = alternativa futura. Ver `docs/vcs_spec.md` §8.1 + `docs/threat_model.md` §8.
7. ✅ Portabilidad — **cerrada a nivel de conformance** (2026-12-15): fail-closed en hardware sin backend (`create` lanza `VCSUnavailable`, nunca fabrica aislamiento) + parseo vendor-neutral de `resctrl` (`test_vcs.py`: simula cbm_mask 20-bit/8 closids ≠ de este host). Residual explícito: validación de comportamiento (CAT/`verify_isolation`) en una segunda máquina — checklist en `docs/vcs_spec.md` §11.2.

**Criterio de aceptación:** ningún backend puede elevar el nivel de aislamiento declarado sin evidencia verificable.

## Próximo frente: auditoría adversarial end-to-end (HCMA + VCS, #179)

**Estado:** conexión VCS ↔ threat model establecida (`docs/threat_model.md` §8, subsección "Conexión
VCS ↔ camino de ejecución"). **Cableado cerrado (2026-12-16):** el gate central `vcs.execution_gate()`
se invoca antes de ejecutar en `sandbox.run_sandboxed` (bwrap), `lean_verifier._execute_runsc`
(gVisor) y `tool_supervisor.run_task` (microVM Firecracker). Default COMPATIBLE (continúa y declara
honesto `NOT_ISOLATED`); STRICT bloquea con `ExecutionBlocked` si falta la garantía requerida.
Política por env (`HCMA_VCS_MODE`, `HCMA_VCS_REQUIRED`). **Objetivo 3 (red-team de evasión) CERRADO
(2026-12-16):** `test_vcs_redteam.py`, 10 vectores, todos CONTAINED; hallazgo corregido: runsc/gVisor
no pasaba por el gate.

**Objetivos (en orden):**
1. **Revisión adversarial del reporte VCS** — ✅ iniciada: dos hallazgos corregidos (a) `verified`
   ahora implica `available` (marcar TIMING no disponible como verificada NO produce ISOLATED);
   (b) `create()` solo escribe el recurso disponible (CAT sin MBA no escribe `MB:0=` → no EINVAL en
   HW CAT-only). Tests de regresión en `test_vcs.py`.
2. **Integración con HCMA** — ✅ **cerrada (2026-12-16)**: contrato `ExecutionPolicy` +
   `enforce_execution_policy` + gate central `execution_gate()` en `vcs.py`; cableado en
   `sandbox.run_sandboxed` (bwrap: openfoam/kicad/ngspice/lean-bwrap) y
   `tool_supervisor.ToolSupervisor.run_task` (microVM Firecracker, la VM no arranca si el gate
   rechaza; declaración en el ledger). Modo COMPATIBLE default: continúa y declara honesto;
   STRICT: rechaza BLOCKED si falta garantía requerida; VCS inaccesible → UNKNOWN. Regla rectora:
   nunca presentar parcial como completo. Tests en `test_vcs.py` + `test_tool_supervisor.py`.
3. **Red-team de evasión** — ✅ **cerrada (2026-12-16)**: `test_vcs_redteam.py` (10 vectores,
todos CONTAINED): default/STRICT, no degradación por env del hijo, config inválida fail-closed,
forja MBA, reporte forjado verified+available=false, bypass gVisor/runsc (corregido: ahora pasa
por el gate), microVM sin spawnear, vcs_decision adjunta. Hardening: `enforce_execution_policy`
exige que la garantía no esté `available:false`; `tool_supervisor` convierte config inválida en
`estado=error`. Límite de confianza documentado: la política `HCMA_VCS_*` es del entorno del
orquestador (no del hijo).

**Criterio de aceptación del hito:** un atacante no puede hacer que HCMA crea estar ejecutando una
carga aislada cuando VCS no puede demostrarlo.

## Próximo frente: 2B ratificación Lean — política de CI (cobertura + snapshot)

**Estado (verificado contra código):** 1B (`nl_origen`), 2B (firma out-of-band por validador vía
`sign_ratification.py`, desconectada del signing oracle de #205) y 3A (`ratification_coverage.py`)
YA están implementados. Lo único abierto es la **política de cobertura** y su **cableado a git-CI**.

### Alcance del gate (por categoría, no por techo fijo)
- **Fase 1 (piso):** toda declaración `opaque` / `axiom` / `inductive` / `structure` / `def` (hoy
  64, tras #103). Son el trust root (axiomas) + la semántica (ops, modelo de datos, invariantes).
- **Fase 2 (techo):** activar `--include-sustantivos` (teoremas con `derivado: false`). Totales
  dinámicos desde `spec/lean/HCMA.declarations.json` — NO fijar `74` (viene del conteo viejo 54+20;
  ya entraron sustantivos nuevos como `reach_trans`, `promoteAppend_length`). Al abrir la rama,
  actualizar los números viejos de `docs/explicar_lean.md` §9.
- Corolarios `[derivado]` exentos (cubiertos por el hash-del-cuerpo de su `def`).

### Mecanismo de snapshot (garantía criptográfica de 2B)
- `--export`: volcar el payload COMPLETO firmado por declaración: `teorema`, `hash_declaracion`,
  `estado`, `idioma`, `nota`, `autor`, `firma`, `pub_hex`, `esquema` → `spec/lean/HCMA.ratifications.json`.
  Chequear solo `estado`/`hash_lean` permitiría editar el snapshot a mano sin clave privada.
- `--check-snapshot`: re-correr `verify_ratification` contra las pubkeys AUTORIZADAS (ancladas vía
  secret/fingerprint de CI, igual que `HCMA_ATTEST_PUB_FP`). Registrar `esquema` en cada entrada
  evita el choque ed25519(default) vs ML-DSA mencionado en `sign_ratification.py`.
- Pin: añadir `spec/lean/HCMA.ratifications.json` a `PINNED` en `hcma_attest.py` (espejo de
  `spec/lean/HCMA.declarations.json`).

### Transición no bloqueante en `ci.yml`
- Activar el paso en dos tiempos: (1) generar/firmar el snapshot base de Fase 1, o correr
  `--check-snapshot` en modo INFORMATIVO hasta completar las 64 firmas iniciales; (2) pasarlo a
  *gating* una vez cubierto el piso (no trabar otros PRs antes de tener el set base ratificado).

### Fuera de alcance (decisiones aparte)
- Circularidad del comentario `--` (captura humana a ciegas) — decisión UX/flujo.
- Semántica formal de `ratify_spec` (en Lean solo está modelada como instancia de política).

-## Historial de ediciones

- `2026-12-21` · agente · **2B CERRADA** (commit `3d22ab9` directo en `main`): ceremonia 2B — 66/66 ratificaciones firmadas (ML-DSA-44, `mauro`) y persistidas vía `ratificar_teorema`; snapshot `spec/lean/HCMA.ratifications.json` exportado + re-verificado (`--check-snapshot`, 0 badsig); `HCMA_RATIFY_PUBKEYS` en Secrets; fix `deploy_monitor_lib.sh` (`signature_scheme.py` en `MODULOS` — dependencia faltante del daemon al ratificar); manifest re-firmado (654 archivos, `f8577224…`); tag `v0.3.0` (re-bootstrap del verificador out-of-tree: el `PINNED` de `ratifications.json` exige tag nuevo). **Freno: CI 8/8 verde (run nuevo).**

- `2026-12-21` · agente · **PR B (pre-merge, higiene)** — en `feature/pr-b-hygiene`: `dense_retrieval_service` (umask en `bind`, `_load_index` fuera del lock con re-chequeo `>= seq`, `HCMA_DENSE_MAX_WORKERS` en `_max_workers_from_env` + test), `build_rootfs_agent` itera `AGENT_MODS` (3 módulos), deriva documental (`explicar_lean` 64→66 + 17→18, `DEPLOYMENT_CHECKLIST` Ed25519→mldsa44 + GitLab→GitHub Actions, `action_governance`/`asymmetric_signature` HMAC→asymmetric + pin fail-closed). Manifest re-firmado (`3e54d96`, `f8577224…`, 653 archivos). **Freno: CI 8/8 verde + revisión del diff.**

- `2026-12-21` · agente · **PR A MERGEADO** (PR #269, merge commit `bf42187`, sin squash): `gateRead` nl (0/66 sin nl), `ci.yml` pineado por SHA (`checkout`/`setup-python`/`cache`) + comentario 2B 64→66, `vcs.py` barrera `stdin` robusta ante `BrokenPipeError` (probe `communicate(input='1')`, hammer try/except + close en finally). CI 8/8 verde. Manifest `f8577224…` (653 archivos). **2B desbloqueado.**

- `2026-12-21` · agente · **PR A (pre-merge, desbloqueo 2B + supply-chain + vcs)** — en `feature/gateread-ci-sha-vcs-barrier`: (1) `gateRead` nl completado (única obligatoria sin NL; se quitó la línea en blanco y se regeneró `HCMA.declarations.json`, **0/66** sin nl, `lean_sha256=83f201c5…`); (2) `ci.yml` pineado a commit SHA (`checkout@11d5960` v4.4.0, `setup-python@a26af69` v5.6.0, `cache@0057852` v4.3.0) + comentario 2B 64→66; (3) `vcs.py` barrera `stdin` (`read(0,&b,1)<=0`→exit; padre `stdin=PIPE`+write 1 byte tras `_assign_pid`; hammer liberado antes que el probe; robusta ante `BrokenPipeError`: probe `communicate(input='1')`, hammer try/except + close en finally). Manifest re-firmado (`54e6666`, `f8577224…`, 653 archivos). **Freno: CI 8/8 verde + revisión del diff.**

- `2026-12-20` · agente · **#205 MERGEADO** (PR #268, merge commit `a69f1c8`, sin squash): allowlist cerrada en `signer_service.py` (el daemon web solo firma `voto_revocacion`/`voto_cambio_quorum`/`voto_accion_gobernada`; rechaza fail-closed `spec_ratificacion`/`rotar_pubkey`/raíces + guarda `isinstance(domain, str)`), test negativo (incluye `domain=["voto_revocacion"]` sin TypeError) + docs (`threat_model` frontera dividida + distinción socket-daemon vs `humano_ed25519.key` bajo UID 102, `README`, `DEPLOYMENT_CHECKLIST`, `explicar_lean`). CI 8/8 verde. Manifest `f8577224…` (653 archivos). **Con #205 cerrado, agotado lo automatizable sin KVM/`resctrl`; resta 2B (loop humano) + #231 Parte 2 / #117 (infra/datos).**

- `2026-12-20` · agente · **#205 (pre-merge, Opción B)** — en `feature/205-split-signer-boundary` (PR, `Closes #205`): allowlist cerrada en `signer_service.py` (el daemon web `SO_PEERCRED == hcma-dash` solo firma `voto_revocacion`/`voto_cambio_quorum`/`voto_accion_gobernada`; rechaza fail-closed `spec_ratificacion`/`rotar_pubkey` y raíces `autorizacion`/`manifiesto`/`ancla`/`attestacion`), con guarda `isinstance(domain, str)` (sin TypeError ante `domain` no-string). Test negativo (incluye `domain=["voto_revocacion"]`) + docs (`threat_model` frontera dividida + distinción socket-daemon vs `humano_ed25519.key` bajo UID 102, `README` signer UID 102, `DEPLOYMENT_CHECKLIST` CSP `style-src`, `explicar_lean` clave offline dedicada). Manifest re-firmado (`2428d25`, `f8577224…`, 653 archivos). **Freno: CI 8/8 verde + revisión del diff.**

- `2026-12-20` · agente · **follow-ups MERGEADO** (PR #267, merge commit `02b9c75`, sin squash): 3 asserts restore + `session_id` re-check contra valor almacenado + `elan-init.sh` a commit fijo `a39a93d` + hash SHA-256. CI 8/8 verde. Manifest `f8577224…` (653 archivos).

- `2026-12-20` · agente · **follow-ups (pre-merge)** — en `feature/followups-restore-session-elan` (PR): 3 asserts de `test_restore_rollback_redteam.py` (ancla_truncada/expiración/replay a igual época) + `session_id` re-check en `current_authorization()` + pin SHA-256 de `elan-init.sh` en `ci.yml`. Manifest re-firmado (`f226dbe`, `f8577224…`). **Freno: CI 8/8 verde + revisión del diff.**

que mas 

- `2026-12-20` · agente · **#264 MERGEADO** (PR #266, merge commit `96d75f0`, sin squash): `vcs.py` fail-closed — `_assign_pid()` retorno verificado, `verify_isolation()` precondiciones (CAT + grupos + máscaras L3 disjuntas por dominio, `_parse_l3_masks` {dominio:máscara} rechaza repetidos/CDP), `mark_verified` con evidencia estructurada (rechaza bool/no-finitos, `reduction` full-precision) + `audit()` expone evidencia solo si `verified=True`; `finally` limpia tmp/restaura MB. CI 8/8 verde (357 passed). Manifest `f8577224…` (653 archivos). **Agotados los issues de código sin KVM/`resctrl`.**

- `2026-12-20` · agente · **#264 (pre-merge)** — en `feature/264-vcs-verify-isolation-evidence` (PR, `Closes #264`): `vcs.py` fail-closed — `_assign_pid()` retorno verificado (abortar inconcluso + `terminate`/`wait`, `try/finally` en el loop), `verify_isolation()` precondiciones (CAT + `group_path` distintos/≠ default + máscaras L3 disjuntas vía `_parse_l3_masks` multi-dominio), `mark_verified` con evidencia estructurada + `audit()` la expone. Carrera `Popen`↔`_assign_pid` documentada como residual. Manifest re-firmado (`4570425`, `f8577224…`, 653 archivos). **Freno: CI 8/8 verde + revisión del diff.**

- `2026-12-20` · agente · **#179 MERGEADO** (PR #265, merge commit `184837c`, sin squash): `test_restore_rollback_redteam.py` + `test_auth_context_tamper.py` + `test_contamination_chain.py` + 2 follow-ups `test_mcp_adversarial_e2e.py` (DNS rebinding secuencial TOCTOU + cleanup). CI 8/8 verde (357 passed). Manifest `f8577224…` (653 archivos). `#179` queda abierto solo por hardware/KVM (`#231` Parte 2). Follow-ups anotados: `session_id` no firmado (integridad del store, no firma) + 3 sub-casos no explícitos en restore (ancla.log/expiración/replay a igual época).

- `2026-12-20` · agente · **#179 (pre-merge)** — en `feature/179-redteam-restore-mcp-e2e` (PR, `Refs #179`): recorte ejecutable sin KVM. Nuevos tests `test_restore_rollback_redteam.py` (snapshot SQLite real + época estricta/nonces/ancla + reconcile + fail-closed), `test_auth_context_tamper.py` (mutación de contexto post-firma) y `test_contamination_chain.py` (cadena de contaminación vía `MonitorFacade`); `test_mcp_adversarial_e2e.py` con los 2 follow-ups de #204 (DNS rebinding secuencial TOCTOU + cleanup `finally`/docstring). Manifest re-firmado (`9c1a7ba`, `f8577224…`, 653 archivos). Side-channels de egreso/aislamiento y travesía UID de host → `#231` Parte 2. `#264` (vcs.py) abierto aparte. **Freno: CI 8/8 verde + revisión del diff.**

- `2026-12-20` · agente · **#262 MERGEADO** (PR #263, merge commit `b2e9a32`, sin squash): `T6_*` → `decide` + disjunción general `policy_agent_gov_disjoint` + `elan`/`lean` 4.36.0 cacheado en CI + `sys.exit(main())`/`SKIP:` explícito. CI 8/8 verde (`3m4s`, cache tibia). Post-merge (docs-only, directo en `main`, sin re-firmar): `README.md` §"Lean proofs (R2)" ya no afirma disjunción sin prueba general ni mirror a mano; `SESSION_STATE.md` suma la nota del bootstrap `elan` sin SHA-256 pineado. Próximo: **#179** (auditoría red-team MCP E2E).

- `2026-12-20` · agente · **#262 (pre-merge)** — en `feature/262-ci-lean-decide-diffs` (PR, `Closes #262`): `T6_small_key_full`/`T6_small_key_under`/`T6_large_key_two_thirds` pasan de `native_decide` a `decide` (ya **NO queda `native_decide` en ningún teorema**; solo en comentarios/ataques de red-team). **Disjunción general** `policy_agent_gov_disjoint` (`agentAllows op = true → governanceOp op = false`): SÍ demostrable — `agentAllows` es disjunción finita de 12 literales, `rcases` sustituye `op` por cada literal y `governanceOp` reduce a `false` (corrige el comentario que la afirmaba indemostrable por infinitud de `String`). `HCMA.declarations.json` regenerado (**170 decls**, **66 mandatorias**; el teorema es `kind=theorem`, fuera del set mandatorio por defecto). `ci.yml` cachea (`actions/cache@v4`, key por `lean-toolchain`) + instala `elan`/`lean` 4.36.0 para compilar `HCMA.lean` y correr `test_lean_differential` + `test_lean_spec_audit` en CI. `test_lean_differential.py` con `sys.exit(main())` (el `return 1` ya no se ignora) + `SKIP: lean no disponible (dependencia ausente...)` cuando falta el binario (matchea `ALLOWED_SKIP_PATTERNS`; no usar `lean` suelto que matchearía `clean`); `_lean_reserved_prefixes()` ahora falla explícito si `reservedNamespace` deja de usar cláusulas `asciiPrefix k "..."` (sin ramas opacas ignoradas). Docs (`README.md` + `spec/lean/README.md` + `docs/explicar_lean.md`) sin `native_decide` residual. Manifest re-firmado (`ceaf735`, `f8577224…`, 650 archivos). **Freno: CI 8/8 verde + revisión del diff.**

- `2026-12-20` · agente · **CORTE LIMPIO** — `main` en `1149341`, árbol limpio, **0 issues de las 7 pasadas + P2 residuales**. Mergeados sin squash en esta jornada: **#256**→#257 (CI hardening + pyproject + HMCA.git + gVisor), **#255**→#258 (memory_soc anti-ReDoS), **#254**→#259 (dense_retrieval_service + cache char), **#253**→#260 (metadato de esquema en .sig + docs PQC) y **#103**→#261 (espejo Lean↔código 46 prefijos + policy_agent_* con decide). Manifest `f8577224…` (650 archivos). Follow-up **#262** abierto. Próximos: #262 / #179 / #231 Parte 2 / #205 / #117 + 2B (loop humano, 66 ratificaciones).

- `2026-12-20` · agente · **#103 (pre-merge)** — en `feature/103-lean-code-sync` (PR, `Closes #103`): fusión `AGENT_RESERVED_NAMESPACES_EXTRA` → base (34→46) con mirror 1:1 Lean (`reservedNamespace`/`expected_reserved`) + mirror bidireccional en `test_lean_differential`; `policy_agent_*` `native_decide`→`decide` (helpers reducibles `asciiLower`/`asciiPrefix`); `HCMA.declarations.json` regenerado (66 mandatorias). CI NO compila Lean (hallazgo). Manifest re-firmado (`1e75012`, `f8577224…`). **Freno: CI 8/8 verde + revisión del diff.**

- `2026-12-20` · agente · **#253 (pre-merge)** — en `feature/253-sig-schema-metadata-pqc` (PR, `Closes #253`): metadato de esquema en `ancla.sig`/`checkpoint.sig` (autodescriptivo, anti-downgrade) + lectores retrocompatibles (hex crudo legacy / JSON sin scheme) + `active_scheme_name()`. Docs PQC alineadas a default `mldsa44`. Manifest re-firmado (`7ffba8f`, `f8577224…`, 650 archivos). **Freno: CI 8/8 verde + revisión del diff.**

- `2026-12-20` · agente · **#254 round (pre-merge)** — en `feature/254-dense-retrieval-mcp-ingestor` (PR, `Closes #254`): `dense_retrieval_service` head-of-line (hilos `BoundedSemaphore` + `_reject_saturated`/`_handle_conn` con `finally` que cierra `conn` y libera `_sem`; `.start()` fallido libera+cierra), logging sin fugas (`_log_error`), `_clamp_top_k` (bool→5), y `_get_index` con build fuera de `_lock` + doble chequeo `>= seq` + `seq_after` (reintenta si el store cambió durante el build — carrera de revocación). `memory_context._char_rank` cache de n-gramas precomputados por (db normalizada, MAX(seq), user), LRU, sin cache `:memory:`/seq ilegible. `mcp_ingestor` Fase 1/Fase 2 ya en `36c9c51` (anotado en el PR). Manifest re-firmado (`0234d84`, `f8577224…`, 650 archivos). **Freno: CI 8/8 verde + revisión del diff.**

- `2026-12-20` · agente · **#255 round final (anti-ReDoS sin regresión)** — en `feature/255-memory-soc` (PR #258): `_RE_EXFIL` reescrito con `\b<cmd>\b` + gap acotado `[^\n|]{0,200}` (elimina el solapamiento `\s+`/clase que era el O(n²) y además corrige falsos positivos `securl`/`micropython`); el gap incluye whitespace para preservar flags con espacios (`curl -s`/`wget -qO-`) que la versión `[^\s|]` había roto. `scan()` corre las regex de contenido sobre el texto con invisibles STRIPPED (cierra evasión por isolate/ZWSP pegado). Nuevo test `test_exfil_with_flags_still_detected`. Manifest re-firmado (`2d763f8`, `f8577224…`). **Freno: esperar CI 8/8 verde + revisión del diff antes del merge.**

- `2026-12-19` · agente · **#242 MERGEADO** (#251, merge commit `3c98be5`, no squash): provenance/objetivo/manifiesto/topología HMAC→asimétrica (dominios `procedencia`/`objetivo`/`manifiesto`/`topologia`; verificación solo con pública; `install_test_key()` con guard `RuntimeError` fuera de test mode + pin efímero; `verify` fail-closed ante `TypeError`; test cross-domain en `test_objective`). Sin `HCMA_HUMANO_HMAC_KEY`/`_human_key`/`_clave_humana` en código ni tests. CI 8/8 verde. **100 % de issues de código de las 7 pasadas cerrados.** Próximo: #231 (dinámica).

- `2026-12-19` · agente · **#247/#248/#249 MERGEADO** (#250, merge commit `f61b879`, no squash; los 3 P1 cerrados vía `Closes`, backlog en 0 P1): `physical_verifier` objective==0/None/NaN/bool → coherente False (error relativo contra 0 no definido, `tol_rel` holgado no rehabilita `f != 0`); `filtro._llm_judge` https-only + origin-binding de la key OpenRouter (`_origin(base) == https://openrouter.ai`) + gateway pineado (`_NoRedirect`+`ProxyHandler({})`+pinned DNS) + `error` sin `str(e)`; `skill_lib`/`skill_builder` I3 por `(impl_hash, spec_version, entrypoint)` + `_compare` fail-closed no-dict + `_evaluate_direct` delega en `_compare`. Revisión pre-merge: origin-binding, no-dict `obtained` y bool/`objective==0`. CI 8/8 verde. Manifest firmado alcanzable en `main` (`f8577224…`). **Próximo: #242** (provenance HMAC→asimétrica).

- `2026-12-19` · agente · **#230 MERGEADO** (#246, merge commit `b7b4eb7`, no squash): `accept()` no bloqueante (llm/mcp egress), `_show_cached` single-flight, escáner anti-deriva ampliado a constantes/f-strings + reserva `evidencia:`/`obligacion:`/`sim:`/`registro_fuentes:` (mcp:* ya en base). CI 8/8 verde, manifest firmado alcanzable en `main` (`f8577224…`). Rama borrada. **Catch-up del historial** (las sesiones #225–#229 no dejaron línea): #225→#240 (`0a0e20e`), #226→#241 (`5e15c76`), #227→#243 (`6dcb196`), #228→#244 (`17efd20`), #229→#245 (`a3135c6`). **Abiertos 3 P1 de la pasada 5** (sin issue previo): #247 `physical_verifier` objective==0→coherente=True, #248 fuga API key OpenRouter en `filtro._llm_judge`, #249 `skill_lib`/`skill_builder` I3 + tolerancias ignoradas. **Próximo: #242** (provenance HMAC→asimétrica) o **#231** (dinámica), según instrucción.

- `2026-12-19` · agente · **#224 MERGEADO** (#239, merge commit `e70016f`, no squash): `sign_checkpoint._generate_key` 0600/atómico + `write_anchor` atómico + `mcp_egress._credencial` confina `key_file` a `keys_dir` (con `isinstance`/`ValueError` y thread-eo de `keys_dir` por `_post_jsonrpc`/`_tools_call_once`/`atender`). CI 8/8 verde. Manifest firmado (`513955c`) alcanzable en `main`, 648 archivos, `f8577224…`. Rama borrada. **Próximo: #225** (concurrencia).

- `2026-12-19` · agente · **#224 revisión pre-merge (round 2)** — `_credencial` valida `isinstance(kf, str)` y captura `ValueError` de `commonpath` (fail-closed). Confirmado: `chmod` antes de `os.replace` en `_atomic_write` y `with os.fdopen(fd)` en `_generate_key`. Manifest re-firmado (648 archivos, `f8577224…`). **Freno: esperar luz verde + CI antes del merge.**

- `2026-12-19` · agente · **#224 resuelto** (en rama `feature/224-sign-checkpoint-mcp-keyfile`, PR pendiente): `sign_checkpoint._generate_key` con `os.open(O_CREAT|O_EXCL, 0600)` (sin ventana 0644 ni TOCTOU) + guard sin subdirectorio + print corregido; `write_anchor` atómico (`_atomic_write` temp+fsync+chmod+`os.replace`+limpieza); `mcp_egress_daemon._credencial` confina `key_file` a `keys_dir` (realpath+commonpath, bloquea `../` y symlinks) y `keys_dir` se thread-ea por `_post_jsonrpc`/`_tools_call_once`/`atender`. Tests `test_sign_checkpoint` (generate_key/write_anchor) + `test_mcp_egress` (key_file confinado) + `fake_post` acepta `keys_dir`. Manifest re-firmado (648 archivos, `f8577224…`). Suite 360 passed / 262 subtests. **Freno: esperar luz verde + CI antes del merge.**

- `2026-12-19` · agente · **#223 MERGEADO** (#238, merge commit `cbf1ad9`, no squash): `sweep_orphans` match exacto (`--api-sock`), lock sin bloquear I/O, `_bind_port_uds` 0600 + `_accept` SO_PEERCRED, `tool_guest.main()` retry de connect acotado + `handle_one_task` one-shot, `_append_log` serializado con `_LOG_LOCK`. Tests `test_orphan_match_exacto` + `test_sweep_orphans_parses_cid_and_no_false_kill`. CI 8/8 verde. Manifest firmado (`4ee5b9d`) alcanzable en `main`, 648 archivos, `f8577224…`. Rama borrada. **Próximo: #224** (sign_checkpoint + mcp_egress key_file).

- `2026-12-19` · agente · **#223 revisión pre-merge (round 2)** — `_append_log` serializado con `_LOG_LOCK` (dos appends concurrentes al JSONL no intercalan bytes) y test `sweep_orphans` end-to-end (`.pid` real → `int(cid)` → `_api(cid)` → no false kill). Manifest re-firmado (648 archivos, `f8577224…`). **Freno: esperar luz verde + CI antes del merge.**

- `2026-12-19` · agente · **#223 resuelto** (en rama `feature/223-tool-supervisor-orphans`, PR pendiente): `sweep_orphans`/`_pid_is_firecracker(pid, api_sock)` exige argv[0]==firecracker + `--api-sock` EXACTO (nunca substring); `threading.Lock` para `_next_cid`/`_active`/`_image_hash_cache`/`_ledger` fuera del I/O bloqueante; `_bind_port_uds` chmod 0600 + `_accept` `SO_PEERCRED==os.getuid()`; `tool_guest.main()` retry de connect acotado separado de `handle_one_task` (una vez, `try/finally sock.close()`, retorna siempre). Test `test_orphan_match_exacto`. Manifest re-firmado (648 archivos, `f8577224…`). Suite 360 passed / 262 subtests. **Freno: esperar luz verde + CI antes del merge.**

- `2026-12-19` · agente · **#222 MERGEADO** (#237, merge commit `3c46e60`, no squash): `security_scan` fail-closed (rc>=2/timeout → `ok:False` + `detalle`, sin falso evento malware; degradación honesta intacta; argv con `--`). Revisión pre-merge: el fallthrough ya cubre `rc<0` (señal) y `scan()` incluye `detalle` no vacío en `ok:False`. CI 8/8 verde. Manifest firmado (`47aaaf7`) alcanzable en `main`, 648 archivos, `f8577224…`. Rama borrada. **Próximo: #223** (tool_supervisor/tool_guest).

- `2026-12-19` · agente · **#222 resuelto** (en rama `feature/222-clamscan-fail-closed`, PR pendiente): `_clamscan()` devuelve `{av_disponible, malware_encontrado, detalle, error}`; `error=True` solo si ClamAV está instalado y el escaneo falla (rc>=2/timeout/excepción); `scan()` devuelve `ok:False` + `detalle` (con `av_disponible=True`, `malware_encontrado=False`) → `tool_lifecycle` bloquea en `if not res["ok"]` sin escribir un falso evento `herramienta.escaneo.malware`. Degradación honesta intacta (clamscan ausente → `ok:True, av:False, malware:False`). argv con `--`. NUEVO `test_security_scan.py` (5 caminos deterministas). Manifest re-firmado (648 archivos, `f8577224…`). Suite 360 passed / 262 subtests. **Freno: esperar luz verde + CI antes del merge.**

- `2026-12-19` · agente · **#221 MERGEADO** (#236, merge commit `6f5c103`, no squash): Ingesta SSRF (`_public_v4_addrs` + `_Pinned{HTTP,HTTPS}Connection` + `_ingest_opener` NoRedirect/ProxyHandler/pinned, `fetch_pdf` ValueError en Content-Length, `_descargar` reutiliza `_download`) + zip-bomb `extract_omml` (`with` + file_size + read cap) + `_test_omml.docx` (tempfile + `git rm`). `_host_private` eliminado. Tests `test_ingest_ssrf` (TOCTOU mixto + `_NoRedirect` 3xx + literales privados + esquemas) y `test_zip_bomb_rejected`. CI 8/8 verde. Manifest firmado (`ddd448d`) alcanzable en `main`, 647 archivos, `f8577224…`. Rama borrada. **Próximo: #222** (security_scan fail-closed).

- `2026-12-19` · agente · **#221 revisión pre-merge (round 2)** — cobertura determinista del TOCTOU y redirects en `test_ingest_ssrf.py` (resolución mixta pública+privada → `_public_v4_addrs=[]`; `_NoRedirect.redirect_request` → `None` = 3xx termina en `HTTPError`, no se traga). Manifest re-firmado (647 archivos, `f8577224…`). **Freno: esperar luz verde + CI antes del merge.**

- `2026-12-19` · agente · **#221 resuelto** (en rama `feature/221-ingest-ssrf-omml`, PR pendiente): `hcma_ingest._public_v4_addrs()` + `_Pinned{HTTP,HTTPS}Connection`/`Handler` + `_ingest_opener()` (`_NoRedirect` + `ProxyHandler({})` + conexión pineada a IPv4 pública, anti DNS rebinding) + `_download()`; `fetch_pdf()` captura `ValueError` en `Content-Length`; `ingest_books._descargar()` reutiliza `_download()` (sin `urlopen` desnudo); `extract_omml.extract_math_docx()` abre con `with` + valida `file_size` Y lee con tope real (`z.open(doc).read(MAX+1)`) antes de `defusedxml`; `test_omml._build_min_docx()` usa `tempfile` (adiós `_test_omml.docx`, `git rm`) + `test_zip_bomb_rejected`; NUEVO `test_ingest_ssrf.py`. Manifest re-firmado (647 archivos, `f8577224…`). Suite 359 passed / 262 subtests. **Freno: esperar luz verde + CI antes del merge.**

- `2026-12-19` · agente · **#220 MERGEADO** (#235, merge commit `2620baf`, no squash): Deploy/Privilegios/CI (px-motor fail-closed + build temporal + re-deploy idempotente, `DASH_USER=hcma-dash`, `HCMA_DASH_UID` en `uids.env`, separación `hcma-gov` + `SO_PEERCRED` en `gobernanza.sock`, `architecture/deploy` en pytest). CI 8/8 verde. Manifest firmado (`1ea9c59`) alcanzable en `main`, 646 archivos, `f8577224…`. Rama borrada. **Próximo: #221** (Ingesta: SSRF redirects/rebinding + zip-bomb `extract_omml` + cleanup `_test_omml.docx`).

- `2026-12-19` · agente · **#220 revisión pre-merge (round 3)** — borde de re-deploy limpio: `[1/5]` vuelve a instalar `px-motor` **solo si `[ ! -x INSTALL_BIN ]`** (host limpio con `POLICY_KEY`/`LEGACY_KEY` preexistente cuyo público == upstream ya no queda sin binario → `-policy-check` no falla); re-deploy con clave rotada conserva el binario. Manifest re-firmado (646 archivos, `f8577224…`). Suite 358 passed / 262 subtests. **Freno: esperar luz verde + CI antes del merge.**

- `2026-12-19` · agente · **#220 revisión pre-merge (round 2)** — 3 fixes del review: (1) `hcma-monitor` también a `hcma-gov` vía `usermod` (el `os.chown` de grupo en `gobernanza.sock` exige membresía; `SupplementaryGroups` ya lo daba en runtime, queda explícito); (2) `px-motor/deploy.sh` idempotente al re-deploy: `px-motor` ya no se instala en `[1/5]` con la pública upstream (solo se re-instala en `[2/5]` al rotar clave; con clave existente se conserva el binario correcto, sin romper `-policy-check`); (3) `test_generate_policy.py` negativo determinista (parchea `_uid_firecracker` in-process, ya no depende de la ausencia del usuario). Manifest re-firmado (646 archivos, `f8577224…`). Suite 358 passed / 262 subtests. **Freno: esperar luz verde + CI antes del merge.**

- `2026-12-19` · agente · **#220 resuelto** (en rama `feature/220-deploy-privileges-ci`, PR pendiente): `px-motor` (generate_policy fail-closed sin `PXMOTOR_UID` ni `hcma-firecracker`; deploy.sh compila en `mktemp`+`trap`, sin `/tmp` fijo ni `sed -i` sobre el checkout pineado de motor-go), `DASH_USER=hcma-dash` en `{llm,mcp}-egress/deploy.sh`, `HCMA_DASH_UID` en `uids.env`, separación `hcma-gov` (gobernanza.sock 0660 + `SO_PEERCRED` contra `gov_uids` = `HCMA_GOV_UIDS`/`HCMA_DASH_UID` + UID monitor, fail-closed vacío) con `hcma-gov` en `hcma-dashboard.service`/`hcma-monitor.service` + `EnvironmentFile=-/etc/hcma/uids.env`, y `architecture/deploy` activado en `pyproject.toml`/`conftest.py` (`test_hcma_ctl_vmm.py`). Tests: `test_generate_policy` (fail-closed negativo condicional) + `test_governance_socket_peercred`. Manifest re-firmado (646 archivos, `f8577224…`). Suite 358 passed / 262 subtests (único rojo el drift de attest pre-firma). **Freno: esperar luz verde + CI antes del merge.**

- `2026-12-18` · agente · **#219 MERGEADO** (#234, merge commit `cbf3248`, no squash): Dashboard/Auth/DoS (auth set_password/reset_totp + `last_totp_counter=0`, `verify_totp_once` en setup, rate limiter deque, `_ttl` monotonic+evicción single-flight, `Handler.timeout=30`, `_fetch_url_text` IP pineada + ProxyHandler({}), `writeback.db` 0600). CI 8/8 verde. Manifest firmado (`832243c`) alcanzable en `main`, 646 archivos, `f8577224…`. Rama borrada. **Próximo: #220** (Deploy/Privilegios/CI).

- `2026-12-18` · agente · **#219 resuelto** (en rama `feature/219-dashboard-auth-dos`): `auth.py` (set_password → must_change_password=1, reset_totp → destroy_sessions_for), `verify_totp_once` en setup inicial, rate limiter deque reinsertada, `_ttl` monotonic + evicción, `Handler.timeout=30`, `_fetch_url_text` IP pública pineada, `writeback.db` 0600. Manifest re-firmado (645 archivos, `f8577224…`). Suite 353 passed / 262 subtests.

- `2026-12-18` · agente · **#218 MERGEADO** (#233, merge commit `0c25ece`, no squash): Core/Auditoría (nonces `prev` retrocompat, `_audit_anchor` truncamiento → `ancla_truncada`/`ancla_desvinculada`, checkpoint fail-closed `CKP_JSON`+`CKP_PUB`, `busy_timeout`+`quote` en read_only, `sign_head` atómico, `artifact.py` con `S_ISREG`/`O_NOFOLLOW`/huérfano/revocados). CI 8/8 verde. Manifest firmado (`4e9fb24`) alcanzable en `main`, 645 archivos, `f8577224…`. Rama borrada. **Próximo: #219** (Dashboard/Auth/DoS).

- `2026-12-18` · agente · **#218 resuelto** (en rama `feature/218-core-audit-integrity`): nonces `prev` (retrocompat, E2E ≥3), `_audit_anchor` truncamiento contra `ancla.log` + JSON corrupto reportado, checkpoint fail-closed (`CKP_JSON`+`CKP_PUB`), `busy_timeout`+`quote` en read_only, `sign_head` atómico, `artifact.py` (is_revoked pre-write + huérfano + O_NOFOLLOW + tope + list filtra revocados). Manifest re-firmado (645 archivos, `f8577224…`). Suite 353 passed / 262 subtests.

- `2026-12-18` · agente · **#209 MERGEADO** (#232, merge commit `78ed04a`, no squash): binding de `payload` en `hash_proposal_action_governed` + gate `n_val > quorum` en monitor (rehabilitate/delete/approve_installation/approve_wiring). CI 8/8 verde. Manifest firmado (`4a3db79`) alcanzable en `main`, 645 archivos, `f8577224…`. Rama borrada. **Próximo: #218** (Core/Auditoría).

- `2026-12-18` · agente · **#209 resuelto** (en rama `feature/209-quorum-payload-monitor`): `hash_proposal_action_governed()` ahora incluye `payload` canónico (un voto firmado ata `mitigation`/`{tool,input_schema,...}`); `monitor_facade._governed_direct_blocked()` replica el gate `n_val > quorum` de `_op_delete_fact` en `rehabilitate_incident`/`delete_incident`/`approve_tool_installation`/`approve_tool_wiring`. Regression en `test_governed_action.py` (payload binding + gate). Manifest re-firmado (645 archivos, `f8577224…`). Suite 353 passed / 262 subtests.

- `2026-12-18` · agente · **#231 ABIERTO** (validación dinámica, siguiente fase): instalación integrada en VM limpia sin opt-outs + fuzzing acotado de parsers de frontera — los dos pasos que rinden tras agotar el análisis estático de las 7 pasadas. Sin ramas ni código: `main` intacto, solo `SESSION_STATE.md`.

- `2026-12-18` · agente · **pasada 7 → issues #228–#230** (Deploy/setup: chown `DASH_USER` dashboard + `/etc` completo en `agent_launcher` + setgid 2750 + `dash.env` + key-custody; Recall/parsers: `hcma_recall.resolve()` vs H3 + `hcma_proxy` `_dechunk`/`_snapshot` + RecursionError egreso; Daemons/tests: `accept()` bloqueante + `_show_cached` stampede + test_agent_key_guard). Verificados: `hcma_recall.resolve()` `if puros` vs H3, `chown -R DASH_USER architecture/dashboard`, `--ro-bind /etc /etc` en `agent_launcher`. Sin ramas ni código: `main` intacto, solo `SESSION_STATE.md`.

- `2026-12-18` · agente · **pasada 6 → issues #226–#227** (Deploy: colisión `hcma-llm` usuario/grupo + `DASH_USER` firecracker + código self-owned monitor/proxy lib; Deploy/audit: auditd.rules + system_manifest.py + state_cutover.sh + firecracker pin + provenance.py HMAC). Colisión `hcma-llm` **verificada contra código** (`llm-egress/deploy.sh` `groupadd hcma-llm` vs `firecracker/deploy.sh` `useradd hcma-llm`). Sin ramas ni código: `main` intacto, solo `SESSION_STATE.md`.

- `2026-12-18` · agente · **pasada 4 → issues #221–#225** (Ingesta SSRF/OOM, `security_scan._clamscan` fail-open, tool_supervisor/tool_guest, sign_checkpoint + mcp_egress key_file, concurrencia/operación). **Corrección #220**: retirado `skill_lib` bwrap (ya resuelto en `cdd7c8c`, verificado contra `skill_lib.execute_in_subprocess` → `run_sandboxed`). Sin ramas ni código: `main` intacto, solo `SESSION_STATE.md`.

- `2026-12-18` · agente · **consolidación de auditoría (3 pasadas)**: abiertos **#218** (Core/Integridad y Auditoría), **#219** (Dashboard/Auth/DoS) y **#220** (Deploy/Privilegios/CI) + **#209** (quórum monitor + binding `payload`, verificado P0). Cerrados los 8 issues granulares previos (#210–#217) como *superseded*. P2 menores → nota consolidada en `pendiente` de este archivo (sin issue propio). Sin ramas ni código: `main` intacto en `8b975ee` (645 archivos, 8/8 verde).

- `2026-12-18` · agente · **#207/#208 MERGEADO** (merge commit `d51dd9d`, no squash): bypass de quórum en rutas POST directas cerrado a nivel dashboard. CI 8/8 verde (Core Python + attestation 2m44s). Manifest firmado (`c98ecdb`) alcanzable en `main`, 645 archivos, fingerprint `f8577224…`. Rama borrada. **#209 ABIERTO** (follow-up): enforcement de quórum en el MONITOR + binding de `payload` en `hash_proposal_action_governed` (P0 verificado: el hash de propuesta omite `payload`, así que `mitigation`/`{tool,input_schema,...}` no quedan atados a la firma del voto).

- `2026-12-18` · agente · **#207 ABIERTO** + fix (en rama `feature/fix-quorum-bypass`): bypass de quórum multi-usuario — `_incident_action` (rehabilitate/patch/delete) y `_tool_action` (approve_installation/approve_wiring) ejecutaban directo con solo `_can_act()`, saltándose el gate `_n_users_active()>1 → quórum` que sí aplica `/api/actions/propose`. Ahora espejan ese gate: multi-usuario → `reason` obligatorio + `propose_governed_action` (quórum); mono-usuario → directo. `quarantine`/`reject`/`scan_install`/`mark_installed` siguen directas. Regression `tests/test_dashboard_quorum_bypass.py` (10 casos). Manifest re-firmado (645 archivos, `f8577224…`). Suite 354 passed / 262 subtests. **Follow-up (issue aparte):** endurecer el MONITOR (hoy solo `_op_delete_fact` impone quórum vía `n_val>quorum`; falta en `rehabilitate_incident`/`delete_incident`/`approve_tool_installation`/`approve_tool_wiring`) para cerrar el bypass a cualquier caller, no solo el dashboard.

- `2026-12-18` · agente · 2B **MERGEADO** (#206 a `main`, merge commit `120b3e0`, no squash): snapshot firmado de ratificación Lean con los 3 fixes de revisión (fail-closed sin `--pubkeys`, `esquema` validado + re-verificado, `ci.yml` sin `|| echo`). Manifest firmado (`96128da`) alcanzable en `main`; fingerprint `f8577224…`. CI 7/7 verde. Rama `feature/2b-ratification-snapshot` borrada (remota + local). **Falta (loop humano):** generar/firmar el snapshot base de Fase 1 (64) y fijar `HCMA_RATIFY_PUBKEYS`.

- `2026-12-18` · agente · 2B revisión pre-merge (en rama `feature/2b-ratification-snapshot`): **3 fixes de revisión** — (1) `--check-snapshot` sin `--pubkeys` ahora **fail-closed** (`return 2`; el modo informativo queda solo explícito vía `--allow-unsigned`, nunca degradación silenciosa); (2) `esquema` ahora se **valida** (`esquema not in SS.SCHEMES` → `badsig`) y la firma se re-verifica con `scheme=esquema` (`verify_ratification`/`pubkey_valid` ganan `scheme=None` retrocompatible); (3) `ci.yml` sin `|| echo` — si el snapshot existe pero falta `HCMA_RATIFY_PUBKEYS` → `exit 1` (fail-closed). Manifest re-firmado (644 archivos, fingerprint `f8577224…`). Suite 343 passed / 262 subtests (único fallo esperado `test_attest` por drift, resuelto al re-firmar). **Falta (loop humano):** generar/firmar el snapshot base de Fase 1 (64) y fijar `HCMA_RATIFY_PUBKEYS`.

- `2026-12-18` · agente · 2B (en rama `feature/2b-ratification-snapshot`): **implementado** el snapshot firmado — `ratify_spec` persiste el sobre de firma en meta (`firma`/`pub_hex`/`esquema`); `_op_ratify_theorem` los pasa; `ratification_coverage` gana `--export` (payload completo) y `--check-snapshot` (presencia + vigencia + re-verifica `verify_ratification` contra pubkeys autorizadas; sin pubkeys → informativo); `HCMA.ratifications.json` a `PINNED`; `ci.yml` paso no bloqueante; `docs/explicar_lean.md` 54→64 y 74→dinámico. Test nuevo (`export` + `check-snapshot` autorizada/no autorizada/informativo/edición). Manifest re-firmado (644 archivos). Suite 343 passed. **Falta (loop humano):** generar/firmar el snapshot base de Fase 1 (64) y fijar `HCMA_RATIFY_PUBKEYS`.

- `2026-12-18` · agente · limpieza de issues: **#192 CERRADO** (alcance de custodia de claves cumplido — `hcma-signer` mergeado; el *signing oracle* residual va a **#205** nuevo); **#178 CERRADO** (script-src sin `unsafe-inline` + handlers inline → delegación + SRI de CDN; residual `style-src 'unsafe-inline'` sin issue propio); **#205 ABIERTO** (signing oracle del dashboard: quórum out-of-band).

- `2026-12-18` · agente · auditoría adversarial MCP E2E **CERRADO** (merge #204 a `main`, merge commit `6e15fec`, no squash): suite `test_mcp_adversarial_e2e.py` (644 archivos, fingerprint `f8577224…`). Gate out-of-tree de `v0.2.0` confirmado EN VIVO (log CI: "verificando con hcma_attest.py del tag v0.2.0 (out-of-tree)"). CodeQL `py/insecure-protocol` (#74) descartado *used in tests*. CI 8/8 verde. **Follow-ups (sin issue propio):** (1) test de DNS rebinding SECUENCIAL (1ª resolución pública → 2ª privada, para verificar que `_ConnPinned` conecta a la IP pineada y no re-resuelve; hoy solo cubre lista mixta); (2) cerrar `hostile.stop()`/`_Daemon.stop()`/`mkdtemp` en `finally` (robustez anti-flake) + docstring explícito de que `tools/call` hace `initialize -> tools/call` contra el `hash_schema` pineado sin re-consultar `tools/list`.

- `2026-12-18` · agente · auditoría adversarial MCP E2E (en rama `feature/mcp-adversarial-e2e`): NUEVO `test_mcp_adversarial_e2e.py` (script-style, reproducible en CI) — levanta `hcma-mcp-egress` contra un HTTPS local hostil (self-signed) y verifica la superficie REAL que los unit no cubren: redirect no seguido + credencial no filtrada, SSRF (IP privada), DNS rebinding (lista mixta), TLS inválido, slow-drip (deadline), body > tope, respuestas vacías/no-JSON/sin result, SO_PEERCRED no autorizado, framing hostil, higiene de auditoría (sin key_file ni valores), ledger solo-efectos, e ingesta hostil rechazada entera + tier observed + revocación en cascada. Primera corrida que activa el gate out-of-tree de `v0.2.0` en CI. CodeQL `py/insecure-protocol` (#74) descartado como *used in tests* (el `http://169.254.169.254/steal` es el destino malicioso del redirect, nunca contactado).

- `2026-12-18` · agente · atestación v0.2.0 **CERRADO** (merge #203 a `main`, merge commit `0873ccf`, no squash; tag `v0.2.0` cortado y pusheado): guard fail-closed + topes absolutos en `generate()` (techo archivos + delta), ci.yml `fetch-depth: 0` (activa el gate out-of-tree), `pyproject.toml` 0.2.0. Manifest firmado (`30cc10a`) alcanzable desde `main`. CI 8/8 verde. El gate out-of-tree queda ACTIVO: el próximo PR verifica con el `hcma_attest.py` de `v0.2.0` (que ya tiene `--root`).

- `2026-12-18` · agente · atestación v0.2.0 (en rama `feature/attest-v020`): guard fail-closed + topes absolutos en `generate()` — el guard era un WARNING relativo (`max(50, prev//10)`); ahora `raise SystemExit(2)` con techo ABSOLUTO de archivos (`HCMA_ATTEST_MAX_FILES`, 800) y delta ABSOLUTO (`HCMA_ATTEST_MAX_DELTA`, 100) además del relativo 10%. Tests `test_generate_fails_closed_on_absolute_cap`/`_delta`. (El verificador autocontenido + `--root` + gate CI out-of-tree ya venían de #182/#183; falta cortar el tag v0.2.0 para activar la verificación out-of-tree.) · También: ci.yml `fetch-depth: 0` (el shallow clone no bajaba tags → el gate caía al bootstrap en silencio) y `pyproject.toml` 0.1.0→0.2.0 (alinear versión con el tag).

- `2026-12-18` · agente · merge #201 + #202 a `main` (merge commits `a8e3378` + `010f7ed`, no squash): #198 (render PyMuPDF + pdftotext en bwrap) y fix MCP `mcp_ingestor.ingest` (rechazo atómico de corrida). Manifiesto re-firmado sobre el árbol combinado (commit `ed6e488` alcanzable, 643 archivos, fingerprint `f8577224…`). Issue #198 cerrado. CI 8/8 verde en ambos PRs.

- `2026-12-18` · agente · fix MCP (en rama `fix/mcp-ingestor-atomicity`): **rechazo atómico de corrida** en `mcp_ingestor.ingest` — el contrato prometía "registro inválido ⇒ rechaza la corrida ENTERA", pero escribía snapshot + registros a medida que validaba (escritura parcial si un registro a mitad fallaba). Refactor en dos fases (validar todo + plan, después escribir). Nuevo `test_no_partial_write` (registro inválido + multi-item). Falso positivo de CodeQL `py/weak-sensitive-data-hashing` **descartado** como false positive (sha256 es content-addressing del payload MCP, no hash de secretos; la supresión inline `# lgtm` no aplica en el default setup de CodeQL). Manifest re-firmado (642 archivos). Suite 342 passed / 262 subtests.

- `2026-12-18` · agente · #198 (cierre de revisión): añadido `test_pdf_extract.py` (fail-closed sin bwrap + happy path pdftotext en bwrap) para `dashboard._extract_pdf_text`, y corregido `docs/cve_rotation.md` (pymupdf **mitigado por bwrap** con salvedad de canal lateral Flush+Reload 395 ciclos; CVE-2026-7233 sigue abierta upstream en MuPDF 1.28.6; `pdftotext` marcado resuelto). Manifest re-firmado (643 archivos). Suite 343 passed / 262 subtests.

- `2026-12-18` · agente · #198 (segunda pasada fitz, en rama `feature/fitz-render-pdftotext`): **render PyMuPDF aislado** — `fitz_worker` gana `detect_pages`/`render_pages`/`render_math`/`render_svg`; `extraction._vision` y `extract_pdf_formulas` delegan el render (el OCR `call_vision` queda en el host); `glyph_atlas._render_gid` delega a `render_svg`. **pdftotext aislado** — `dashboard._extract_pdf_text` corre `pdftotext` dentro de `sandbox.run_sandboxed` (fail-closed sin bwrap ni pdftotext). `docs/cve_rotation.md` pymupdf pasa a **mitigado**. Manifest re-firmado (642 archivos). Suite 341 passed / 262 subtests. (Corregido: primero commitié a `main` por error; movido a rama.)

- `2026-12-18` · agente · M3 gobernanza **CERRADO** (merge #200 a `main`, merge commit `d8971fa`, no squash): wire protocol EN + reserva `mcp:*` (mirror Lean 34 prefijos) + panel `POST /api/mcp/action` (quórum selectivo) + drift por hash. Revisión pre-merge cerró contrato pin_tool + drift re-pin + negativos de canal. Manifest firmado (`798a261`) alcanzable desde `main`. CI verde (8 checks). Follow-up: automatizar `/etc/hcma/mcp.json` (hcma-ctl) + issue #198 (fitz render + pdftotext).

- `2026-12-18` · agente · M3 gobernanza (revisión pre-merge del PR #200): validación de `tool`/`input_schema` antes de proponer el quórum de `pin_mcp_tool`; `drift` por `hash_schema` (re-pin tras `mark_drift` con mismo server/tool y distinto hash ya no da falso `desincronizado:False`); `drift=None` cuando el daemon está caído; negativos de canal (agente/vsock rechazan los alias EN y ES). Manifest re-firmado (642 archivos). Suite 341 passed / 262 subtests.

- `2026-12-18` · agente · M3 gobernanza (en rama `feature/mcp-m3-governance`): **wire protocol EN** (alias canónicos `discover/pin/revoke` server, `register/pin/revoke` tool, `mark_drift`, `list_mcp`, `ingest_mcp` en `GOVERNANCE_OPS` + `_CANONICAL_GOVERNANCE_OPS`, solo canal `gobernanza`); **reserva `mcp:`/`mcp_receta:`/`mcp_obs:`** en `AGENT_RESERVED_NAMESPACES` con mirror en `spec/lean/HCMA.lean` (34 prefijos) + `HCMA.declarations.json` regenerado; **panel `POST /api/mcp/action`** (directos: discover/register/revoke/mark_drift; pin con quórum si `_n_users_active()>1` vía `_execute_action_governed`); **drift indicator** en `GET /api/mcp` (catálogo pineado vs daemon). `ingest_mcp` fuera del panel (frontera UID). Nuevo `test_mcp_governance.py`. Manifest re-firmado (642 archivos). Suite 340 passed / 262 subtests.

- `2026-12-18` · agente · MCP M3/M4 **CERRADO parcial** (merge #199 a `main`, merge commit `b28c279`, no squash): M4 grounding (body["mcp"] → mcp_block → llm_grounded_mcp, sin cache) + M3 lectura (`GET /api/mcp`). Revisión pre-merge cerrada la superficie de `body["mcp"]` (no_user_gateway descarta mcp; eligible lo rechaza; ping con TTL; sin fuga de secretos). Manifest firmado (`c145cd0`) alcanzable desde `main`. CI verde (8 checks). Follow-up: M3 gobernanza (POST) en rama fresca.

- `2026-12-18` · agente · MCP M3/M4 (revisión pre-merge del PR #199): cerrada la superficie de `body["mcp"]` — `no_user_gateway()` ahora descarta `mcp` (el endpoint `/v1` con gateway key no puede inyectar evidencia ni falsificar `llm_grounded_mcp`; `_chat()` ya no lo propaga por allowlist), `hcma_respcache.eligible()` rechaza body con `mcp` (defensa en profundidad), y `GET /api/mcp` envuelve el ping del daemon en `_ttl("mcp_ping", 5s)`. Confirmado sin fuga de secretos (el ping devuelve solo IDs+conteos, sin `key_file`/`auth`). Manifest re-firmado (641 archivos).

- `2026-12-18` · agente · MCP M3/M4 (en rama `feature/mcp-m3-m4`): **M4 grounding CERRADO** — la señal `body["mcp"]` (resultados MCP proyectados por `mcp_ingestor`) se inyecta ANTES del LLM vía `memory_context.mcp_block()` como evidencia externa NO verificada; la respuesta queda `procedencia=llm_grounded_mcp` + `hcma_mcp` (resumen server/tool + conteos) y se **excluye de la cache** advisory (lookup y `cache_candidate`). **M3 panel (lectura) CERRADO** — `GET /api/mcp` expone servidores/tools/recetas (`mcp_catalog`) + ping del daemon (`mcp_egress_client`); lectura pura. **M3 gobernanza PENDIENTE** — POST `descubrir/pinear/revocar`/`ingestar_mcp` requieren resolver el wire protocol español/inglés de `monitor_facade._OPERATION_HANDLERS` antes de cablearlas. Nuevo `test_mcp_grounding.py` (bloque + integración grounded/control). Manifest re-firmado (641 archivos). Suite 340 passed / 253 subtests.

- `2026-12-18` · agente · fitz-isolation **CERRADO** (merge #197 a `main`, merge commit `9a1b67c`, no squash): text-layer de PDFs externos aislado en bwrap. Fix CI incluido (`sys.executable` + prefix ro-bind + stderr). Manifest firmado (`c63370e`) alcanzable desde `main`. CI verde (8 checks). Residual segunda pasada: render `_vision`/`extract_pdf_formulas` + `glyph_atlas` y `pdftotext` (dashboard).

- `2026-12-18` · agente · fitz-isolation (fix CI): el check gating de #197 falló en `test_fitz_isolation.py` — en CI fitz/pymupdf se instala para setup-python bajo `/opt/hostedtoolcache` (fuera de /usr), y el worker corría `/usr/bin/python3` (no podía importar ese fitz → rc=1 opaco). Ahora `fitz_worker` usa `sys.executable` (el intérprete que ya importó fitz) + ro-bind de `sys.prefix`/`base_prefix` cuando están fuera de los mounts base + `LD_LIBRARY_PATH` al lib del prefix; y surfea `stderr` en el error. Corregido el check de prefix (maneja `/usr` exacto, sin re-bind duplicado). Verificado local + simulación de venv (bwrap ejecuta `sys.executable` de prefix no-/usr con ro-bind). Manifest re-firmado (640 archivos).

- `2026-12-18` · agente · fitz-isolation (aislar fitz/pymupdf en bwrap): las rutas deterministas de lectura del text-layer de PDFs externos (`hcma_ingest.parse_pdf`, `ingest_books._text_from_pdf`, `extraction._fallback_pdf`, `extract_local.extract_lines`) corrían `fitz.open()` in-process con el UID del gateway (CVE-2026-7233). NUEVO `fitz_worker.py`: worker stdlib+fitz dentro de `sandbox.run_sandboxed` (bwrap `--unshare-all`, sin red/caps, rootfs read-only, RLIMIT_CPU/AS); el host copia el PDF al run_dir y parsea el JSON de stdout (fail-closed `FitZError`). `sandbox.python_site_packages()` resuelve el site-packages de fitz (fuera de /usr) para ro-bind. Delegadas las 4 funciones; `extract_local.py` pierde `import fitz`. NUEVO `test_fitz_isolation.py` (happy path + fail-closed sin bwrap). Residual (segunda pasada): render `_vision`/`extract_pdf_formulas` y `glyph_atlas` siguen in-process. `docs/cve_rotation.md` reclasifica pymupdf a mitigado parcial. Manifest re-firmado (640 archivos). Suite 339 passed / 253 subtests (único rojo el drift de attest pre-firma).

- `2026-12-18` · agente · CVE (corrección del registro): reclasifiqué pymupdf 2.2/MuPDF 1.28.6 de "mitigado por input acotado" a **EXPUEESTA** (fitz ingiere/extrae PDFs externos in-process, no cubierto por bwrap/microVM). Actualicé §1: `LEAN_IMAGE_SHA256` a155d978→dfaa9876, openfoam `v1912`, ngspice `47`+`894e6496…`. Confirmado: `hcma-install.sh` ya instala `requirements.lock` (fix #187/#193). Anoté pendientes próxima revisión (pdftotext/poppler-utils, firecracker 1.18.0 + kernel 6.6.62, tabla de deps Python, upstream Lean).

- `2026-12-18` · agente · CVE (primera revisión formal en `docs/cve_rotation.md`): pins sin rotación. Sin CVEs nuevas en kicad 10.0.6 / ngspice 47 / cryptography 51.0.1 / sympy 1.14.0 / defusedxml 0.7.1. Dos hallazgos mitigados: openfoam v1912 (CVE-2025-61982 Code Stream, ejecución de código — NVD marca 2506; mitigado por bwrap) y pymupdf 2.2/MuPDF 1.28.6 (CVE-2026-7233; mitigado por input acotado). lean 4.36.0 sin CVEs conocidas (revisión upstream pendiente).

- `2026-12-18` · agente · #195 **CERRADO** (merge #196 a `main`, merge commit `7d3e361`, no squash): watermark `_memory_soc`/`_memory_events` cacheado por `MAX(seq)`. Manifest firmado (`80d3497`) alcanzable desde `main`. Suite 338 passed / 253 subtests.

- `2026-12-18` · agente · #195 (watermark en rama, pendiente PR): `_memory_soc` y `_memory_events` cachean por `(db_path, MAX(seq) de facts_log)`. `_memory_soc`: hit sin cambios O(1), delta incremental (re-escanea solo las keys tocadas: `write`/`retirar`/`restore`/`degradar_chat` directas + `stale`→`affected` versiones), rescan completo ante `delete`/rollback/cambio de DB. `_memory_events`: poll por defecto (`before_seq=None`) cacheado; micro-fix `SELECT 1 ... LIMIT 1` para detectar paginación previa sin contar todo. Conserva `@_serial` en ambos. Nuevo `test_memory_watermark.py` (12 checks). Manifest re-firmado (638 archivos). Suite 338 passed / 253 subtests (test_ablation flaky standalone OK).

- `2026-12-18` · agente · #185 **CERRADO** (merge #194 a `main`, merge commit `69bb96a`, no squash): `_memory_stats` O(1) + `pending_unverified_count()` SQL + desacople de `_serial`. Follow-up abierto como **#195** (watermark `_memory_soc`/`_memory_events`). Manifest firmado (`110f791`) alcanzable desde `main`. Suite 338 passed / 253 subtests.

- `2026-12-18` · agente · #185 (refinamiento revisión): `pending_unverified_count()` en SQL puro (`COUNT(DISTINCT key)` + LEFT JOIN `authority=1`, sin `SELECT *` ni `json.loads`) para que `_memory_stats` no reintroduzca CPU por deserialización. `_memory_stats` usa `m.pending_unverified_count()` en vez de `len(m.pending_unverified())`. `test_memory_counters.py` suma caso de write rechazado por sentinel (rollback, contadores intactos) + equivalencia count==len. `facts_counters_au` confirmado acotado a `AFTER UPDATE OF authority, stale, verified` (un update de solo `value` no toca contadores). Manifest re-firmado (637 archivos). Suite 338 passed / 253 subtests.

- `2026-12-18` · agente · #185 (resuelto, pendiente PR): `_memory_stats` pasa a O(1) con contadores incrementales. Nuevo `facts_counters` (fila única) + triggers `facts_counters_ai/au/ad` sobre `facts` y `facts_log_counters_ai` sobre `facts_log`, mantenidos por el monitor (single writer) de forma transaccional; backfill idempotente (`INSERT OR IGNORE` + `changes()`) para DBs existentes. Índices `ix_facts_stale`/`ix_facts_verified` para `pending_unverified`. `_memory_stats` lee los 5 contadores con fallback full-scan en la ventana de migración, y deja de estar decorada con `_serial`. `test_cpu_serial.py` ajustado (solo `_memory_events`/`_memory_soc` siguen serializadas) + nuevo `test_memory_counters.py` (sync insert/update/delete + backfill). Manifest re-firmado (637 archivos). Suite 337 passed / 253 subtests (único rojo el drift de attest pre-firma).

- `2026-12-17` · agente · **MERGE a `main` (PR #193, merge commit `8f8f9f2`, no squash)** + cierre de #187. El manifest firmado (`commit=48faf61`) queda alcanzable desde `main`. CI de push en `main` verde (Core suite + atestación/Bandit/Semgrep). VM teardown ejecutado (~40 GB liberados). Sprint de hardening cerrado; queda #185 (P2) para rama nueva desde `main`.

- `2026-12-17` · agente · CI #193 (fix `test_vcs.py`): los checks de regresión (`mark_verified(CAPACITY) -> verified=True/overall PARTIAL`) dependían de `available=True` (resctrl montado) y fallaban en CI (2 FAIL) donde `available=False` (fail-closed "verified implica available"). Ahora mockean `VCS.capability_discovery` con CAT disponible, quedando deterministas e independientes del entorno. `conftest.py` trunca a 30 líneas la salida del script, por eso el rojo no mostraba los ❌. Manifest re-firmado (636 archivos).

- `2026-12-17` · agente · CI #193 (fix worker bwrap): `sandbox.python_interpreter()` (NUEVO) resuelve un python3 bajo `/usr`/`/bin` (montados en el sandbox) y `calculator.py`/`skill_lib.py` lo usan en vez de `sys.executable`. Causa: con `setup-python@v5` en CI, `sys.executable` apunta a `/opt/hostedtoolcache` (NO montado por `--ro-bind /usr /lib /lib64 /bin`) y bwrap falla al ejecutar el worker. Mismo patrón que `test_sandbox_escape._interpreter()`. Manifest re-firmado (636 archivos). Tests afectados 0 FAIL local.

- `2026-12-17` · agente · CI #193 (pre-merge): `.github/workflows/ci.yml` instala `bubblewrap` y relaja `kernel.apparmor_restrict_unprivileged_userns=0` (best-effort). Causa: `calculator`/`skill_lib` ahora corren en bwrap *fail-closed* (`CalcError`/`ok:false` sin bwrap) y sus tests (`test_calculator_subprocess`, `test_skill_lib`) FALLAN sin bwrap, a diferencia de `test_sandbox_escape.py` que hace SKIP. Manifest re-firmado (636 archivos).

- `2026-12-17` · agente · #192 (endurecimiento final del `.service`): `hcma-signer.service` pasa de `ProtectSystem=full` a `ProtectSystem=strict` + `ReadWritePaths=/var/lib/hcma-signer` (igual que `hcma-px-motor.service`), dejando `/var` read-only salvo el dir de la master key. Manifest re-firmado (636 archivos). Pendiente: re-verificar en VM + abrir PR a `main`.

- `2026-12-17` · agente · #187 (E2E **VALIDADO en VM**): re-corrida limpia en la VM (`feature/security-hardening` en `/opt/hcma`) → **22 PASS / 1 FAIL**, único rojo `ttyS0` (esperado: `hcma-firecracker.service` ausente por `HCMA_SKIP_FIRECRACKER=1`). Fijado el `.service` del signer (sustitución `__HCMA_REPO__`/`__HCMA_DASH_USER__`→`hcma-dash`); socket 0660+SO_PEERCRED OK. Ciclo D verde: pre-firma `ancla_sin_firma` → canario `escribir_hecho` por gobernanza `ok` → `sign_anchor firmar` → post-firma `ancla_firmada`. Nota: resetear solo `ancla.sig` (dejando `ancla.pub`) congela el monitor (`ancla_firma_ausente`→`tamper`→FROZEN, fail-closed correcto); para la corrida limpia se quitaron `ancla.pub`+`ancla.sig`. Queda merge a `main` + teardown.

- `2026-12-17` · agente · #187 (bloque D ajustado): pre-firma y post-firma ahora miran `hcma_audit.py --garantia` (exige `ancla_firmada`/`ancla_sin_firma`/`consistencia_interna`), NO el health-check completo (que tiene fallos esperados por los skips de Firecracker/audit-watcher); `sign_anchor.py generar-clave` queda idempotente (`|| true`, falla correcta en re-run si la clave ya existe). Manifest re-firmado (636 archivos).

- `2026-12-17` · agente · #187 (ajustes pre-corrida): `hcma-vm-provision.sh` clona con `-b "$HCMA_BRANCH"` (default main) para validar el E2E verde antes del merge; `hcma-vm-e2e.sh` siembra un hecho canario (`propuesta_write` contra `/run/hcma/monitor.sock`) antes de `sign_anchor.py firmar` (ancla.log con head; best-effort con pista). Manifest re-firmado (636 archivos).

- `2026-12-17` · agente · #187 (arnés E2E, primera versión): `hcma-vm-e2e.sh` (NUEVO) con checks A–E contra el sistema instalado — A (UID/grupos/signer socket/auth.py sin descifrar), C (bwrap calculator/skill_lib, ttyS0 LogNamespace, nft skuid IPv4/IPv6), B (ciclo firma→current_authorization→nonce→replay→época vía test_epoch_binding + test_action_governance), D (ancla_firmada con `sign_anchor.py`, orden pre-firma→escrituras→firmar→post-firma), E (negativos: curl directo hcma-dash falla, signer stop/start). Cableado desde `hcma-vm-provision.sh` (bloqueante) sin tocar `hcma-vm-test.sh` (test literal del scp/ssh). `bash -n` OK; manifest re-firmado (636 archivos). **Pendiente: corrida real en KVM** (no validable acá, sin /dev/kvm) + camino B "contra el monitor real" a iterar en VM.

- `2026-12-17` · agente · #192 (pendiente menor **CERRADO**): socket del signer a 0660 + grupo `hcma-audit` (doble control, como `hcma-dense`) en vez de 0666; `hcma-signer.service` con `Group=hcma-audit` + `RuntimeDirectoryMode=0750`; `serve_connection` devuelve `{blocked, detail}` (paridad con #184). Manifest re-firmado (635 archivos). `test_signer_service` 0 FAIL. Próximo: arnés #187 (`hcma-vm-test.sh`) con checklist A–E + B (current_authorization) + D (pre/post-CORTE).

- `2026-12-17` · agente · #192 (refinamiento de revisión): CHANGELOG deja explícita la distinción de amenaza (separación de CUSTODIA vs. quórum humano out-of-band — un dashboard comprometido sigue pudiendo usar a `hcma-signer` como *signing oracle* vía SO_PEERCRED); `hcma-dashboard.service` gana `After=hcma-signer.service` y `hcma-health-check.sh` verifica la unidad `hcma-signer` enabled (antes solo `id hcma-signer`). Manifest re-firmado (635 archivos). Pendiente menor (no bloqueante): paridad 0660+grupo del socket + `blocked`/`detail` (#184).

- `2026-12-17` · agente · #192 (P1) **CERRADO**: las firmas de validadores salen del proceso del dashboard. `auth.py` deja de importar/descifrar (`_validators_key`/`_encrypt_priv`/`_decrypt_priv` eliminados); `ensure_ed25519`/`sign_vote` ahora piden al daemon `hcma-signer` (UID separado, dueño de la master key AES-256-GCM) por Unix socket + SO_PEERCRED (solo el UID del dashboard). Nuevo `signer_service.py` (ops generate/sign, fail-closed sin peer UID) + `hcma-signer.service` (sin red, socket `/run/hcma-signer`). `hcma-setup.sh` instala la unidad y migra la master key del home del dashboard al del signer. Tests: `test_signer_service.py` (NUEVO, generate/sign/SO_PEERCRED/fail-closed) + `test_auth_ed25519{,_encrypted}.py` levantan el signer en un hilo. Manifest re-firmado (635 archivos). Suite 337 passed / 253 subtests.

- `2026-12-17` · agente · skill_lib (refinamiento): `execute_in_subprocess` ahora captura `ExecutionBlocked` (gate VCS en STRICT) y devuelve `{"ok": False, "error": "ejecución bloqueada por VCS: …"}` en vez de propagarlo, manteniendo el contrato `{ok,error}` que `evaluate()`/`_evaluate_direct()` esperan (sin romper callers). Verificado con smoke STRICT + `test_skill_lib` 18/0 + `test_skill_lib_escape` 0 FAIL. Manifest re-firmado (632 archivos).

- `2026-12-17` · agente · skill_lib **CERRADO** (mismo patrón que calculator, sin issue propio): `execute_in_subprocess` ya no corre `sys.executable -c _SKILL_WORKER_SRC` desnudo (y ese worker hace `compile`+`exec` de código LLM). Ahora pasa por `run_sandboxed` (bwrap: `--unshare-all`, sin red/capabilities, rootfs read-only, ro-bind del dir de scripts) y falla cerrado sin bwrap; RLIMIT_CPU/AS se mantienen. Verificado: `_execute_fn` (in-process) solo lo invoca `test_skill_lib_escape.py` (test) — `evaluate()` ya iba por subproceso; imports del worker bajo `--clearenv` son stdlib-only (sin `.deps`/estado). Tests: `test_skill_lib` 18/0 + `test_skill_lib_escape` 0 FAIL; manifest re-firmado (632 archivos). Suite 336 passed / 253 subtests.

- `2026-12-17` · agente · #190 residual calculator **CERRADO**: `compute_in_subprocess` ya no corre `sys.executable -c` desnudo sobre el host con el UID del monitor. Ahora ejecuta el worker dentro de bwrap (`run_sandboxed`, `--unshare-all`, sin red/capabilities, rootfs read-only, ro-bind del dir de scripts) y falla cerrado (CalcError) sin bwrap; RLIMIT_CPU/AS se mantienen como defensa en profundidad. `run_sandboxed` gana `input=` (stdin por pipe). README corregido: "bwrap-sandboxed ... fail-closed without bwrap". Tests: `test_calculator_subprocess`/`test_calculator_unit` 0 FAIL; manifest re-firmado (632 archivos). Suite 336 passed / 253 subtests.

- `2026-12-17` · agente · #190 **CERRADO** (parte Chrome): `schematic_svg.svg_to_pdf()` ya no invoca `google-chrome --headless --no-sandbox`; ahora usa `pymupdf` (MuPDF, pineado en requirements.txt), in-process (sin subprocess ni imagen multi-GB). Chrome desaparece del repo. Residual bajo riesgo: `calculator.py` sigue con subprocess `sys.executable -c`, pero es un evaluador AST puro + RLIMIT (sin file/network). Suite 336 passed / 253 subtests.

- `2026-12-17` · agente · #186 fix IPv6: la regla skuid de `hcma-dash` era `ip daddr != 127.0.0.0/8 drop` (IPv4-only, dejaba pasar egreso IPv6 en la tabla inet). Ahora `oifname "lo" accept` (loopback IPv4+IPv6) + `drop` (resto). Test actualizado. Suite 336 passed / 253 subtests.

- `2026-12-17` · agente · #185 paso parcial: `_memory_stats` usa UNA pasada `SUM(CASE)` en vez de 4 `COUNT(*)` full-scan (5→2 scans; resultado idéntico verificado). No cierra #185 (faltan contadores incrementales/vistas materializadas). Suite 336 passed / 253 subtests.

- `2026-12-17` · agente · #191 + #186 (finding #2) **CERRADOS**, #192 abierto: `hcma_attest.py` cubre `.service` por extensión + `PINNED` suma `config.json`/`auditd.rules` (#191); `hcma-setup.sh` crea `hcma-dash` (998) y `DASH_USER` default = `hcma-dash`, `hcma-dashboard.service` con `IPAddressDeny=any`/`IPAddressAllow=localhost`, `firewall_local_deny.sh` regla skuid loopback-only para el dashboard (#186 SO_PEERCRED). Finding #1 de #186 (firmas fuera del dashboard, `sign_vote`/`_decrypt_priv` dentro del dashboard) es un refactor mayor documentado (CHANGELOG #19) → **#192**. Tests: `test_containment_surface_attested` + `test_firewall_local_deny` loopback. Manifest re-firmado (632 archivos). Suite 336 passed / 253 subtests.

- `2026-12-17` · agente · issue #191 (P1) abierto: la atestación NO cubre la superficie de contención del deploy — 14 `.service` + `architecture/firecracker/config.json` + `auditd.rules` quedan fuera de `MANIFEST.sha256` (`_scan()` solo matchea `.py/.sh/.lean/.tla` + `PINNED` fijo). nftables sí cubierta (`.sh`). Remediación: ampliar cobertura + re-firmar.

- `2026-12-17` · agente · #188 + #189 **CERRADOS**: `hcma_audit.py` gana `--garantia` (imprime solo el nivel de tamper-evidence) y `hcma-health-check.sh` exige `ancla_firmada` en producción (alerta `ancla_sin_firma`/indeterminada). Consola serie `ttyS0` aislada/acotada: `LogNamespace=hcma-firecracker` + `LogRateLimitIntervalSec`/`LogRateLimitBurst` en `hcma-firecracker.service` y `hcma-cloud-hypervisor.service`. Tests: `test_hcma_audit.py` (`--garantia`) + `test_firecracker_containment.py` (LogNamespace/rate-limit). Manifest re-firmado. Suite 336 passed / 253 subtests.

- `2026-12-17` · agente · #184 (wire protocol IPC) **CERRADO**: `docs/ipc_frame_schema.md` congela/versiona el schema. Envelope v1 en inglés (`"v":1`, `epoch`/`action_hash`, response `detail`/`blocked`/`snapshot.redirect_not_followed`) con dual-accept legacy (`epoca`/`hash_accion`) fail-closed si llegan ambos; coordinado en `proxy_client`/`hcma_proxy_daemon`/`hcma_proxy` + `mcp_egress_client`/`mcp_egress_daemon`. Intent canónico (`tipo`/`metodo`/`puerto`/`clave`/`valor`) CONGELADO en schema:1 (rompería firmas), rename a schema:2. Tests: `test_ipc_frame_schema.py` (contrato) + `test_proxy_daemon_frame.py` (dual-accept) + `test_hcma_proxy.py` + `test_keyword_migration.py`. Manifest re-firmado. Suite 335 passed / 253 subtests (test_lean_connector flaky standalone OK).

- `2026-12-17` · agente · 4 issues P1 restantes de la primera pasada abiertos: #187 (E2E real), #188 (checkpoint firmado/`ancla_firmada`), #189 (ttyS0 serie guest→host), #190 (calculator/chrome subprocess desnudo). Verificados contra el código: ttyS0 en `config.json` `boot_args console=ttyS0` (salida guest→journal sin acotar); `verify()`/`hcma_audit.py` reportan `garantia` pero el health-check no exige `ancla_firmada`; `calculator.py:221` + `schematic_svg.py:320` corren `subprocess.run` en el host. Tabla de priorización actualizada con los números. El 100% de la auditoría Gemini queda reflejado en GitHub.

- `2026-12-17` · agente · segunda pasada de auditoría (notas de diseño + tests) triageada en `docs/external_audit_2026-12-16.md` §3: 2 ya-cerrados (época fail-open; Firecracker MemoryMax), 2 forward-looking (GPU gate-only; LLM local parcial), 3 confirmados con issue nuevo — #186 (aislamiento de firmas + UID dashboard `hcma-dash`/`skuid`), #184 (wire protocol IPC español/inglés), #185 (`_HEAVY_LOCK` O(n)). Nota menor registrada: divergencia `+64M` (hcma-ctl) vs `+256M` (deploy.sh). Sin cambios de código (docs-only).

- `2026-12-17` · agente · #183 (ARTIFACT_HASH, P0) **CERRADO** + #182 endurecido: `current_authorization` exige el `hash_accion` almacenado incondicionalmente (política propia del monitor, no flag ablatable del firmante); `hcma-setup.sh` con `set -euo pipefail` + validación de formato/longitud de la clave pública antes del pin + escritura atómica del epoch; `hcma_attest.py` gana `--root <path>` (copia out-of-tree audita un árbol objetivo) y `ci.yml` gate bootstrap-hardened (verifica con `hcma_attest.py` del tag anterior). Tests: `test_ablation.py` `[4]` + `test_attest.py` `test_check_root_out_of_tree`. Manifest re-firmado (pin `f8577224…`). Suite 335 passed / 253 subtests.

- `2026-12-17` · agente · #182 (auto-atestación `hcma_attest.py`, P0) **CERRADO**: `verify_signature()` ya no importa el shim del árbol (`hcma._core.asymmetric_signature`/`signature_scheme`); verifica **INLINE** con `cryptography`, infiriendo el esquema por la longitud de la pub del `.sig` (32=ed25519, 1312=mldsa44, 1952=mldsa65, 2592=mldsa87). `_import_signing()` queda solo para `--sign` (humano con la privada). Superficie de bootstrap reducida de 3 archivos a 1 (`hcma_attest.py`, cubierto por la regla de copia out-of-tree). Tests de regresión en `test_attest.py` (`test_verify_does_not_trust_tree_shim` + `test_verify_inline_roundtrip`); manifest re-firmado (pin `f8577224…`). Suite 335 passed / 253 subtests.

- `2026-12-16` · agente · auditoría externa (Gemini 2026-12-16) verificada contra el repo y registrada en `docs/external_audit_2026-12-16.md`. 7/9 hallazgos confirmados con evidencia, 2 parciales (rate-limit global y NFKC ya existían; `_validar_ip_no_bloqueada` ya migrado). Los 2 P0 no cerrados -> issues #182 (auto-atestación hcma_attest.py) y #183 (flag ARTIFACT_HASH). Backlog P1 en SESSION_STATE.

- `2026-12-16` · agente · MERGE de `origin/main` (migración de identificadores a inglés, PR #180) en `feature/security-hardening`. Conflictos resueltos: gate VCS + pin de imagen re-aplicados sobre nombres migrados (tool_supervisor/lean_verifier); CSP + i18n en index.html; MANIFEST re-firmado. 5 fixes de la migración que el merge dejó expuestos (egress "no response", snapshot recent, epoch, delete_incident real, alias gov en mirror Lean). Suite 335 passed / 253 subtests.

- `2026-12-16` · agente · #179 objetivo 3 (red-team de evasión) CERRADO: `test_vcs_redteam.py` 10 vectores CONTAINED. Hallazgo real corregido: `lean_verifier._execute_runsc` (gVisor/runsc) no pasaba por el gate VCS — ahora llama `vcs.execution_gate()`. Hardening de `enforce_execution_policy` (verified solo cuenta si no está available:false → reporte forjado no declara aislamiento); `tool_supervisor.run_task` convierte ValueError de config en estado=error. Límite de confianza documentado en vcs_spec §13.2 (política HCMA_VCS_* del entorno del orquestador).

- `2026-12-16` · agente · #179 objetivo 2 (integración) CERRADO: cableado del gate VCS central. `vcs.execution_gate()` (punto único) + `policy_from_env` (`HCMA_VCS_MODE` COMPATIBLE default / STRICT, `HCMA_VCS_REQUIRED`) + `report_for_execution`; invocado en `sandbox.run_sandboxed` (bwrap; decisión en `result.vcs_decision`) y `tool_supervisor.run_task` (microVM: si rechaza, estado=error sin arrancar VM; `vcs` en el ledger). Sin space verificado el reporte honesto es NOT_ISOLATED. Tests en test_vcs.py + test_tool_supervisor.py (0 FAIL). Docs vcs_spec §13.1 + threat_model §8 actualizado (ya no es standalone). Próximo: objetivo 3 (red-team de evasión).

- `2026-12-16` · agente · infra/espacio: imagen Lean por defecto en el repo, no duplicada en /var. tool_supervisor.py `IMAGE` default = `<repo>/architecture/firecracker/rootfs-lean.ext4` (junto al supervisor); lean_verifier.py `_microvm_available()` comprueba la imagen en el repo. La copia en /var/lib/hcma-firecracker (3,5G) era redundante y llenaba el LV de /var (83%). `HCMA_TOOL_IMAGE` sigue sobreescribible; el kernel (vmlinux, 44M) queda en /var. Hash pineado sin cambios. Nota: config-lean.json (arnés manual tool_listener) sigue apuntando a /var — es legacy, no el camino de producción.

- `2026-12-15` · agente · #179 objetivo 2 (integración): contrato de política de ejecución implementado en vcs.py — `ExecutionPolicy` (COMPATIBLE default / STRICT) + `enforce_execution_policy` (punto único de decisión fail-closed). Modo COMPATIBLE continúa y declara honesto (NOT_ISOLATED/UNKNOWN/CAPACITY_ISOLATION según verificación); STRICT rechaza BLOCKED si falta garantía requerida; TIMING siempre false en v0.1. Regla rectora: nunca presentar parcial como completo. Tests de conformance en test_vcs.py (0 FAIL). Docs §13 (política de ejecución) en vcs_spec.md. Pendiente: cablear el punto único (run_sandboxed + supervisor Firecracker).

- `2026-12-15` · agente · #179: conexión VCS↔threat model establecida + revisión adversarial del reporte VCS (objetivo 1 iniciado). Hallazgo central: VCS standalone, NINGÚN camino de ejecución la consulta (fail-closed por omisión, pero sin integrar). Dos fixes adversariales en vcs.py: (a) `verified` implica `available` (marcar TIMING no disponible ya NO produce ISOLATED); (b) `create()` solo escribe el recurso disponible (CAT sin MBA no escribe MB:0=). Tests de regresión en test_vcs.py. Documentado en docs/threat_model.md §8 (subsección conexión) + SESSION_STATE (próximo frente: auditoría adversarial). Próximo: integrar VCS en un punto de decisión de ejecución (objetivo 2).

- `2026-12-15` · agente · VCS: paso 7 (portabilidad) CERRADO A NIVEL DE CONFORMANCE. test_vcs.py con dos pruebas deterministas (a) fail-closed sin resctrl: capability_discovery reporta backends no disponibles + create() lanza VCSUnavailable (nunca fabrica aislamiento); (b) parseo vendor-neutral de un resctrl simulado (cbm_mask 20-bit, 8 closids ≠ de este host) → CAT available. Docs §11.1/§11.2: verificado por diseño vs pendiente de segunda máquina (checklist 5 pasos). Frente VCS completo (7/7).

- `2026-12-15` · agente · VCS: paso 6 (aislamiento temporal) CERRADO POR ALCANCE. Decisión: CAT mitiga capacidad; MBA da throttling sin reducción temporal reproducible; `TIMING_ISOLATION` queda verified:false (no prometido en single-host); separación física como alternativa futura. Causa del residual marcada como hipótesis `LIKELY_SHARED_MICROARCHITECTURAL_CONTENTION — CAUSE_UNCONFIRMED` (no aislada causalmente). Tres anclas documentadas (amenazas aceptadas / qué obliga a rechazar el despliegue / qué evidencia reabre el paso 6). Registrado en docs/vcs_spec.md §8.1 + docs/threat_model.md §8.

- `2026-12-15` · agente · VCS: medición MBA (paso 4) CERRADA — `verify_bandwidth` corrido con sudo (Ryzen 3 5425U, reps=12). Residual partitioned-control por throttle: 52.5 (2048) / 26.0 (1024) / 43.5 (512). **No monótono, inconcluso**: sin evidencia de que MBA reduzca la interferencia temporal; el control de base es ruidoso (90.5–105.0). MBA queda como throttle sin garantía (`TIMING_ISOLATION` sigue verified:false). Documentado en docs/vcs_spec.md §6/§7 + Normas 3.

- `2026-12-15` · agente · VCS: `verify_bandwidth` (paso 4) — mide efecto del throttle MBA sobre el residual de timing (setea `MB` en schemata de space_b sin tocar L3, mide residual=partitioned-control por valor 2048/1024/512). Devuelve evidencia, NO eleva garantías (MBA sin verificar para TIMING). Fail-closed sin gcc/root. Código validado (syntax + test_vcs 0 FAIL no-root); la medición real requiere root (sudo) y está pendiente de correr e interpretar.

- `2026-12-15` · agente · VCS: backend MBA experimental (paso 3) — create(backend=MBA, mba_value) throttle de ancho de banda; _available backend-aware (MBA no da capacidad ni timing, overall NOT_ISOLATED). Test añadido. Falta medir su efecto sobre el residual (paso 4).
- `2026-12-15` · agente · VCS: verify_isolation validado END-TO-END con sudo (reducción 7.05x, idle 90/control 92/partitioned 134/baseline 386 → verified=True, overall PARTIAL). Fix de bug: _overall reportaba ISOLATED con solo CAPACITY verificada; ahora ISOLATED exige capacidad Y timing. Ciclo crear→asignar→auditar→verificar validado.
- `2026-12-15` · agente · VCS: verify_isolation implementado (paso 5) — protocolo de 4 condiciones (IDLE/CONTROL/PARTITIONED/BASELINE) con probe+hammer C embebidos, criterio RELACIONAL (reducción >= threshold 1.5x), evidencia auditable, fail-closed (sin gcc/root → verified=False). TIMING no verificable con CAT. Ciclo completo crear→asignar→auditar→verificar listo (la medición real requiere root).
- `2026-12-15` · agente · VCS: backend CAT + capability discovery + reporte fail-closed implementados (`vcs.py`, `test_vcs.py`). Contrato portable create/assign/audit sobre /sys/fs/resctrl; VCS_ISOLATION_REPORT con requested/available/verified por garantía; fail-closed (verified=False sin verify_isolation). Resta: verify_isolation (medición), MBA, portabilidad.
- `2026-12-15` · agente · VCS registrado como PRÓXIMO FRENTE en SESSION_STATE (espec v0.1 hecha, implementación pendiente): 7 próximos pasos (backend CAT, capability discovery, MBA experimental, medición con contadores, tests de conformidad, aislamiento temporal, portabilidad). Criterio: ningún backend eleva aislamiento sin evidencia.
- `2026-12-15` · agente · VCS v0.1 especificado (docs/vcs_spec.md): abstracción portable de aislamiento de recursos microarquitectónicos. Garantías CAPACITY_ISOLATION / TIMING_ISOLATION + VERIFIED como estado de evidencia por garantía (no tercera modalidad). Backend CAT (capacidad ✅, timing ❌), MBA como hipótesis a verificar. El experimento CAT es el primer test de conformidad. Principio: VCS declara lo verificado, no lo prometido.
- `2026-12-15` · agente · experimento CAT (AMD QoS) vs contención: partición de vías L3 (host=00ff, guest=ff00). CAT da CAPACITY_ISOLATION (+306→+114, ~2.7x) pero NO TIMING_ISOLATION (residual +114 por controlador de memoria/interconexión). Hallazgo para VCS: la partición mitiga capacidad, no timing — límite de hardware. Documentado en sidechannel_crossdomain_poc.md + threat_model §8.
- `2026-12-15` · agente · validación estadística del +20: 15 muestras, distribuciones NO solapadas (idle 70 [69-72] vs guest hammer 90 [85-97]). Control negativo: host hammer en otro núcleo +17 (87) → confirma contención de L3 compartida, no ruido. Corregido el +6 (subestimación de 1 muestra). Tres propiedades de aislamiento (proceso/memoria/microarquitectónico) añadidas a threat_model.md §8: microVM da memoria separada (reduce señal ~20x) pero NO aislamiento microarquitectónico.
- `2026-12-15` · agente · detección cross-domain guest↔host: la contención SÍ se detecta (L3 host 78 idle vs 84 con guest martillando 32MB, +6 ciclos), ~60x más débil que bwrap→host (395). Causa: guest Firecracker tiene memoria separada (sin páginas compartidas), solo queda contención L3 (Prime+Probe) débil en víctima-cache. Recuperación de canario sigue sin reproducirse.
- `2026-12-15` · agente · calibración PMU con `perf`: `l2_cache_req_stat.ic_dc_miss_in_l2` distingue L2 de L3/RAM DEFINITIVAMENTE (256K→2.6% miss, 4M→91% miss). Explica el fallo del Prime+Probe: el eviction set (1KB) cabe en L1/L2, el probe nunca mide L3 → para medir L3 el buffer debe exceder L2 (512K), monitorear ~512+ sets. El contador de miss de L3 (`amd_l3` PMU) NO está expuesto por este kernel (named+raw fallan).
- `2026-12-15` · agente · Prime+Probe víctima-cache-aware (flush L2 con dummy 4MB) también falla: 7/150 vs 4/150 ≈ ruido. Resultado NEGATIVO encuadrado en §8 (no demuestra ausencia, demuestra que las técnicas estándar no se trasladan a la L3 víctima de Zen 3). La víctima-cache es defense-in-depth, riesgo residual documentado.
- `2026-12-15` · agente · prerequisito 2 del escenario B (cache): L3 caracterizada (8MiB/16-way/8192 sets/4 slices), eviction set CONSTRUÍDO (reducción por halving, 100/100), pero Prime+Probe de un set NO funciona en Zen 3 (L3 víctima, L2 enmascara; 0/100 señal). Falta Prime+Probe víctima-cache-aware + set alignment guest↔host.
- `2026-12-15` · agente · prerequisito 1 del escenario B CERRADO: binario C estático `sidechannel_probe` (rdtsc) dentro del rootfs-lean (build_rootfs_lean.sh) + re-pin `LEAN_IMAGE_SHA256` a155d978→dfaa9876. Resta prerequisito 2 (eviction set + set mapping LLC Zen 3).
- `2026-12-15` · agente · escenario B (guest↔host) evaluado por factibilidad: contención L3 naïve host↔host ≈ 10 ciclos (insuficiente vs 395 de Flush+Reload); el guest no tiene gcc (timing preciso bloqueado). BLOQUEADO en 2 prerequisitos (binario C en rootfs-lean + eviction set/set mapping Zen 3). Documentado en sidechannel_crossdomain_poc.md §5.
- `2026-12-15` · agente · sidechannel_crossdomain_bwrap.py: PoC cross-domain bwrap↔host (Flush+Reload vía libc compartida) — gap 395 ciclos (bit1=114 vs bit0=509), canal OBSERVABLE. Escenario A de #179 cerrado; resta escenario B (guest↔host). §8 y diseño actualizados. Manifest re-firmado.
- `2026-12-15` · agente · docs/sidechannel_crossdomain_poc.md: DISEÑO del PoC cross-domain (escenario A Flush+Reload bwrap↔host vía libc compartida; B Prime+Probe guest↔host). Cierra la especificación del último hueco experimental de #179. Puntero añadido en §8.
- `2026-12-15` · agente · sidechannel_flush_reload.py: PoC Flush+Reload (C embebido) + baseline en §8 — canal de cache OBSERVABLE en este host AMD (accuracy 40-68% vs azar 0.4%). Es self-observation (no cross-domain). Medusa/MDS/Spectre-PHT Intel-específicos ("Not affected" acá). Manifest re-firmado.
- `2026-12-15` · agente · test_tool_guest_escape.py: red-team CONDUCTUAL del guest Firecracker (Lean) — bootea VM real y corre un `.lean` hostil dentro del guest (5 vectores: net=NO_NET, hcma=HCMA_ABSENT, dev=DEV_MINIMAL, proc<200, root=RO_MOUNT). Hallazgo: el guest arranca SIN PATH (probe usa /bin/sh absoluto); devtmpfs trae /dev/mem propio y sit0 (falsos positivos descartados). Manifest re-firmado.
- `2026-12-15` · agente · test_sandbox_escape.py: red-team CONDUCTUAL del sandbox bwrap (run_sandboxed) — 7 vectores (leer canario host, red, escribir fuera de /work, capabilities, env, /proc, /dev) con payload sintético dentro del sandbox; todos CONTAINED. Evidencia experimental para #179 (frente aislamiento bwrap). Manifest re-firmado. Pendiente aún: escape del guest Firecracker + side-channels microarquitectónicos.
- `2026-12-15` · agente · threat_model.md §8: criterios de cierre de la verificación experimental (T3) — datos sintéticos (canarios sin valor real), condiciones de validez registradas (CPU/microcódigo/kernel/SMT/topología/sincronización/versión+límites del PoC), alcance limitado (no extrapolar a otros hosts). Operativos, no conceptuales. Próximo paso (no urgente): evidencia experimental, distinta de la suite funcional.
- `2026-12-15` · agente · threat_model.md §8: T3 reformulado tras revisión — tres afirmaciones distintas (clase existe / HCMA reúne condiciones / mitigación funciona) con evidencias distintas; exposición potencial por análisis (no solo PoC); PoC fallido ≠ mitigado; T3 = evidencia reproducible de controles activos con efecto esperado, sin exigir PoC para cada control ni convertir un PoC fallido en prueba de mitigación.
- `2026-12-15` · agente · threat_model.md §8: añadido bloque «Evidencia vs. exposición» — el paper prueba que la *clase* existe (Firecracker), no que HCMA esté expuesto; la exposición real exige un PoC ejecutado contra el host (no corrido hoy); T3 no es solo `lscpu`/`sysfs`, es el PoC que ejercita la vulnerabilidad.
- `2026-12-15` · agente · §8 corregido tras revisión adversarial: Rowhammer separado como fault attack, Spectre/Meltdown/MDS distinguidos, SMT con condición de time-slicing, Responsible Disclosure de AWS (no "sin respuesta"), cache/CAT precisados, no-universalidad explícita.
- `2026-12-15` · agente · threat_model.md §8 revisado tras review: "canal físico"→"canal lateral microarquitectónico", SMT insuficiente para Medusa+Spectre-PHT, matices de mitigaciones (CAT/microVM), reapertura también por código no confiable junto a activos sensibles, requisitos T1–T4 + separación de dominios (memoria/auditoría).
- `2026-12-15` · agente · threat_model.md §8 precisado: Medusa identificado (arXiv:2311.15999), SMT corregido (insuficiente), sin respuesta pública AWS + trabajo 2026 que lo excluye con criterio single-tenant.
- `2026-12-15` · agente · hardware side-channels DOCUMENTADOS en `threat_model.md` §8: canal físico (caché/Rowhammer/ejecución especulativa) fuera del alcance lógico; Medusa (Firecracker) citado como evidencia con pregunta abierta (respuesta AWS); aceptado para single-host, revisar si multi-tenant.
- `2026-12-15` · agente · rotación por CVE DOCUMENTADA: `docs/cve_rotation.md` (disparador manual, registro, flujo de actualización, conexión con inventario). Pendiente: revisión periódica del operador.
- `2026-12-15` · agente · cross-day VERIFICADO a 1 día: build por red hoy == `a155d978` (mirror Debian + elan-init.sh no driftaron). Pin de snapshot queda para ventanas largas.
- `2026-12-15` · agente · ngspice aislado en bwrap (run_sandboxed, fail-closed) (`c9cce06`): simulator.py (_correr_raw + parsear_netlist) + connector_ngspice. Test: simulator 5/0 + connectors 30/0.
- `2026-12-15` · agente · cross-source RESUELTO: cache vs red = content-equivalente (toolchain idéntico) pero no bit-idéntico (mtimes + env/tmp). Decisión: red es el camino autoritativo para el pin; cache solo dev-local.
- `2026-12-15` · agente · 3º fix del cache: settings.toml con clave `version` (el printf manual la omitía → "missing key: version") (`a919736`). Sigue pendiente: prueba cross-source red-vs-cache.
- `2026-12-15` · agente · 2º fix del cache: `ELAN_HOME` explícito en el sanity check (el shim `lean` resolvía `/root/.elan` bajo sudo → versión vacía) (`253ff26`). Sigue pendiente: prueba cross-source red-vs-cache.
- `2026-12-15` · agente · fix del cache: `HOST_ELAN` resuelve el home real vía `SUDO_USER`+`getent` (defensivo ante root directo) (`6ab0819`). Pendiente: prueba cross-source red-vs-cache.
- `2026-12-15` · agente · reproducibilidad CERRADA: 2 builds por red mismo-día byte-idénticos (`a155d978…`), re-pin + imagen desplegada + boot validado (`DEMOSTRADO`). Honesto: el cache nunca pegó (mira `/root/.elan`), así que NO se probó red-vs-cache.
- `2026-12-14` · agente · reproducibilidad: test 3-builds dio 3 hashes distintos => 2ª causa confirmada (mount/unmount escribe s_mtime/s_wtime con reloj kernel, no SOURCE_DATE_EPOCH). Fix mkfs.ext4 -d (sin mount) aplicado (`16492ee`), verificado byte-idéntico. Falta: re-test + drift de contenido (mmdebstrap/elan).
- `2026-12-14` · agente · reproducibilidad build Lean: diagnóstico (mkfs.ext4 NO determinista por UUID+hash_seed; SOURCE_DATE_EPOCH solo fija mtimes) + fix `-U`/`-E hash_seed` aplicado (`e69fb45`), manifest re-firmado. Falta: correr test 3-builds (sudo) y re-pinear `LEAN_IMAGE_SHA256`.
- `2026-12-14` · agente · cierre auditoría: push a origin (`fd3649a`), suite 292/0. Confirmado: `arquitectura/TOPOLOGIA_CONEXION.md` NO existe en disco (el grep lo reportaba por índice stale) — nada que borrar.
- `2026-12-14` · agente · auditoría doc/código (docs-only): README roadmap "subprocess"→bwrap (openfoam/kicad), containment_modes Lean sandbox, tool_isolation pin de versión resuelto, conteo teoremas 68/~87→103. `arquitectura/TOPOLOGIA_CONEXION.md` = gitignored/untracked (fuera de manifest), sin acción.
- `2026-12-14` · agente · pin de versión/hash de tools (fail-closed) (`119667c`). Aprendizaje transversal: 3 veces hoy "documentado pero no implementado" (tool_isolation.md opt-in, version_minima en capabilities, /etc en _bwrap).
- `2026-12-14` · agente · ítem 3 hecho: unificación `_bwrap` → `run_sandboxed()` (`9e4fc9d`).
- `2026-12-14` · agente · ítem 2 hecho: kicad en bwrap (`sch export pdf` verificado; microVM/gVisor a reserva futura).
- `2026-12-14` · agente · ítem 1 hecho: `run_sandboxed()` genérico + `connector_openfoam` en bwrap (`a66722c`).
- `2026-12-14` · agente (sesión de cierre) · creado. Tanda cerrada: gap 1, Lean (tiempos KVM), benchmark canary, kicad parcheado, 2 incidentes resueltos (force-push + drift de versión Lean).
