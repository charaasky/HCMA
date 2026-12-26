# HCMA — Guía rápida para auditores humanos (TCB & Verificación en 30 minutos)

**Propósito:** reducir el costo cognitivo de auditar HCMA separando de entrada **qué código forma parte de la Trusted Computing Base (TCB)** frente al resto del repositorio (UI, benchmarks, prototipos y herramientas offline), sin números de línea escritos a mano que envejezcan entre commits.

Para obtener en vivo el inventario exacto del TCB, conteo de líneas (LOC/SLOC), hashes SHA-256 y los rangos `archivo:L_inicio-L_fin` resueltos directamente desde el AST de Python y `spec/lean/HCMA.lean`:

```sh
python3 tools/audit_tcb.py --check
```

---

## 1. Frontera de confianza: qué ES y qué NO ES el TCB

El repositorio contiene ~670 archivos atestados, pero **la seguridad de memoria gobernada (`I1–I13`), el gate determinista (`T6`) y el aislamiento RPC de canales dependen exclusivamente de 23 módulos pequeños (~8,880 líneas totales / ~6,150 líneas de código efectivo sin comentarios ni docstrings, todos ≤ 1,000 LOC)**.

| Zona | Rutas | ¿Parte del TCB? | Rol en el modelo de amenazas |
|---|---|---|---|
| **Núcleo de transiciones e invariantes (`I1–I13`)** | `hcma/_core/sqlite_memory.py` + `hcma/_core/_sqlite_*.py` | **SÍ (núcleo)** | Único escritor de `facts`, `lineage`, `nonces_consumidos`, `staging_events` y `facts_log`. Impone autoridad derivada, cadena hash, scope privado, sentinela y denylist HMAC. |
| **Gate determinista (`T6`) y política de claves** | `hcma/_core/hcma_recall.py`, `hcma/_core/agent_policy.py` | **SÍ (núcleo)** | Recall léxico puro (sin LLM) con fail-closed `STORE_UNAVAILABLE`; bloqueo de 46 namespaces reservados, invisibles Unicode y homoglifos. |
| ** Primitivas criptográficas y ancla** | `hcma/_core/asymmetric_signature.py`, `hcma/_core/multisignatures.py`, `hcma/_core/public_anchor.py` | **SÍ (núcleo)** | Firmas con separación de dominio (ML-DSA-44 FIPS 204 / Ed25519), quórum de validadores distintos y checkpoint externo firmado. |
| **Frontera RPC del monitor (4 canales)** | `architecture/scripts/monitor_channels.py`, `architecture/scripts/monitor_facade.py`, `architecture/scripts/_monitor_ops_*.py`, `architecture/scripts/monitor_multiplex.py`, `architecture/scripts/action_governance.py`, `architecture/scripts/epoch.py`, `architecture/scripts/safe_mode.py` | **SÍ (frontera)** | Separa físicamente `AGENT_OPS` (guest/agente no confiable), `GOVERNANCE_OPS` (socket humano) y `WATCHER_OPS` (detectores del host); vincula autorizaciones a época monotónica y sesión; degrada a `DEGRADED`/`FROZEN` ante anomalías. |
| **Auditor independiente offline** | `architecture/scripts/hcma_audit.py`, `hcma_attest.py` | **SÍ (verificación)** | Re-verifica `memoria.db` en `mode=ro` **sin importar código del monitor**, y verifica integridad/firma ML-DSA-44 del árbol (`MANIFEST.sha256.sig`). |
| **Especificación formal** | `spec/lean/HCMA.lean`, `spec/lean/HCMA.ratifications.json`, `spec/tla/HCMA.tla` | **SÍ (spec)** | 170 declaraciones Lean 4 (`0 sorry`, único axioma criptográfico explícito `hashFn_injective`) y 66 teoremas ratificados con firma humana atada al SHA-256 de `HCMA.lean`. |
| **Contención de host (modo full)** | `architecture/deploy/hcma-ctl`, `architecture/deploy/sudoers.*`, `architecture/firecracker/`, `architecture/px-motor/` | **SÍ (host/OS)** | MicroVM Firecracker, políticas eBPF/LSM (`px-motor`) y helper root acotado. |
| **Dashboard web y Gateway LLM** | `architecture/dashboard/app.py`, `architecture/dashboard/_app_*.py`, `architecture/dashboard/llm_gateway.py`, `architecture/dashboard/_gateway_*.py` | **NO (perímetro)** | Plano de visualización y proxy HTTP/SSRF. En producción abre el store en `mode=ro` y envía acciones humanas por `gobernanza.sock` al monitor. |
| **Prototipo v3, benchmarks y cirugía de pesos** | `architecture/scripts/prototype.py`, `architecture/scripts/_prototype_*.py`, `architecture/benchmark/`, `tools/weight_surgery/` | **NO (fuera de TCB)** | Orquestador histórico en RAM (`pint`/dominios declarativos), suites de evaluación (#117 / LongMemEval) y experimentos forenses sobre pesos LLM. El monitor no importa ninguno de estos módulos (`tests/test_deploy_closure.py`). |

---

## 2. Descomposición modular (ningún módulo > 1,000 LOC)

Los cinco antiguos monolitos fueron partidos por frontera de responsabilidad y canal de confianza (verificado automáticamente en CI por `tests/test_auditor_map.py`):

1. **Store TCB (`hcma/_core/`)**:
   - `hcma/_core/sqlite_memory.py::HCMAMemorySQLite` (~987 LOC): ciclo de vida de conexión + **exclusivamente transiciones mutables del TCB** (`write`, `consume_authorization_atomically`, `promote_claim`, `retract`, `delete`, `restore`, `_denylist_match`, `_append_log`).
   - `hcma/_core/_sqlite_schema.py::_SQLiteSchemaMixin` (~270 LOC): DDL completo, índice parcial `ux_auth`, `CHECK` de autoridad y los 10 triggers SQLite de defensa en profundidad (`I4`, `I11`).
   - `hcma/_core/_sqlite_verify.py::_SQLiteVerifyMixin` (~401 LOC): `verify()` (replay completo de cadena hash + reconciliación `I1/I3/I4/I6/I7/I9/I10`), `state_as_of()` y `_anchor_status()`.
   - `hcma/_core/_sqlite_quorum.py::_SQLiteQuorumMixin` (~619 LOC): `ratify_spec`, registro `pubkey:*` y flujos multi-firma (`propose_*`/`vote_*`) con exclusión del proponente.
   - `hcma/_core/_sqlite_staging.py::_SQLiteStagingMixin` (~605 LOC): subespacio aislado `staging_events` y promoción por lotes atómica `promote_batch`.
   - `hcma/_core/_sqlite_search.py::_SQLiteSearchMixin` (~566 LOC): lecturas puntuales, aliases/entidades y búsqueda FTS5 filtrada en SQL por `_scope_sql` (`I9`).
   - `hcma/_core/_sqlite_helpers.py::_scope_sql` (~515 LOC): funciones puras de normalización NFKC, scope privado `u:<owner>:*`, sentinela `_is_sentinel` (`I12`) y clave HMAC externa del denylist (`I13`).

2. **Fachada RPC del monitor (`architecture/scripts/`)**:
   - `architecture/scripts/monitor_facade.py::MonitorFacade` (~613 LOC): gate fail-closed `request()`, validación de tamaño/canal/safe-mode, presupuesto de escritura por sesión y **el 100 % de los handlers alcanzables por el agente (`AGENT_OPS`)**. Ningún handler exclusivo de `GOVERNANCE_OPS` vive en este archivo (verificado por AST en `tools/audit_tcb.py`).
   - `architecture/scripts/_monitor_ops_memory_gov.py::_MonitorMemoryGovOpsMixin` (~559 LOC): operaciones humanas de memoria, promoción, ratificación Lean y revocación multi-firma.
   - `architecture/scripts/_monitor_ops_incidents.py::_MonitorIncidentOpsMixin` (~276 LOC): ciclo de vida de incidentes SOC, `accion_gobernada:*` y señales `WATCHER_OPS` fuera de banda.
   - `architecture/scripts/_monitor_ops_tools_mcp.py::_MonitorToolsMcpOpsMixin` (~242 LOC): aprobación humana de herramientas y catálogo/ingesta MCP firmada.

3. **Perímetro fuera del TCB (`architecture/dashboard/` y `prototype.py`)**:
   - `app.py` (~875 LOC) + `_app_cache.py`, `_app_doc_ingest.py`, `_app_monitor_bridge.py`, `_app_views.py`, `_app_handler_actions.py`.
   - `llm_gateway.py` (~877 LOC) + `_gateway_transport.py`, `_gateway_verifiers.py`.
   - `prototype.py` (~841 LOC) + `_prototype_llm.py`, `_prototype_memory_verify.py`, `_prototype_retrieval.py`, `_prototype_domains_mech.py`, `_prototype_domains_civil.py`.

---

## 3. Recorrido guiado de 30 minutos para un auditor humano

Si disponés de **30 minutos** para auditar las afirmaciones centrales de seguridad del sistema, seguí exactamente este orden sobre **6 archivos chicos**:

1. **Minutos 0–5 — ¿Qué puede pedir el agente no confiable?**
   - Abrí `architecture/scripts/monitor_channels.py::AGENT_OPS` (151 LOC) y `architecture/scripts/monitor_facade.py::MonitorFacade.request` (613 LOC).
   - Verificá que `AGENT_OPS` tiene exactamente 12 operaciones, disjuntas de `GOVERNANCE_OPS` y `WATCHER_OPS`; que `_op_proposal_write` cobra cuota (`_charge_agent_budget`), pasa `agent_key_violation(key)` (`hcma/_core/agent_policy.py::agent_key_violation`) y fuerza `source="base", verified=False`; y que `_op_request_egress` exige autorización vigente firmada (`current_authorization`) + consumo CAS atómico (`mark_used`) antes de tocar la red.

2. **Minutos 5–15 — ¿Puede corromperse la autoridad, el linaje, los nonces o el denylist?**
   - Abrí `hcma/_core/_sqlite_schema.py::_SQLiteSchemaMixin._create_schema` (270 LOC) y revisá `CHECK (authority=0 OR (verified=1 AND stale=0))`, el índice único parcial `ux_auth` y los triggers `facts_log_no_update`, `facts_log_no_delete` y `facts_{chat,mcp,forecast,resp}_claimed_bi/bu`.
   - Abrí `hcma/_core/sqlite_memory.py::HCMAMemorySQLite.write` (987 LOC) y revisá las 5 transiciones bajo `BEGIN IMMEDIATE`: `consume_authorization_atomically` (`I5/I6`), `write` (`I1/I2/I3/I4/I10/I11/I12/I13`), `promote_claim`, `retract` y `delete` (clausura transitiva `_transitive_descendants` + tombstones HMAC).

3. **Minutos 15–20 — ¿Quién vigila al monitor? (Tamper-evidence e independencia)**
   - Abrí `hcma/_core/_sqlite_verify.py::_SQLiteVerifyMixin.verify` (401 LOC) y comparalo con `architecture/scripts/hcma_audit.py::audit` (314 LOC).
   - Verificá que `hcma_audit.py` abre el archivo SQLite en `mode=ro` **sin importar `sqlite_memory`** y recalcula desde cero el fold SHA-256 de `facts_log`, la reconciliación bidireccional `facts ↔ facts_log`, `nonces_consumidos ↔ facts_log`, unicidad de autoridad, scope `u:<owner>:<key>` y el vínculo contra el checkpoint firmado externo (`PublicAnchor`).

4. **Minutos 20–25 — Época, quórum multi-firma y gate determinista `T6`**
   - Revisá `architecture/scripts/epoch.py::increment_epoch` (89 LOC) y `architecture/scripts/action_governance.py::current_authorization` (igualdad estricta de época `I8` y `session_id`).
   - Revisá `hcma/_core/_sqlite_quorum.py::_SQLiteQuorumMixin.vote_revocation` (el proponente jamás cuenta como validador de su propia propuesta; firmas verificadas contra `pubkey:*`).
   - Revisá `hcma/_core/hcma_recall.py::resolve` (355 LOC): función léxica pura; un claim (`verified=0`) jamás produce `RECALL_PURO`, y un error de lectura levanta `MemoryReadError` → `STORE_UNAVAILABLE` (fail-closed).

5. **Minutos 25–30 — Refinamiento formal Lean 4 y atestación criptográfica**
   - Ejecutá los 5 comandos de la §5 para comprobar que los teoremas de `spec/lean/HCMA.lean` compilan con el kernel de Lean 4, que los espejos diferenciales Python↔Lean coinciden 1:1 y que la firma ML-DSA-44 del árbol valida con una copia *out-of-tree* de `hcma_attest.py`.

---

## 4. Matriz maestra auditable (verificada por AST)

Todos los símbolos `archivo.py::Símbolo` de esta tabla son validados contra el AST real por `python3 tools/audit_tcb.py --check`:

| ID | Propiedad / Transición | Símbolo Python canónico | Teorema Lean (`spec/lean/HCMA.lean`) | Evidencia ejecutable |
|---|---|---|---|---|
| **I1** | Autoridad única y derivada (`authority=1 ⇒ verified=1 ∧ stale=0`, `≤ 1` por key) | `hcma/_core/sqlite_memory.py::HCMAMemorySQLite.write` | `I1_single_authority_per_key` | `architecture/scripts/test_authority_invariant.py` |
| **I2** | Versión global estrictamente monótona (`MAX(version)+1`) | `hcma/_core/sqlite_memory.py::HCMAMemorySQLite.write` | `I2_version_no_reuse` | `architecture/scripts/test_claims_dedup.py` |
| **I3** | Cadena hash SHA-256 tamper-evident (`sha256(prev \| "\|" \| canon)`) | `hcma/_core/sqlite_memory.py::HCMAMemorySQLite._append_log` | `tamper_breaks_validity` | `architecture/benchmark/faults.py` |
| **I4** | Log append-only (`facts_log_no_update`/`_no_delete` + `last_log_hash`) | `hcma/_core/_sqlite_schema.py::_SQLiteSchemaMixin._create_schema` | `chainHead_append` | `architecture/scripts/test_verify_integrity.py` |
| **I5** | Nonce de un solo uso atómico (`UNIQUE` + `BEGIN IMMEDIATE`) | `hcma/_core/sqlite_memory.py::HCMAMemorySQLite.consume_authorization_atomically` | `I5_nonce_at_most_once` | `architecture/scripts/test_ablation.py` |
| **I6** | Reconciliación `nonces_consumidos ↔ facts_log` sin mutar `facts.value` | `hcma/_core/_sqlite_verify.py::_SQLiteVerifyMixin.verify` | `I6_detects_orphan_row` | `architecture/benchmark/faults.py` |
| **I7** | Reconciliación `facts ↔ facts_log` (payload inmutable + linaje `pv=2`) | `hcma/_core/_sqlite_verify.py::_SQLiteVerifyMixin.verify` | `I7_payload_divergence_detected` | `architecture/scripts/test_verify_integrity.py` |
| **I8** | Binding estricto de época monotónica (`T-Epoch`) | `architecture/scripts/action_governance.py::current_authorization` | `I8_epoch_binding` | `architecture/scripts/test_epoch_binding.py` |
| **I9** | Aislamiento de scope privado `u:<dueño>:<key>` en SQL | `hcma/_core/_sqlite_helpers.py::_scope_sql` | `I9_no_foreign_private` | `architecture/dashboard/test_alcance_privado.py` |
| **I10** | Identidad de claim por `(key, autor)` | `hcma/_core/sqlite_memory.py::HCMAMemorySQLite.write` | `I10_distinct_authors_distinct` | `architecture/scripts/test_claims_dedup.py` |
| **I11** | Source gating (`chat:*`, `mcp:*`, `forecast:*`, `resp:*` nunca canónicos) | `hcma/_core/_sqlite_schema.py::_SQLiteSchemaMixin._create_schema` | `I11_agent_cannot_force` | `architecture/scripts/test_ingesta_mcp.py` |
| **I12** | Rechazo de valores centinela ("desconocido", "n/a", vacío) | `hcma/_core/_sqlite_helpers.py::_is_sentinel` | `I12_sentinel_rejected` | `architecture/scripts/test_authority_invariant.py` |
| **I13** | Denylist HMAC por `(key, value)` + `intent` gobernado | `hcma/_core/sqlite_memory.py::HCMAMemorySQLite._denylist_match` | `I13_no_intent_revoked_rejected` | `architecture/scripts/test_similarity_denylist.py` |
| **T-Promote** | Promoción humana de claim a canónico preservando evidencia | `hcma/_core/sqlite_memory.py::HCMAMemorySQLite.promote_claim` | `I_promote_makes_canonical` | `architecture/scripts/test_refinement_lean.py` |
| **T-Retract** | Retiro lógico con invalidación previa de descendientes | `hcma/_core/sqlite_memory.py::HCMAMemorySQLite.retract` | `retract_never_canonical` | `architecture/scripts/test_lineage.py` |
| **T-Delete** | Borrado gobernado transitivo + tombstones HMAC por alcance | `hcma/_core/sqlite_memory.py::HCMAMemorySQLite.delete` | `retractSubtree_allStaledReach` | `architecture/scripts/test_lineage_closure.py` |
| **T-Batch** | Promoción por lotes atómica desde switchboard `staging_events` | `hcma/_core/_sqlite_staging.py::_SQLiteStagingMixin.promote_batch` | `quorum_two_distinct` | `tests/test_switchboard_promote_batch.py` |
| **T-Epoch** | Incremento atómico `flock + fsync + os.replace` | `architecture/scripts/epoch.py::increment_epoch` | `I8_epoch_binding` | `architecture/scripts/test_epoch_binding.py` |
| **T6** | Gate determinista memory-first (cobertura de key + residuo) | `hcma/_core/hcma_recall.py::resolve` | `T6_recall_puro_iff` | `architecture/scripts/test_recall_gate.py` |
| **Canales** | Separación estricta `AGENT_OPS` vs `GOVERNANCE_OPS` + namespaces | `architecture/scripts/monitor_facade.py::MonitorFacade.request` | `policy_agent_gov_disjoint` | `architecture/scripts/test_lean_differential.py` |

---

## 5. Cinco comandos de verificación independiente

```sh
# 1. Mapa vivo del TCB, presupuestos <= 1000 LOC, aislamiento físico de canales y anclas doc<->AST<->Lean:
python3 tools/audit_tcb.py --check

# 2. Atestación criptográfica OUT-OF-TREE (regla #182: usar hcma_attest.py de un tag previo o copia externa,
#    comparando el fingerprint contra un canal fuera de banda):
git show "$(git describe --tags --abbrev=0)":hcma_attest.py > /tmp/attest_prev.py
python3 /tmp/attest_prev.py --check --root . --require-signature \
  --pin f857722431eb440b449a0d3ceedcc96d27727af51ee05131c3ec36760be9b2d9

# 3. Conformance ejecutable Python <-> Lean 4 + espejos diferenciales (canales, namespaces, fuentes, T6):
python3 architecture/scripts/test_refinement_lean.py
python3 architecture/scripts/test_lean_differential.py
(cd spec/lean && lean HCMA.lean)

# 4. Inyección de fallas / tamper-evidence + auditor independiente read-only sobre cualquier store.db:
python3 architecture/benchmark/faults.py
python3 architecture/scripts/hcma_audit.py /ruta/a/copia_memoria.db

# 5. Suite completa de tests + análisis estático Bandit (gate severidad HIGH):
python3 -m pytest -q
python3 -m bandit -r architecture/scripts architecture/dashboard architecture/firecracker \
  architecture/px-motor architecture/deploy hcma/ hcma_attest.py -lll
```

---

## 6. Alcance honesto (qué NO reclamar de esta arquitectura)

1. **Sin TPM / measured boot remoto:** `hcma_attest.py` prueba integridad de archivos respecto de una clave ML-DSA-44 offline, no qué binario está cargado en RAM en un host cuyo root/kernel ya fue comprometido.
2. **Concurrencia real en SQLite, no en Lean:** Lean 4 modela transiciones secuenciales atómicas; la exclusión mutua real entre hilos/procesos descansa en SQLite (`BEGIN IMMEDIATE`, `UNIQUE`, `busy_timeout`) y `fcntl.flock` en `epoch.py`, validada empíricamente con pruebas de carrera (`test_refinement_lean.py`, `test_switchboard_promote_batch.py`).
3. **Hipótesis criptográfica explícita:** `spec/lean/HCMA.lean` declara `axiom hashFn_injective` (resistencia a colisiones de segunda preimagen de SHA-256 sobre `prev | "|" | canon`); `tools/audit_tcb.py --check` verifica que sea el **único** `axiom` y que haya `0 sorry`.
4. **Gate `T6` estrictamente léxico (ES/EN):** `hcma/_core/hcma_recall.py::resolve` no resuelve sinónimos semánticos ni segmentación CJK; por diseño degrada a `NO_HIT`/`HIT_CONTEXTUAL` antes que emitir un falso `RECALL_PURO`.
5. **Borrado físico de blobs best-effort:** en sistemas de archivos CoW/SSD con snapshots, sobrescribir bytes antes de `unlink` no reemplaza cifrado de disco completo ni crypto-shredding por artefacto.
