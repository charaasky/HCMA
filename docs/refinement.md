# HCMA — Refinement: de la spec a la implementación (R3)

**Autor:** Mauro Javier Silva + Fable 5.2 (2026)
**Estado:** R3 — conecta `docs/formal_spec.md` (invariantes I1–I13 + transiciones) y
`spec/tla/HCMA.tla` / `spec/lean/HCMA.lean` con el código real.

**Qué significa "refine" acá:** cada invariante de la spec tiene **un punto de enforcement** en el
código (un `CHECK`/trigger/método/guarda) y **un test adversarial** que lo ejercita. La traza es
invariante → código → test. Donde la spec promete algo que el código no hace cumplir (o viceversa),
se marca como **gap** (honestidad, no ocultarlo).

---

## 1. Matriz de trazabilidad invariante → código → test

> **Nota para auditores:** las referencias usan anclas simbólicas verificadas automáticamente contra
> el AST en CI (`tests/test_auditor_map.py`). Ejecutá `python3 tools/audit_tcb.py` para imprimir en
> vivo los rangos exactos `archivo:L_inicio-L_fin` y el inventario del TCB (ver `docs/AUDITOR_GUIDE.md`).

| Invariante | Enforcement en código | Test adversarial |
|---|---|---|
| **I1** autoridad (authority=1 ⇒ verified=1 ∧ stale=0; ≤1 por key; canónico = max verified&stale=0) | `CHECK (authority=0 OR (verified=1 AND stale=0))` + `ux_auth` unique index (`hcma/_core/_sqlite_schema.py::_SQLiteSchemaMixin._create_schema`) + `hcma/_core/_sqlite_verify.py::_SQLiteVerifyMixin.verify` → `canonico_sin_autoridad` | `test_authority_invariant.py`, `test_refinement_lean.py` |
| **I2** versión monótona | `facts.version INTEGER PRIMARY KEY` (=rowid) + `hcma/_core/sqlite_memory.py::HCMAMemorySQLite.write` calcula `MAX(version)+1` | `test_claims_dedup.py` |
| **I3** cadena de hash | `hcma/_core/sqlite_memory.py::HCMAMemorySQLite._append_log` + `hcma/_core/sqlite_memory.py::HCMAMemorySQLite._log`: `hash = sha256(prev\|"\|"\|payload)` | `faults.py` (`chain_break`) |
| **I4** append-only + `last_log_hash` | triggers `facts_log_no_update`/`facts_log_no_delete` (`hcma/_core/_sqlite_schema.py::_SQLiteSchemaMixin._create_schema`) + `hcma_meta.last_log_hash` en `_append_log` | `verify()` → `last_log_hash_desincronizado` |
| **I5** nonce único (incl. concurrencia) | `nonces_consumidos.nonce TEXT PRIMARY KEY` + `BEGIN IMMEDIATE` (`hcma/_core/sqlite_memory.py::HCMAMemorySQLite.consume_authorization_atomically`) | `test_ablation.py`, `test_refinement_lean.py` (carrera 8 hilos) |
| **I6** reconciliación nonce↔cadena | `hcma/_core/sqlite_memory.py::HCMAMemorySQLite.consume_authorization_atomically` **no muta `facts.value`** (hallazgo 10) + `hcma/_core/_sqlite_verify.py::_SQLiteVerifyMixin.verify` → `nonce_sin_registro` | `test_ablation.py`, `faults.py` |
| **I7** reconciliación fact↔log | `hcma/_core/_sqlite_verify.py::_SQLiteVerifyMixin.verify` → `fact_payload_divergente` (key/value + campos inmutables `fuente`/`verified`/`meta`) / `fact_sin_evento` / `evento_sin_fact` | `test_verify_integrity.py`, `faults.py` (`store_tamper`), `test_refinement_lean.py` |
| **I8** binding de época (estricto) | `architecture/scripts/action_governance.py::current_authorization` (igualdad estricta) + `architecture/scripts/epoch.py::increment_epoch` | `test_epoch_binding.py`, `test_action_governance.py` |
| **I9** scope privado | `hcma/_core/_sqlite_helpers.py::_scope_sql` en `hcma/_core/_sqlite_search.py::_SQLiteSearchMixin.search` / `search_claimed` (filtro en SQL) + `verify()` → `scope_clave_invalida` | `test_alcance_privado.py`, `test_privacy_fable12.py`, `test_refinement_lean.py` |
| **I10** identidad del claim = (key, autor) | dedup por `(key, meta.usuario)` en `hcma/_core/sqlite_memory.py::HCMAMemorySQLite.write` (rama `chat:*`) + `verify()` → `claim_duplicado` | `test_claims_dedup.py`, `test_refinement_lean.py` |
| **I11** source gating (chat/mcp/forecast/resp nunca canónico) | triggers `facts_{chat,mcp,forecast,resp}_claimed_bi/bu` (`hcma/_core/_sqlite_schema.py::_SQLiteSchemaMixin._create_schema`) | `test_ingesta_mcp.py`, `test_codigo_no_calculadora.py` |
| **I12** sentinela | `hcma/_core/_sqlite_helpers.py::_is_sentinel` rechaza en `hcma/_core/sqlite_memory.py::HCMAMemorySQLite.write` | `test_authority_invariant.py` |
| **I13** denylist (revocado no se re-aprende) | `hcma/_core/sqlite_memory.py::HCMAMemorySQLite._denylist_match` al inicio de `write()` y `promote_claim()` | `test_similarity_denylist.py` |
| **gate determinista** (T6) | `hcma/_core/hcma_recall.py::resolve` + `hcma/_core/hcma_recall.py::_evaluate` | `test_retrieval_entities.py`, `benchmark` recall |

## 2. Refinement de transiciones

| Transición (spec) | Método | Pre guardado | Post garantizado |
|---|---|---|---|
| `T-Write` | `hcma/_core/sqlite_memory.py::HCMAMemorySQLite.write` | `¬sentinel` + `¬denylist` + source gating | nueva versión monótona, autoridad derivada, log appendeado |
| `T-Consume` | `hcma/_core/sqlite_memory.py::HCMAMemorySQLite.consume_authorization_atomically` | nonce no consumido + autorización válida | nonce insertado, `facts.value` intacto |
| `T-Promote` | `hcma/_core/sqlite_memory.py::HCMAMemorySQLite.promote_claim` | claim `verified=0 ∧ chat:*` | nueva versión `verified=1 ∧ authority=1` + lineage |
| `T-Retract`/`T-Delete` | `hcma/_core/sqlite_memory.py::HCMAMemorySQLite.retract` / `hcma/_core/sqlite_memory.py::HCMAMemorySQLite.delete` | key vigente / quorum | `stale=1` + invalidación por lineage |
| `T-BatchPromote` | `hcma/_core/_sqlite_staging.py::_SQLiteStagingMixin.promote_batch` | staging `pending` + `quorum_receipt` CAS (contingentes) | consolidación DAG atómica + recibo en cadena |
| `T-Epoch` | `architecture/scripts/epoch.py::increment_epoch` | archivo existe (fail-closed) | `Epoch' = Epoch + 1`, autorizaciones viejas inválidas |

## 3. Puente con los modelos formales

| Modelo | Código | Qué refina |
|---|---|---|
| `HCMA.tla` `AgentPropose`/`MonitorCommit` | `write()` + autoridad derivada de `source` | I1/I11 (el agente reclama, el monitor decide) |
| `HCMA.tla` `ConsumeAuth` | `consume_authorization_atomically()` | I5 (nonce único) |
| `HCMA.tla` `IncrementEpoch` | `increment_epoch()` | I8 (época monotónica) |
| `HCMA.tla` quorum (`Vote` con `v≠k`) | `votar_revocacion`/`votar_accion_gobernada` (gobernanza) | quorum de validadores distintos |
| `HCMA.lean` `chainHash`/`chainHash_append` | `_append_log` + `verify()` | I3/I4 (cadena append-only) |
| `HCMA.lean` `version_monotone` | `version` PK monótona | I2 |
| `HCMA.lean` `tamper_evidence` | `verify()` (replay del hash) | I3/I7 (tamper-evidence) |
| `HCMA.lean` `I9_no_foreign_private`/`visibleFor` (`ScopedFact`) | `_scope_sql` (filtro en SQL) | I9 (IFC / scope privado) |
| `HCMA.lean` `I7_*` (`FactEntry`/`reconciled`) | `verify()` (reconciliación fact↔log) | I7 (fact_sin_evento / evento_sin_fact / payload_divergente) |
| `HCMA.lean` `I12_*` (`sentinel`/`writeAccepts`) | `_is_sentinel` rechaza en `write()` | I12 (sentinela: el desconocimiento no es un hecho) |
| `HCMA.lean` `I13_*` (`denied`/`writeAllowed`) | `_denylist_match` al inicio de `write()` | I13 (denylist: revocado no se re-aprende) |
| `HCMA.lean` `I10_*` (`ClaimFact`/`sameIdentity`) | dedup por (key, autor) en `write()` (rama `chat:*`) | I10 (identidad del claim = (key, autor)) |
| `HCMA.lean` `T6_*` (`RecallDecision`/`gateDecision`) | `hcma_recall.resolve`/`_evaluate` | T6 (gate determinista, memory-first) |
| `HCMA.lean` `policy_agent_*` (`agentAllows`/`governanceOp`) | `monitor_multiplex.AGENT_OPS` (allowlist por canal) | Tether (política: el agente no invoca ops de gobernanza) |
| `HCMA.lean` `policy_agent_cannot_write_*` (`reservedNamespace`/`agentWriteAllowed`) | `monitor_facade.RESERVADOS_AGENTE` (`propuesta_write` rechaza `key.startswith(...)`) | Tether (política: el agente no escribe namespaces reservados) |
| `HCMA.lean` `quorum_*` (`countDistinct`/`quorumSatisfied`/`proposerExcluded`) | `sqlite_memory.vote_revocation` (`votes` dict por autor + `proposal_by == author` + `len(votes) >= quorum`) | Tether (política: quorum = N validadores distintos, sin contar al proponente) |

## 4. Gaps (honestos, no ocultos)

1. **I10 (claim identity)** ✅ cerrado — teorema Lean (`ClaimFact`/`sameIdentity`) + predicado
   `verify()` `claim_duplicado`: a lo sumo UN claim activo (`stale=0`) por identidad
   `(key, meta.usuario)` en `chat:*`. Detecta el piso/tamper (re-activar un claim staleado del
   mismo autor). Cubierto por `test_refinement_lean.py` (`I10_claim_duplicate_detected`) y
   `test_claims_dedup.py`.
2. **I13 (denylist)** es deny-by-(key, valor exacto) vía `_value_hash` (HMAC con clave del monitor),
   con `intent='supersede'` (valor nuevo) o `'relearn'` (mismo valor) declarado por el humano.
   Sin comparación cross-key ni Jaccard en producción: `_jaccard_similarity`/`SIMILAR_THRESHOLD`
   quedaron SOLO como helpers de los scripts de evidencia H4/H5 en `tests/`. ✅ **Cerrado (D4):** la
   clave HMAC se AUTO-PERSISTE en `~/.config/hcma/denylist.key` (0600) cuando no hay
   `HCMA_DENYLIST_KEY`/`_FILE`, así el bloqueo exacto sobrevive entre procesos.
3. **I9 (scope)** ✅ cerrado — teorema Lean (`ScopedFact`/`visibleFor`) + predicado `verify()`
   `scope_clave_invalida`: toda key privada debe ser `u:<dueño_válido>:<key>` (dueño = salida de
   `dueno_id`). Detecta el dueño malformado (raw mayúsculas/espacios/unicode) que rompe el
   particionado de `_scope_sql` => fuga de scope. Cubierto por `test_refinement_lean.py`
   (`I9_scope_invalid_owner_detected`) y `test_alcance_privado.py`/`test_privacy_fable12.py`.
4. **Hash criptográfico** (`SHA-256`) es un `opaque`/`axiom` en Lean y un `opaque` en TLA+: la
   inyectividad (sin colisiones) se **asume**, no se demuestra (correcto para un hash real, pero
   hay que declararlo como hipótesis, no como teorema).
5. **T-Consume bajo concurrencia** — el teorema Lean modela la transición como atómica; la
   exclusión mutua REAL (dos writers por el mismo nonce) la garantiza SQLite (`UNIQUE` en `nonce`
   + `BEGIN IMMEDIATE` + `busy_timeout`), no el modelo formal. Se valida empíricamente con la
   carrera de 8 hilos en `test_refinement_lean.py` (`I5_nonce_concurrent_at_most_once`):
   exactamente 1 consume. El edge de SQLite queda fuera del alcance formal, igual que
   `hashlib`/`json` (honestidad: no se sobre-reclama refinamiento concurrente).
6. **T-Delete — invalidación por lineage (clausura transitiva)** — ✅ **soundness cerrada en Lean**;
   el cierre transitivo de `derived_from` está modelado (`Reach`, hand-rolled en core sin
   `ReflTransGen`) y probado: `reach_refl`/`reach_step`/`reach_trans` (reflexivo, arista directa,
   transitivo) y `retractSubtree_allStaledReach` (tras la invalidación, todo hecho ALCANZABLE desde
   `root` queda `stale=1 ∧ authority=0`). La operación `retractWhere` stalea **exactamente**
   `{key | p key = true}`: `retractWhere_allStaled` (soundness) + `retractWhere_allUnchanged`
   (completeness: no toca el complemento). **Alcance honesto:** `retractSubtree_allStaledReach` es
   la soundness de seguridad (ningún descendiente canónico) sobre un grafo `edges` DADO; la atadura
   `edges ↔ derived_from` del store, la granularidad key↔versión y el tratamiento de la raíz como
   tombstone se validan por conformance (`test_refinement_lean.py`), no por un teorema Lean.

## 5. Cómo re-verificar el refinement

```sh
# tamper-evidence + reconciliación (I3/I4/I6/I7)
python3 architecture/benchmark/faults.py
# invariantes de autoridad/scope/epoch/quorum
python3 architecture/scripts/test_authority_invariant.py
python3 architecture/scripts/test_epoch_binding.py
python3 architecture/scripts/test_action_governance.py
python3 architecture/scripts/test_alcance_privado.py
# modelos formales
(cd spec/tla && $JAVA -cp $HOME/.local/tla/tla2tools.jar tlc2.TLC -config HCMA.cfg HCMA.tla)
(cd spec/lean && lean HCMA.lean)
```
