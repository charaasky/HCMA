# HCMA — Especificación formal del estado y las transiciones (R0)

**Autor:** Mauro Javier Silva + Fable 5.2 (2026)
**Estado:** R0 — antesala de R1 (TLA+) y R2 (Lean 4). Anclado al código real
(`architecture/scripts/sqlite_memory.py`, `action_governance.py`, `nonces_monitor.py`, `epoch.py`,
`hcma_recall.py`, `monitor_facade.py`).

**Convención.** El estado se escribe como relaciones (una por tabla/archivo). Cada invariante es un
predicado sobre esas relaciones; cada transición declara `pre` y `post`. `current(k)` denota el
hecho `authority=1` de la key `k` (o `⊥` si no hay).

---

## 1. Estado

```
Fact(version, key, value, unit, verified, authority, stale, source, meta, derived_from)
Log(seq, ts, op, key, version, payload, hash)          -- append-only, encadenado
Nonce(nonce, seq, ts, tool_id, action_hash)            -- consumidos, único por nonce
Meta(k, v)                                             -- k ∈ {last_log_hash, ...}
Lineage(child_version, dep_key, dep_version)
Epoch : ℕ                                                -- archivo fuera del store
```

- `version` es una PK **globalmente monótona** (= rowid).
- `value`, `meta`, `derived_from` son JSON canónico (sin NaN/inf).
- `authority`, `verified`, `stale` ∈ {0,1}.

## 2. Invariantes (propiedades de seguridad)

**I1 — autoridad.** `∀f ∈ Fact: f.authority=1 ⟹ f.verified=1 ∧ f.stale=0`, y a lo sumo **un**
`authority=1` por `key`.
> Enforce: `CHECK (authority=0 OR (verified=1 AND stale=0))` + `UNIQUE INDEX ux_auth ON facts(key) WHERE authority=1`.

**I2 — versión monótona.** Toda escritura produce `version = prev_max + 1` (nunca reusa ni decrece).

**I3 — cadena de hash.** Para cada entrada del log en orden de `seq`:
`hash(seq) = sha256(hash(seq−1) | "|" | payload(seq))`, con `hash(0) = ""`.
> Enforce: `_append_log` + `verify()` (detecta `cadena_rota`).

**I4 — append-only.** El log no se borra ni muta: `Log` crece por `seq`; `Meta.last_log_hash` apunta
al `hash` de la última entrada.
> Enforce: `verify()` (`last_log_hash_desincronizado`).

**I5 — nonce único.** `Nonce.nonce` es PK: cada nonce se consume a lo sumo una vez.
> Enforce: `nonces_consumidos.nonce TEXT PRIMARY KEY`.

**I6 — reconciliación nonce↔cadena.** Si hay un evento de consumo en `Log`, existe su fila en
`Nonce` (y no al revés). Borrar la fila para re-habilitar un replay deja el evento en la cadena
append-only → se detecta.
> Enforce: `verify()` (`nonce_sin_registro`); el consumo NO muta `facts.value` (hallazgo 10).

**I7 — reconciliación fact↔log.** Todo `Fact` vigente tiene un evento `write` cuyo payload coincide
en `(key, value)`; todo evento `write` con `version>0` tiene su `Fact`.
> Enforce: `verify()` (`fact_payload_divergente`, `fact_sin_evento`, `evento_sin_fact`).

**I8 — binding de época (estricto).** Una autorización es válida **sii** `auth.epoch == Epoch`
(igualdad estricta). Una autorización sin epoch se rechaza si existe epoch legible (producción).
> Enforce: `action_governance.current_authorization` + `epoch.increment_epoch`.

**I9 — scope.** Un hecho privado `u:<owner>:*` es visible **solo** para `<owner>`; sin usuario, solo
hechos públicos. El filtro corre en la misma query SQL (nunca post-filtrado).
> Enforce: `sqlite_memory._scope_sql` en `buscar`/`buscar_claimed`.

**I10 — identidad del claim = (key, author).** El dedup y el stale son por autor; dos usuarios
mantienen claims distintos sobre la misma key sin pisarse.

**I11 — source gating.** Un hecho con `source` en `chat:*`, `mcp:*`, `forecast:*` o `resp:*` **jamás**
alcanza `verified=1` ni `authority=1` (queda claimed/observed).
> Enforce: triggers `facts_{chat,mcp,forecast,resp}_claimed_bi/bu`.

**I12 — sentinela.** Un valor sentinela ("desconocido", "no sé", "n/a") **nunca** se escribe: el
conocimiento ausente es una fila ausente, no un hecho.

**I13 — denylist.** Un key/valor revocado (o similar por Jaccard sobre shingles) no se re-aprende.
> Enforce: `_denylist_match` al inicio de `write`.

## 3. Transiciones

Cada transición es atómica (una transacción SQL, o el single-writer del monitor).

### T-Write — `Write(key, value, unit, source, verified, meta, derived_from)`
- **pre:** `¬sentinel(value)` ∧ `¬denylist(key, value)` ∧ (si `source=chat:*` → `verified=0`).
- **post:** existe `f' ∈ Fact` con `f'.version = max(version)+1`; `f'.authority` se **deriva**
  (fuente + lineage), no lo declara el agente; se appendea `Log` (I3); se actualiza `Meta.last_log_hash`.
- **preserva:** I1, I2, I3, I4, I11, I12, I13.

### T-Consume — `ConsumeAuthorization(nonce, tool_id, action_hash)`
- **pre:** `nonce ∉ Nonce` ∧ autorización válida (firma + expiración + I8).
- **post:** `Nonce += (nonce, …)`; se appendea `Log` de consumo; **`facts.value` NO se muta**.
- **preserva:** I5, I6 (el consumo es el nonce, no el flag `usada`).

### T-Promote — `PromoteClaim(key, claimed_version, author)`
- **pre:** el claim es `verified=0 ∧ source=chat:*` (nunca se auto-promociona un `mcp:*`).
- **post:** nueva versión `verified=1 ∧ authority=1`, `source='promocion:humano'`,
  `derived_from={key: claimed_version}`, lineage; el claim original queda como evidencia.
- **preserva:** I1, I3, I11.

### T-Retract / T-Delete — `Retract(key, reason)` / `Delete(key, author, reason, category)`
- **pre:** `key` es vigente (o denylisted para el caso de borrado).
- **post:** `stale=1` + no-authority; invalidación **por lineage** (clausura transitiva, solo ese
  árbol); se registra en `Log` (tamper-evident). El borrado gobernado exige **quorum** (multi-firma).
- **preserva:** I3, I4, I13.

### T-Epoch — `IncrementEpoch()`
- **pre:** el archivo de época **existe** (no se crea por magia — eso resetearía y re-habilitaría
  autorizaciones viejas).
- **post:** `Epoch' = Epoch + 1`; toda autorización con `epoch ≠ Epoch'` deja de verificar (I8).
- **preserva:** I8.

## 4. Puente spec ↔ implementación (R3 a futuro)

| Invariante | Verificación en el código | Test adversarial |
|---|---|---|
| I3/I4/I6/I7 | `sqlite_memory.verify()` | `test_verify_integrity.py`, `architecture/benchmark/faults.py` |
| I1/I11 | triggers + CHECK | `test_authority_invariant.py`, `test_ingesta_mcp.py` |
| I8 | `current_authorization` | `test_epoch_binding.py`, `test_action_governance.py` |
| I9/I10 | `_scope_sql`, `buscar` | `test_alcance_privado.py`, `test_claims_dedup.py` |
| I5/I6 | `consume_authorization_atomically` | `test_ablation.py`, `test_monitor_facade.py` |

## 5. Próximos pasos (R1/R2)

- **R1 (TLA+):** modelar `T-Write`, `T-Consume`, `T-Epoch` y el quorum como acciones; chequear I1–I8
  con TLC (safety + single-writer + no-lost-update).
- **R2 (Lean 4):** probar I3 (hash chain) e I2/I7 (versionado + preservación histórica) como teoremas
  sobre una estructura inductiva de `Log`.
- **R3 (refinement):** mostrar que `HCMAMemorySQLite` refina esta spec (trazabilidad invariante→método).
