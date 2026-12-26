# HCMA — Pseudocódigo auditable de transiciones críticas

**Propósito:** resumen en pseudocódigo de las transiciones gobernadas de memoria (T-Write,
T-Consume, T-Promote, T-Delete/T-Retract, T-Epoch) y del gate determinista (T6), mapeado 1:1 a los
métodos Python reales. Para que un auditor externo lea la **intención** sin leer el SQL completo y
después verifique contra el código (conformance por ejecución `test_refinement_lean.py`).

**Convención:** cada transición es **atómica** (una transacción SQLite `BEGIN IMMEDIATE …
COMMIT/ROLLBACK`, o el single-writer del monitor / `fcntl.flock`). Las pre-condiciones que fallan
lanzan excepción y hacen `ROLLBACK` (fail-closed). `→` = post-garantía. Las anclas canónicas
`` `ruta.py::Símbolo` `` se verifican contra el AST real en CI (`tests/test_auditor_map.py`); corré
`python3 tools/audit_tcb.py` para ver los números de línea exactos del árbol actual.

---

## T-Write — `write(key, value, unit, source, verified, meta, derived_from)`
**Enforcement:** `hcma/_core/sqlite_memory.py::HCMAMemorySQLite.write`. Lean: `derive`/`appendFact`.

```
BEGIN IMMEDIATE
si key.casefold().startswith("spec_ratificacion:") → ERROR (reservado, solo ratify_spec)
si _is_sentinel(value)             → ERROR (el desconocimiento no es un hecho, I12)
m := _denylist_match(key, value, intent)        # I13: deny-by-(key,value) con HMAC externo
si m ≠ ∅                            → ERROR (citando hash + motivo)
si source = "chat:*":                           # el agente reclama, NO verifica
    si (valor, unit) == vigente     → ROLLBACK; return versión        # idempotente
    prev := último claim (verified=0 ∧ authority=0 ∧ stale=0) del MISMO autor   # I10
    si prev.idéntico                → ROLLBACK; return prev.versión
    UPDATE facts SET stale=1 WHERE key=? AND verified=0 AND authority=0 AND stale=0 AND mismo_autor
                                         # solo se stalean claims (nunca el verified)
version   := MAX(version)+1                     # I2: monótono, nunca reusa
verified' := verified ∧ trustedSource(source)   # el monitor DECIDE (I1/I11), el agente solo propone
authority' := verified'
self._invalidate_descendants(key)               # invalida lineage (H7), solo ese árbol
UPDATE facts SET authority=0 WHERE key=? AND authority=1   # unicidad de autoridad (I1)
INSERT facts(... version, verified', authority', stale=0, derived_from ...)
_log(version, ...)                              # appendea cadena hash (I3/I4)
COMMIT; _anchor()
→ nueva versión monótona; autoridad derivada (nunca declarada); log appendeado; ≤1 authority por key
preserva: I1, I2, I3, I4, I10, I11, I12, I13
```

---

## T-Consume — `consume_authorization_atomically(key, nonce, tool_id, action_hash, session_id)`
**Enforcement:** `hcma/_core/sqlite_memory.py::HCMAMemorySQLite.consume_authorization_atomically`. Lean: `consume`.

```
BEGIN IMMEDIATE
si session_id ≠ ∅ y no matchea el hecho autorizado  → ROLLBACK; return False
# CAS real = INSERT OR IGNORE del nonce (PK UNIQUE):
INSERT OR IGNORE nonces_consumidos(nonce, seq, ...)
si rowcount ≠ 1 (nonce ya consumido)                → ROLLBACK; return False   # anti-replay I5
_log(consumir_autorizacion, nonce, ...)             # appendea cadena (I3)
COMMIT
→ nonce registrado UNA vez; `facts.value` NO se muta (I6); todo o nada (atómico)
preserva: I5, I6
```

> Nota honesta: la exclusión mutua **concurrente** (dos writers por el mismo nonce) la garantiza
> SQLite (`UNIQUE` + `BEGIN IMMEDIATE`), no el modelo Lean — ver `docs/refinement.md` gap #5.

---

## T-Promote — `promote_claim(key, claimed_version, author, evidence, ...)`
**Enforcement:** `hcma/_core/sqlite_memory.py::HCMAMemorySQLite.promote_claim`. Lean: `promote`.

```
claim := get_version(key, claimed_version)
si claim = ∅                                → ERROR (no existe)
si claim.verified ∨ claim.authority ∨ ¬fuente.startswith("chat:") → ERROR (solo claims, nunca auto-promoción)
si _is_sentinel(claim.value)                → ERROR (I12)
si _denylist_match(key, claim.value)        → ERROR (I13)
BEGIN IMMEDIATE
si (value, unit) == vigente                 → ROLLBACK; return versión (idempotente)
derived_from := {key: claimed_version}      # lineage: la promoción deriva del claim
version := MAX(version)+1
self._invalidate_descendants(key)           # invalida lineage previo (H7)
UPDATE facts SET authority=0 WHERE key=? AND authority=1
INSERT facts(... verified=1, authority=1, stale=0, source='promocion:humano', derived_from, meta.evidence ...)
INSERT lineage(child_version=version, dep_key=key, dep_version=claimed_version)
_log(version, ..., authority=1, ...)
COMMIT; _anchor()
→ nueva versión verified=1 ∧ authority=1 ∧ source='promocion:humano'; el claim original queda
  intacto como evidencia (append-only); I1/I3/I11 preservadas
preserva: I1, I3, I11
```

---

## T-Retract — `retract(key, reason, author, session_id)`
**Enforcement:** `hcma/_core/sqlite_memory.py::HCMAMemorySQLite.retract`. Lean: `retract`.

```
BEGIN IMMEDIATE
self._invalidate_descendants(key)           # ANTES de stalear: el CTE parte de versiones vigentes (H7)
n := UPDATE facts SET stale=1, authority=0 WHERE key=? AND stale=0
_log(retirar, key, motivo, autor, ...)      # cadena hash (I3/I4)
UPDATE hcma_meta.last_log_hash
COMMIT; _anchor()
→ key raíz stale=1 ∧ authority=0; árbol derivado invalidado; evidencia tamper-evident conservada
preserva: I3, I4, I13
```

---

## T-Delete — `delete(key, author, reason, category)`
**Enforcement:** `hcma/_core/sqlite_memory.py::HCMAMemorySQLite.delete`. Lean: `retract` + `Reach`/`retractSubtree` (lineage, cerrado).

```
value_hash := HMAC-SHA256(valor vigente, monitor_key)      # hash con clave, no reversible
BEGIN IMMEDIATE
desc := _transitive_descendants(key)                       # clausura transitiva (verified + claimed)
affected := [v ∈ desc | ¬v.stale]
UPDATE facts SET stale=1, authority=0 WHERE version ∈ affected     # invalida TODO el árbol (solo ese árbol)
UPDATE facts SET stale=1, authority=0 WHERE key=? AND stale=0
_log(delete, key, autor, motivo, categoria)                # cadena hash (I3/I4)
para cada key k del árbol (k ≠ key):                       # tombstone deny-by-(key,value)
    INSERT facts(... tombstone `revocado:k`, value_hash=HMAC(valor), origen=key ...)
COMMIT; _anchor()
→ borrado lógico (filas conservadas como evidencia); denylist HMAC bloquea re-escritura por (key,value);
  la clave de HMAC vive FUERA del store (HCMA_DENYLIST_KEY/_FILE)
preserva: I3, I4, I13
```

> El borrado del **blob** de artefacto además sobreescribe los bytes (multi-pass + `fsync`) antes de
> unlink — best-effort (no garantiza irrecuperabilidad en SSD/CoW/snapshots).

---

## T-Epoch — `increment_epoch()`
**Enforcement:** `architecture/scripts/epoch.py::increment_epoch`. Lean: `I8_epoch_binding`.

```
flock(epoch.lock, LOCK_EX)                 # serializa read-modify-write
current := _read_epoch(path)               # fail-closed: si no existe → EpochError (NO se crea por magia)
new := current + 1
escribir new a epoch.tmp + flush + fsync
os.replace(epoch.tmp, epoch)               # atómico: lectores nunca ven archivo truncado
unlock
→ Epoch' = Epoch + 1; toda autorización con epoch ≠ Epoch' deja de verificar (I8)
preserva: I8
```

---

## T6 — Gate determinista — `resolve(query, memory, top_k, usuario)`
**Enforcement:** `hcma/_core/hcma_recall.py::resolve` / `hcma/_core/hcma_recall.py::_evaluate`. Lean: `gateDecision`.

```
Q := tokens normalizados de la query (sin stopwords)
si Q = ∅                        → NO_HIT
cands := memory.search(query)   # fallo de lectura → STORE_UNAVAILABLE (fail-closed, NO "no hay datos")
hits, relevant := _evaluate(cands, Q):
    para cada cand:
        cob_key := |Q ∩ tokens(key_sin_prefijo_dueño)| / |tokens(key)|   # la KEY califica, el VALUE no
        si ¬(cob_key ≥ 0.5 ∨ (|Q|≤2 ∧ match en value))   → descartar
        es_hit := (cob_key = 1.0) si |K|≤2  si no  (cob_key ≥ 2/3)       # respuesta DETERMINISTA solo por key
        residuo := Q − tokens(key ∪ value)
si hay hits (verified):
    → RECALL_PURO si TODOS los hits plenos no dejan residuo, si no HIT_CONTEXTUAL (H3: nunca elige uno en silencio)
si no (claimed, atribuido)      → HIT_CONTEXTUAL / NO_HIT (nunca RECALL_PURO)
```

> El gate es **léxico y ES/EN-only**: no hay sinónimos ni paráfrasis (`perro` ≠ `dog`); un fallo
> cae a `HIT_CONTEXTUAL`/`NO_HIT`, jamás a un falso `RECALL_PURO`. Ver `docs/context_vs_recall.md`.

---

## Cómo auditar

```sh
# conformance por ejecución (teorema Lean ↔ método Python), 50 PASS:
python3 architecture/scripts/test_refinement_lean.py
# tamper-evidence + reconciliación (I3/I4/I6/I7):
python3 architecture/benchmark/faults.py
# invariantes de autoridad/scope/epoch/quorum:
python3 architecture/scripts/test_authority_invariant.py
python3 architecture/scripts/test_epoch_binding.py
python3 architecture/scripts/test_action_governance.py
python3 architecture/scripts/test_alcance_privado.py
# modelos formales:
(cd spec/lean && lean HCMA.lean)
(cd spec/tla && $JAVA -cp $HOME/.local/tla/tla2tools.jar tlc2.TLC -config HCMA.cfg HCMA.tla)
```
