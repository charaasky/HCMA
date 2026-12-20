# R2 — Invariantes de datos en Lean 4 (I1, I2, I3, I4, I5, I6, I8, I11) + conformance R3

`HCMA.lean` demuestra, con Lean 4 **core** (sin Mathlib), los invariantes de
`docs/formal_spec.md`, modelando FIELMENTE `sqlite_memory.py` (no un esqueleto):

- `hashFn prev payload` abstrae `sha256(prev ++ "|" ++ canon(payload)).hexdigest()` (el
  `opaque` es la función de hash; la **inyectividad** es un `axiom` — hipótesis criptográfica de
  SHA-256, no demostrable en Lean).
- `Entry (seq, payload, hash)` + `validFrom`/`validChain` modelan `facts_log` y su verificación;
  `badSeq` es el espejo de `verify()`/`_verify_chain` (primer `seq` corrupto).
- `Fact` + `trustedSource` + `derive` modelan `TRUSTED_SOURCES = {calculator, calculadora,
  usuario, ingeniero, tabla}` y la derivación de `write()`.
- `maxVersion`/`nextVersion` modelan `COALESCE(MAX(version),0)+1` (la versión es un contador
  global monótono, nunca reusa).
- `consume`/`containsNonce`/`nodup` modelan la transición ATÓMICA de consumo de nonce
  (`consume_nonce`/`consume_authorization_atomically`, PK única, fuera del estado versionable).
- `Authorization`/`authValid` modelan la autorización COMPLETA (firma + expiración + época).

## Teoremas

| Teorema | Invariante | Qué demuestra |
|---|---|---|
| `chainHead_append` | I3 + I4 | appendear `p` produce el head desde el head VIEJO + `p`; el prefijo no se recomputa |
| `tamper_changes_head` | I3 (tamper-evidence) | cambiar UN payload cambia el head (fingerprint de toda la historia) |
| `le_maxVersion` | I2 | toda versión presente es ≤ max |
| `I2_version_strictly_greater` | I2 | la versión nueva (max+1) es estrictamente mayor que toda versión presente |
| `I2_version_no_reuse` | I2 | la versión nueva (max+1) no está en el store (nunca se reusa) |
| `chain_length_grows` | I4 | appendear solo agrega un eslabón |
| `buildChain_valid` | I3 | una cadena construida recomputando el hash es válida |
| `badSeqFrom_none_iff_valid` | I3/I4 | `verify` no reporta nada ⟺ cadena válida |
| `verify_valid` | I3/I4 | `verify` de una cadena bien construida = `none` |
| `tamper_breaks_validity` | I3 (tamper-evidence) | cambiar el payload de un eslabón (sin recomputar su hash) rompe la validez: `verify` lo detecta |
| `head_eq_chainHead` | I3 | el head de una cadena válida es el fold del hash sobre sus payloads |
| `derive_ignores_declared_authority` | I1 | el agente propone, el monitor decide |
| `I1_authority` | I1 | `authority=1 ⟹ verified=1 ∧ stale=0` |
| `I11_untrusted_never_canonical` | I11 | una fuente no confiable jamás alcanza `authority=1` |
| `I11_agent_cannot_force` | I11 (fuerte) | ni declarando `verified=true` el agente fuerza una fuente no confiable |
| `I1_single_authority_per_key` | I1 (unicidad) | a lo sumo un `authority=1` por key |
| `I5_nonce_at_most_once` | I5 (anti-replay) | un segundo consume del MISMO nonce es rechazado |
| `I5_consume_new` | I5 | un nonce nuevo se consume y queda registrado |
| `I5_consume_preserves_nodup` | I5 (política de un solo uso) | el registro nunca tiene duplicados, y consume preserva esa invariante (bajo transición atómica) |
| `I6_detects_missing_row` | I6 (→) | borrar la fila del nonce (re-habilitar replay) se detecta (`nonce_sin_registro`) |
| `I6_consistent_event` | I6 (→) | un evento consistente (fila presente) no genera falso positivo |
| `I6_detects_orphan_row` | I6 (←) | una fila del registro sin evento en el log se detecta (`nonce_huerfano`) |
| `I8_epoch_eq_of_valid` | I8 (binding) | una autorización válida en la época E tiene exactamente época E |
| `I8_no_epoch_invalid` | I8 | una autorización SIN época es inválida (producción, fail-closed) |
| `I8_epoch_binding` | I8 | incrementar la época (E→E+1) invalida TODA autorización previa (aunque firma y expiración sigan válidas) |

Refinement de transiciones (T-Retract / T-Delete / T-Promote):

| Teorema | Transición | Qué demuestra |
|---|---|---|
| `retract_never_canonical` | T-Delete | `retract` (stale=1, authority=0) quita la autoridad: un hecho borrado deja de ser canónico |
| `I1_retract_preserves` | I1 / T-Delete | el borrado no viola I1 (authority=0 hace trivial la implicación) |
| `derive_always_fresh` | T-Write | write/derive SIEMPRE produce `stale=false` (la "frescura" la controla el monitor) |
| `derive_fresh_retract_stale` | T-Write / T-Delete | separa write (fresh) de delete (stale): solo el borrado gobernado stalea |
| `promote_keeps_key` | T-Promote | la promoción preserva la identidad (misma key) |
| `promoteAppend_length` | T-Promote | `promote_claim` es append-only: agrega UN eslabón y no borra/stalea el claim original (queda como evidencia) |

Invalidación **por lineage** (T-Delete subárbol) — cierre transitivo hand-rolled, sin `ReflTransGen`.
Convención de aristas: `(parent, child)` = ANCESTRO→DESCENDIENTE, espejo de
`lineage(dep_version → child_version)`; `Reach edges root k` = `k` es DESCENDIENTE de `root`.

| Teorema | Propiedad | Qué demuestra |
|---|---|---|
| `edgeMem` / `Reach` | cierre transitivo | `Reach edges a b` = b es descendiente (transitivo) de a vía las aristas `derived_from` (parent → child) |
| `reach_refl` / `reach_step` | reflexividad + arista directa | todo nodo se alcanza; una arista a→b implica alcanzable |
| `reach_trans` | transitividad | alcanzable es transitivo (preorden de alcance) — **axiom-free** |
| `retractWhere_allStaled` | **soundness** | `retractWhere` stalea (stale=1, authority=0) todo hecho con `p key=true` |
| `retractWhere_allUnchanged` | **completeness** | `retractWhere` deja IDÉNTICOS los hechos con `p key=false` (no toca el complemento) |
| `retractSubtree_allStaledReach` | T-Delete lineage (soundness) | tras `retractSubtree`, todo hecho ALCANZABLE desde `root` queda `stale=1 ∧ authority=0` |

**Alcance honesto:** `retractWhere_allStaled` + `retractWhere_allUnchanged` juntos prueban que la
operación stalea **exactamente** `{key | p key = true}`. `retractSubtree_allStaledReach` es la
soundness de seguridad (ningún descendiente queda canónico) sobre un grafo `edges` **dado**; la
atadura `edges ↔ derived_from` del store se valida por conformance (`test_refinement_lean.py`), no
por un teorema. La fidelidad total (key↔versión, raíz tratada aparte como tombstone) queda en el
espejo Python ↔ SQL.

**Sin `sorry`/`admit`.**

## Auditoría de axiomas (¿qué se "confirma" con Lean de verdad?)

`#print axioms` sobre cada teorema (Lean 4.36.0):

| Teorema(s) | Axiomas |
|---|---|
| `chainHead_append`, `head_eq_chainHead` | **ninguno** |
| `reach_trans` | **ninguno** (axiom-free) |
| `I8_epoch_eq_of_valid`, `I1_authority`, `I11_agent_cannot_force`, `verify_valid`, `badSeqFrom_none_iff_valid`, `retractWhere_allStaled`, `retractWhere_allUnchanged` | `propext` |
| I2, I5, I6, `I8_epoch_binding`, `version`, `I1_single_authority_per_key`, `retractSubtree_allStaledReach` | `propext`, `Classical.choice`, `Quot.sound` |
| `tamper_changes_head`, `tamper_breaks_validity` | **`hashFn_injective`** (única asunción criptográfica) |
| `policy_agent_*` (instancias, `decide`) | `propext`, `Classical.choice`, `Quot.sound` (axiomas estándar; sin `native_decide`) |
| `policy_agent_gov_disjoint` (disjunción GENERAL `agentAllows op → ¬ governanceOp op`, `rcases`/`simp`) | `propext`, `Classical.choice`, `Quot.sound` (axiomas estándar; sin `native_decide`) |
| `T6_small_key_*`, `T6_large_key_*` (instancias, `decide`) | `propext`, `Classical.choice`, `Quot.sound` (axiomas estándar; sin `native_decide`) |

- `propext`/`Classical.choice`/`Quot.sound` son los axiomas **estándar del kernel de Lean 4**,
  universales y sonidos; NO son asunciones nuestras. Los usa `simp`/`omega`/`decide`.
- `hashFn_injective` es la ÚNICA asunción de dominio: "a `prev` fijado, payloads canónicos
  distintos dan hashes distintos". Es una IDEALIZACIÓN de inyectividad (`sha256 ∘ canon`), MÁS
  fuerte que la resistencia a colisiones que SHA-256 ofrece en la práctica (que a su vez es una
  conjetura, no un teorema). Solo la necesita el tamper-evidence de I3.
- Ya **NO queda ningún** `*._native.native_decide.ax_1_1` en `HCMA.lean` (#262): tanto las
  instancias de política `policy_agent_*` (#103) como las instancias deterministas `T6_*` (sobre
  `gateDecision`, que es `Nat`/`Bool`/enum y reduce en el kernel) se demuestran con `decide` — vía
  los helpers reducibles `asciiLower`/`asciiPrefix` en el caso de `policy_agent_*`. Por eso
  `architecture/scripts/lean_verifier.py` sigue rechazando `native_decide` en pruebas de LLM (no es
  evidencia axiom-free; verifica un literal compilado, no una propiedad general).
- (#262) La **disjunción de canales** se demuestra de forma **GENERAL** (`policy_agent_gov_disjoint`):
  `agentAllows op = true → governanceOp op = false` — `agentAllows` es una disjunción finita de 12
  literales, así que `rcases` sobre la hipótesis sustituye `op` por cada literal y `governanceOp`
  reduce a `false` (no se case-analyza todo `String`, sino las 12 ramas finitas).
- Conclusión: **I1, I2, I3-append-only, I5, I6, I8 y la soundness/completeness de `verify` están
  demostrados SIN asunciones criptográficas.** Solo "cambiar un payload cambia el hash" descansa
  (correctamente) en que SHA-256 no colisiona; las instancias de política `policy_agent_*` y las
  instancias deterministas `T6_*` se demuestran con `decide` (kernel, sin axioma del evaluador).

## Refinement R3 (conformance por ejecución) y el borde hashlib/json.dumps/SQLite

La prueba formal de que el **Python** refina la spec (verificar `hashlib.sha256` — FFI de OpenSSL,
`json.dumps` — extensión C de CPython, y la semántica transaccional/WAL de SQLite) está fuera de
alcance: son dependencias C externas, no código Lean. El puente honesto es **conformance por
ejecución** + **trazabilidad**, y el borde se modela así:

- **`hashFn` (sha256 + canon json.dumps)** → un único `opaque` + un único `axiom`
  (`hashFn_injective`). La serialización canónica `canon` está plegada en `hashFn`; el axioma
  afirma su INYECTIVIDAD conjunta, una idealización MÁS fuerte que la resistencia a colisiones
  real de SHA-256.
- **SQLite (atomicidad)** → `consume` devuelve `Option` (o agrega el nonce, o rechaza: nada
  intermedio) y `derive`/`appendFact` son funciones totales. Eso modela `BEGIN IMMEDIATE …
  COMMIT/ROLLBACK` como un paso atómico; es una elección de modelado, no una verificación de
  SQLite.
- **Exclusión mutua CONCURRENTE (I5)** → el teorema Lean establece la **política** de un solo uso
  bajo una semántica de transición atómica; **NO** demuestra que dos consumos concurrentes no
  puedan ganar ambos. Eso lo garantiza **SQLite** (`UNIQUE` en el nonce + `BEGIN IMMEDIATE`) y se
  valida por ejecución (`test_ablation.py`, `test_refinement_lean.py`). El borde concurrente de
  SQLite queda fuera del alcance formal, igual que hashlib/json/OpenSSL.

`architecture/scripts/test_refinement_lean.py` ejecuta el código REAL (`sqlite_memory.py` +
`epoch.py`) y aserita, teorema por teorema, la misma propiedad que demuestra Lean (**10/10 PASS**):

| Teorema Lean | Código | Conformance / adversarial |
|---|---|---|
| `chainHead_append` | `_append_log` | `test_refinement_lean.py` |
| `tamper_breaks_validity` | `verify()` → `cadena_rota` | `test_refinement_lean.py` + `test_verify_integrity.py` |
| `verify_valid` | `verify()` | `test_refinement_lean.py` + `test_verify_integrity.py` |
| `I1_authority` | `write()` + `CHECK` | `test_refinement_lean.py` + `test_authority_invariant.py` |
| `I11_untrusted_never_canonical` | `write()` (`source ∈ TRUSTED_SOURCES`) | `test_authority_invariant.py` |
| `I1_single_authority_per_key` | `UNIQUE INDEX ux_auth` + `UPDATE authority=0` | `test_refinement_lean.py` |
| `I5_nonce_at_most_once` | `consume_nonce` (PK única) | `test_refinement_lean.py` + `test_ablation.py` |
| `I6_detects_missing_row` | `verify()` → `nonce_sin_registro` | `test_refinement_lean.py` |
| `I6_detects_orphan_row` | `verify()` → `nonce_huerfano` | `test_sqlite_memory.py` |
| `I8_epoch_binding` / `I8_no_epoch_invalid` | `epoch.increment_epoch` / `current_epoch` | `test_refinement_lean.py` + `test_epoch_binding.py` |

## Compilar

```sh
export PATH="$HOME/.elan/bin:$PATH"
lean HCMA.lean        # 0 errores, 0 warnings
python3 architecture/scripts/test_refinement_lean.py   # conformance R3 (10/10)
```

## Mathlib (opcional)

`lakefile.lean` + `lean-toolchain` pinnean Mathlib `v4.36.0`. Para construirlo (lento, ~30–60 min):

```sh
export PATH="$HOME/.elan/bin:$PATH"
lake update
lake build
```

**Nota honesta:** estos teoremas usan `omega`/`simp`/`induction`/`rfl`/`by_cases`/`decide` (core
Lean). Mathlib no es necesario; queda como dependencia para R3 (refinement formal) y estructuras
más ricas.
