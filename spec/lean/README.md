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
- `consume`/`containsNonce` modelan la transición ATÓMICA de consumo de nonce
  (`consume_nonce`/`consume_authorization_atomically`, PK única, fuera del estado versionable).
- `Authorization`/`authValid` modelan el binding de época (`current_authorization`, igualdad estricta).

## Teoremas

| Teorema | Invariante | Qué demuestra |
|---|---|---|
| `chainHead_append` | I3 + I4 | appendear `p` produce el head desde el head VIEJO + `p`; el prefijo no se recomputa |
| `tamper_changes_head` | I3 (tamper-evidence) | cambiar UN payload cambia el head (fingerprint de toda la historia) |
| `version_monotone` | I2 | la versión crece de forma estricta |
| `chain_length_grows` | I4 | appendear solo agrega un eslabón |
| `buildChain_valid` | I3 | una cadena construida recomputando el hash es válida |
| `badSeqFrom_none_iff_valid` | I3/I4 | `verify` no reporta nada ⟺ cadena válida |
| `verify_valid` | I3/I4 | `verify` de una cadena bien construida = `none` |
| `tamper_breaks_validity` | I3 (tamper-evidence) | cambiar el payload de un eslabón (sin recomputar su hash) rompe la validez: `verify` lo detecta |
| `head_eq_chainHead` | I3 | el head de una cadena válida es el fold del hash sobre sus payloads (puente `Entry` ↔ `chainHead`) |
| `derive_ignores_declared_authority` | I1 | el agente propone (`authority`/`stale`), el monitor decide: cambiarlos no altera el hecho |
| `I1_authority` | I1 | `authority=1 ⟹ verified=1 ∧ stale=0` |
| `I11_untrusted_never_canonical` | I11 | una fuente no confiable jamás alcanza `authority=1` |
| `I11_agent_cannot_force` | I11 (fuerte) | ni declarando `verified=true` el agente fuerza una fuente no confiable |
| `I1_single_authority_per_key` | I1 (unicidad) | a lo sumo un `authority=1` por key (el monitor invalida la autoridad previa de la misma key) |
| `I5_nonce_at_most_once` | I5 (anti-replay) | tras consumir un nonce, un segundo consume del MISMO nonce es rechazado (PK única) |
| `I5_consume_new` | I5 | un nonce nuevo se consume y queda registrado |
| `I6_detects_missing_row` | I6 (reconciliación) | borrar la fila del nonce (tamper para re-habilitar replay) se detecta (`nonce_sin_registro`) |
| `I6_consistent_event` | I6 | un evento de consumo consistente (fila presente) no genera falso positivo |
| `I8_valid_iff_epoch` | I8 (binding) | `authValid E auth = true ⟺ auth.epoch = E` (igualdad estricta) |
| `I8_no_epoch_invalid` | I8 | una autorización SIN época es inválida (producción, fail-closed) |
| `I8_epoch_binding` | I8 | incrementar la época (E→E+1) invalida TODA autorización previa |

**Sin `sorry`/`admit`.**

## Auditoría de axiomas (¿qué se "confirma" con Lean de verdad?)

`#print axioms` sobre cada teorema (Lean 4.36.0):

| Teorema(s) | Axiomas |
|---|---|
| `chainHead_append`, `head_eq_chainHead`, `I8_no_epoch_invalid` | **ninguno** |
| `verify_valid`, `badSeqFrom_none_iff_valid`, `I1_authority`, `I11_agent_cannot_force`, `I8_valid_iff_epoch` | `propext` |
| `version_monotone`, `I1_single_authority_per_key`, `I5_*`, `I6_*`, `I8_epoch_binding` | `propext`, `Classical.choice`, `Quot.sound` |
| `tamper_changes_head`, `tamper_breaks_validity` | **`hashFn_injective`** (única asunción criptográfica) |

- `propext`/`Classical.choice`/`Quot.sound` son los axiomas **estándar del kernel de Lean 4**,
  universales y sonidos; NO son asunciones nuestras. Los usa `simp`/`omega`/`decide`.
- `hashFn_injective` es la ÚNICA asunción de dominio: "a `prev` fijado, payloads distintos dan
  hashes distintos" = resistencia a colisiones de SHA-256 (+ inyectividad de `canon`). Solo la
  necesita el tamper-evidence de I3.
- Conclusión: **I1 (autoridad), I3-append-only, I5 (anti-replay), I6 (reconciliación), I8 (época)
  y la soundness/completeness de `verify` están demostrados SIN asunciones criptográficas.** Solo
  "cambiar un payload cambia el hash" descansa (correctamente) en que SHA-256 no colisiona.

## Refinement R3 (conformance por ejecución) y el borde hashlib/json.dumps/SQLite

La prueba formal de que el **Python** refina la spec (verificar `hashlib.sha256` — FFI de OpenSSL,
`json.dumps` — extensión C de CPython, y la semántica transaccional/WAL de SQLite) está fuera de
alcance: son dependencias C externas, no código Lean. El puente honesto es **conformance por
ejecución** + **trazabilidad**, y el borde se modela así:

- **`hashFn` (sha256 + canon json.dumps)** → un único `opaque` + un único `axiom`
  (`hashFn_injective`). La serialización canónica `canon` está plegada en `hashFn`; su
  inyectividad y la colisión-resistencia de SHA-256 se resumen en ESE único axioma (no se
  "prueba" SHA-256, se asume, como en producción).
- **SQLite (atomicidad)** → `consume` devuelve `Option` (o agrega el nonce, o rechaza: nada
  intermedio) y `derive`/`appendFact` son funciones totales. Eso modela `BEGIN IMMEDIATE …
  COMMIT/ROLLBACK` como un paso atómico; es una elección de modelado, no una verificación de
  SQLite.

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
| `I6_detects_missing_row` | `verify()` → `nonce_sin_registro` | `test_refinement_lean.py` + `test_sqlite_memory.py` |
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
