# R2 — Invariantes de datos en Lean 4 (I1, I2, I3, I4, I11) + conformance R3

`HCMA.lean` demuestra, con Lean 4 **core** (sin Mathlib), los invariantes de
`docs/formal_spec.md`, modelando FIELMENTE `sqlite_memory.py` (no un esqueleto):

- `hashFn prev payload` abstrae `sha256(prev ++ "|" ++ canon(payload)).hexdigest()` (el
  `opaque` es la función de hash; la **inyectividad** es un `axiom` — hipótesis criptográfica de
  SHA-256, no demostrable en Lean).
- `Entry (seq, payload, hash)` + `validFrom`/`validChain` modelan `facts_log` y su verificación;
  `badSeq` es el espejo de `verify()`/`_verify_chain` (primer `seq` corrupto).
- `Fact` + `trustedSource` + `derive` modelan `TRUSTED_SOURCES = {calculator, calculadora,
  usuario, ingeniero, tabla}` y la derivación de `write()`.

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

**Sin `sorry`/`admit`.**

## Auditoría de axiomas (¿qué se "confirma" con Lean de verdad?)

`#print axioms` sobre cada teorema (Lean 4.36.0):

| Teorema(s) | Axiomas |
|---|---|
| `chainHead_append`, `head_eq_chainHead` | **ninguno** (cerrado) |
| `version_monotone`, `I1_single_authority_per_key` | `propext`, `Quot.sound` |
| `buildChain_valid`, `badSeqFrom_none_iff_valid`, `verify_valid`, `I1_authority`, `I11_agent_cannot_force` | `propext` |
| `tamper_changes_head`, `tamper_breaks_validity` | **`hashFn_injective`** (única asunción criptográfica) |

- `propext` (proof irrelevance) y `Quot.sound` (quotient soundness) son los axiomas **estándar del
  kernel de Lean 4**, universales y sonidos; NO son asunciones nuestras. Los usa `simp`/`omega`.
- `hashFn_injective` es la ÚNICA asunción de dominio: "a `prev` fijado, payloads distintos dan
  hashes distintos" = resistencia a colisiones de SHA-256. Solo la necesita el tamper-evidence
  (I3); **I1 y la corrección de `verify` no dependen de ningún axioma propio**.
- Conclusión: **I1 (autoridad), I3-append-only y la soundness/completeness de `verify` están
  demostrados sin asunciones criptográficas.** Solo "cambiar un payload cambia el hash" descansa
  (correctamente) en que SHA-256 no colisiona.

## Refinement R3 (conformance por ejecución)

La prueba formal de que el Python "refina" la spec (verificar `hashlib`/`json`/SQLite) está fuera
de alcance. El puente honesto es **conformance por ejecución** + **trazabilidad**:

`architecture/scripts/test_refinement_lean.py` ejecuta el código REAL (`sqlite_memory.py`) y
aserita, teorema por teorema, la misma propiedad que demuestra Lean:

| Teorema Lean | Código (`sqlite_memory.py`) | Conformance / adversarial |
|---|---|---|
| `chainHead_append` | `_append_log` (`h = sha256(prev ++ "|" ++ canon)`) | `test_refinement_lean.py` |
| `tamper_breaks_validity` | `verify()` → `cadena_rota` | `test_refinement_lean.py` + `test_verify_integrity.py` |
| `verify_valid` | `verify()` | `test_refinement_lean.py` + `test_verify_integrity.py` |
| `I1_authority` | `write()` + `CHECK (authority=0 OR (verified=1 AND stale=0))` | `test_refinement_lean.py` + `test_authority_invariant.py` |
| `I11_untrusted_never_canonical` | `write()` (`verified := declarado ∧ source ∈ TRUSTED_SOURCES`) | `test_authority_invariant.py` |
| `I1_single_authority_per_key` | `UNIQUE INDEX ux_auth` + `UPDATE facts SET authority=0 WHERE key=?` | `test_refinement_lean.py` + `test_authority_invariant.py` |

## Compilar

```sh
export PATH="$HOME/.elan/bin:$PATH"
lean HCMA.lean        # 0 errores, 0 warnings
python3 architecture/scripts/test_refinement_lean.py   # conformance R3
```

## Mathlib (opcional)

`lakefile.lean` + `lean-toolchain` pinnean Mathlib `v4.36.0`. Para construirlo (lento, ~30–60 min):

```sh
export PATH="$HOME/.elan/bin:$PATH"
lake update
lake build
```

**Nota honesta:** estos teoremas usan `omega`/`simp`/`induction`/`rfl`/`by_cases` (core Lean).
Mathlib no es necesario para I1/I2/I3/I4/I11; queda como dependencia para R3 (refinement formal)
y estructuras más ricas.
