# R2 — Invariantes de datos en Lean 4 (I1, I2, I3, I4, I11)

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

**Sin `sorry`/`admit`.** Único `axiom`: `hashFn_injective` (resistencia a colisiones de SHA-256),
que el sistema asume en producción. Único `opaque`: `hashFn` (la función de hash real).

## Compilar

```sh
export PATH="$HOME/.elan/bin:$PATH"
lean HCMA.lean        # 0 errores, 0 warnings
```

## Mathlib (opcional)

`lakefile.lean` + `lean-toolchain` pinnean Mathlib `v4.36.0`. Para construirlo (lento, ~30–60 min):

```sh
export PATH="$HOME/.elan/bin:$PATH"
lake update
lake build
```

**Nota honesta:** estos teoremas usan `omega`/`simp`/`induction`/`rfl`/`by_cases` (core Lean).
Mathlib no es necesario para I1/I2/I3/I4/I11; queda como dependencia para R3 (refinement) y
estructuras más ricas.
