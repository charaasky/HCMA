# R2 — Invariantes de datos en Lean 4

`HCMA.lean` prueba, con Lean 4 **core** (sin Mathlib), los invariantes de `docs/formal_spec.md`:

| Teorema | Invariante | Qué dice |
|---|---|---|
| `chainHash_append` | I3 + append-only | appendear un payload produce el head desde el head VIEJO + payload; el prefijo no se recomputa |
| `version_monotone` | I2 | la versión crece de forma estricta |
| `chain_length_grows` | preservación histórica | appendear solo agrega un eslabón |
| `tamper_evidence` | tamper-evidence | bajo hash inyectivo (axioma criptográfico), mensajes distintos → hashes distintos |

## Compilar

```sh
export PATH="$HOME/.elan/bin:$PATH"
lean HCMA.lean        # 0 errores
```

## Mathlib (opcional)

`lakefile.lean` + `lean-toolchain` pinnean Mathlib `v4.36.0`. Para construirlo (lento, ~30–60 min):

```sh
export PATH="$HOME/.elan/bin:$PATH"
lake update
lake build
```

**Nota honesta:** los teoremas de R2 usan `omega`/`simp`/`induction`/`rfl` (core Lean). Mathlib no es
necesario para estos invariantes; queda como dependencia para R3 (refinement) y estructuras más ricas.
La función de hash es un `opaque` (SHA-256 real), y la inyectividad (sin colisiones) es un `axiom`
que el sistema asume en producción — no es demostrable en Lean.
