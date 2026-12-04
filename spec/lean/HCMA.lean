/-!
# HCMA — R2: invariantes de datos (hash chain, versionado, preservación histórica)

Modela, en Lean 4 (core, sin Mathlib), los invariantes I2/I3/I7 de `docs/formal_spec.md`:

- **I3 (hash chain)**: el head de la cadena es un *fold* determinista: cada eslabón depende del
  hash del eslabón anterior + su payload. La función de hash es un `opaque` (SHA-256 en el sistema
  real); solo se usa su **determinismo**, no su definición.
- **Append-only / preservación histórica**: al appendear un payload, el head nuevo se computa a
  partir del head VIEJO + el payload nuevo; el prefijo jamás se recomputa ni cambia.
- **I2 (versión monótona)**: la versión crece de forma estricta.
- **Tamper-evidence**: bajo la hipótesis criptográfica de que el hash es inyectivo (sin colisiones),
  un payload distinto produce un hash distinto.

Nota: `import Mathlib` se puede añadir cuando Mathlib esté construido; estas pruebas solo usan
`omega`/`simp`/`induction`/`rfl` (core Lean).
-/

-- Función de hash abstracta (SHA-256 en producción). Asumimos que es total y determinista.
opaque hashFn : String -> String

-- head de la cadena: pliega hashFn sobre los payloads (el más viejo primero).
def chainHash : String -> List String -> String
  | prev, [] => prev
  | prev, p :: ps => chainHash (hashFn (prev ++ "|" ++ p)) ps

/-- I3 + append-only: appendear un payload `p` produce el head a partir del head VIEJO y `p`.
    El prefijo (historia) no se recomputa ni cambia. -/
theorem chainHash_append (prev : String) (ps : List String) (p : String) :
    chainHash prev (ps ++ [p]) = hashFn ((chainHash prev ps) ++ "|" ++ p) := by
  induction ps generalizing prev with
  | nil => rfl
  | cons q qs ih =>
      simp [chainHash]
      exact ih (hashFn (prev ++ "|" ++ q))

/-- I2: la versión (contador) crece de forma estricta. -/
theorem version_monotone (n : Nat) : n < n + 1 := by
  omega

/-- Preservación histórica (longitud): appendear solo agrega un eslabón. -/
theorem chain_length_grows (ps : List String) (p : String) :
    (ps ++ [p]).length = ps.length + 1 := by
  simp

-- Hipótesis criptográfica (asumida en producción; no demostrable en Lean): SHA-256 es inyectivo
-- en el espacio de mensajes (sin colisiones).
axiom hashFn_injective {a b : String} : hashFn a = hashFn b -> a = b

/-- Tamper-evidence: mensajes distintos producen hashes distintos (bajo hashFn inyectivo). -/
theorem tamper_evidence {a b : String} (h : a ≠ b) : hashFn a ≠ hashFn b := by
  intro heq
  exact h (hashFn_injective heq)
