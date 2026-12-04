/-!
# HCMA — R2: invariantes de datos (hash chain, versionado, preservación histórica)

Modela, en Lean 4 (core, sin Mathlib), los invariantes I1/I2/I3/I7 de `docs/formal_spec.md`:

- **I3 (hash chain)**: el head de la cadena es un *fold* determinista: cada eslabón depende del
  hash del eslabón anterior + su payload. La función de hash es un `opaque` (SHA-256 en el sistema
  real); solo se usa su **determinismo**, no su definición.
- **Append-only / preservación histórica**: al appendear un payload, el head nuevo se computa a
  partir del head VIEJO + el payload nuevo; el prefijo jamás se recomputa ni cambia.
- **I2 (versión monótona)**: la versión crece de forma estricta.
- **Tamper-evidence**: bajo la hipótesis criptográfica de que el hash es inyectivo (sin colisiones),
  un payload distinto produce un hash distinto.
- **I1 (autoridad)**: el agente PROPONE (reclama autoridad/verified), el monitor DECIDE (las
  deriva de la fuente); una fuente no confiable jamás es canónica (I11) y a lo sumo un
  `authority=1` por key.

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


-- ── I1: autoridad (el agente PROPONE, el monitor DECIDE) ─────────────────────────────
-- I1/I11 de docs/formal_spec.md. Espejo de TLA+ `MonitorCommit` + `AuthorityInvariant`:
-- el monitor DERIVA `authority`/`verified` de la FUENTE (canónica o no), ignora la
-- reclamación del agente y fuerza `stale=false`. Una fuente no confiable jamás es canónica.

structure Fact where
  key : String
  source : String
  verified : Bool
  authority : Bool
  stale : Bool

def trustedSource : String -> Bool
  | "usuario" => true
  | "ingeniero" => true
  | "calculadora" => true
  | "promocion:humano" => true
  | _ => false

def commit (f : Fact) : Fact :=
  { key := f.key, source := f.source,
    verified := trustedSource f.source,
    authority := trustedSource f.source,
    stale := false }

-- La reclamación del agente (verified/authority/stale) es IRRELEVANTE: cambiarla no altera el
-- hecho comprometido. Formaliza "el agente propone, el monitor decide".
theorem commit_ignores_agent_claims (f : Fact) (v a s : Bool) :
    commit { key := f.key, source := f.source, verified := v, authority := a, stale := s }
      = commit f := by
  rfl

-- I1: authority=1 ⟹ verified=1 ∧ stale=0.
theorem I1_authority_implies_verified_and_fresh (f : Fact) :
    (commit f).authority = true -> (commit f).verified = true ∧ (commit f).stale = false := by
  intro h
  constructor
  · unfold commit at h ⊢
    exact h
  · rfl

-- I11: una fuente NO confiable jamás alcanza authority=1.
theorem I11_untrusted_never_canonical (f : Fact) (hu : trustedSource f.source = false) :
    (commit f).authority = false := by
  simp [commit, hu]

-- I1 (unicidad): a lo sumo UN authority=1 por key. Al comprometer, el monitor invalida
-- (stale=true, authority=false) cualquier autoridad previa de la MISMA key y appendea el nuevo.
def setStaleFor (key : String) (g : Fact) : Fact :=
  if g.key = key then
    if g.authority = true then { g with authority := false, stale := true } else g
  else g

def commitFact (store : List Fact) (f : Fact) : List Fact :=
  store.map (setStaleFor f.key) ++ [commit f]

def countAuth (key : String) : List Fact -> Nat
  | [] => 0
  | g :: gs => (if g.key = key then (if g.authority = true then 1 else 0) else 0) + countAuth key gs

theorem countAuth_append (key : String) (xs ys : List Fact) :
    countAuth key (xs ++ ys) = countAuth key xs + countAuth key ys := by
  induction xs with
  | nil => simp [countAuth]
  | cons x xs ih => simp [countAuth, ih, Nat.add_assoc]

theorem countAuth_map_setStaleFor (key : String) (store : List Fact) :
    countAuth key (store.map (setStaleFor key)) = 0 := by
  induction store with
  | nil => rfl
  | cons g gs ih =>
      simp only [List.map_cons, countAuth]
      by_cases hk : g.key = key
      · by_cases ha : g.authority = true
        · simp [setStaleFor, hk, ha, ih]
        · simp [setStaleFor, hk, ha, ih]
      · simp [setStaleFor, hk, ih]

theorem I1_single_authority_per_key (store : List Fact) (f : Fact) :
    countAuth f.key (commitFact store f) ≤ 1 := by
  unfold commitFact
  rw [countAuth_append]
  rw [countAuth_map_setStaleFor f.key store]
  simp [countAuth, commit]
  by_cases h : trustedSource f.source = true <;> simp [h]
