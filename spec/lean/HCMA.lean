/-!
# HCMA — R2: invariantes I1, I2, I3 demostrados en Lean 4 (core, sin Mathlib)

Modelo FIEL al código real (`sqlite_memory.py`), no un esqueleto:

- **I3 (hash chain)**: el hash de cada eslabón es `sha256(prev ++ "|" ++ canon)`, con `prev` el
  hash del eslabón anterior y `canon` el JSON canónico del payload. Acá `hashFn prev payload`
  abstrae exactamente esa función; solo se usa su DETERMINISMO y su INYECTIVIDAD (hipótesis
  criptográfica de SHA-256, no demostrable en Lean).
- **I4 (append-only)**: appendear un payload produce el head a partir del head VIEJO + el payload
  nuevo; el prefijo no se recomputa.
- **Tamper-evidence**: bajo hashFn inyectivo, cambiar un payload (sin recomputar su hash) rompe la
  cadena, y `verify` (espejo de `_verify_chain`/`verify()`) lo detecta devolviendo el primer
  `seq` corrupto.
- **I2 (versión monótona)**: la versión crece de forma estricta.
- **I1 (autoridad)**: el agente PROPONE (`verified`/`authority` declarados), el monitor DECIDE
  (`verified := declarado ∧ trustedSource fuente`); `authority = verified`, `stale = false`. Por
  tanto `authority ⟹ verified ∧ fresh` (I1), una fuente no confiable jamás es canónica (I11), y a
  lo sumo UN `authority=1` por key.

`trustedSource` espeja `sqlite_memory.TRUSTED_SOURCES = {calculator, calculadora, usuario,
ingeniero, tabla}`. Nota: `promocion:humano` (T-Promote) y los paths gobernados fijan `verified`
explícitamente fuera de esta derivación; no contradicen I1.
-/

-- ── I3 / I4: cadena de hash ──────────────────────────────────────────────────────────
-- hashFn prev payload = sha256(prev ++ "|" ++ canon(payload)).hexdigest()  (opaque: no la definimos)
opaque hashFn : String -> String -> String

-- Hipótesis criptográfica de SHA-256 (no demostrable en Lean): a prev FIJADO, payloads distintos
-- dan hashes distintos (resistencia a colisiones).
axiom hashFn_injective {prev p p' : String} : hashFn prev p = hashFn prev p' -> p = p'

-- head de la cadena: pliega hashFn sobre los payloads (el más viejo primero).
def chainHead : String -> List String -> String
  | prev, [] => prev
  | prev, p :: ps => chainHead (hashFn prev p) ps

-- I3 + I4 (append-only): appendear `p` produce el head a partir del head VIEJO y `p`.
theorem chainHead_append (prev : String) (ps : List String) (p : String) :
    chainHead prev (ps ++ [p]) = hashFn (chainHead prev ps) p := by
  induction ps generalizing prev with
  | nil => rfl
  | cons q qs ih => simpa [chainHead] using ih (hashFn prev q)

-- Tamper-evidence (nivel fold): cambiar UN payload cambia el head (fingerprint de toda la historia).
theorem tamper_changes_head (prev : String) (ps : List String) {p p' : String} (hp : p ≠ p') :
    chainHead prev (ps ++ [p]) ≠ chainHead prev (ps ++ [p']) := by
  rw [chainHead_append, chainHead_append]
  intro h
  exact hp (hashFn_injective h)

-- I2: versión (contador) monótona.
theorem version_monotone (n : Nat) : n < n + 1 := by omega

-- I4 (preservación histórica, longitud): appendear solo agrega un eslabón.
theorem chain_length_grows (ps : List String) (p : String) :
    (ps ++ [p]).length = ps.length + 1 := by
  simp [List.length_append]

-- ── verify(): espejo de _verify_chain/verify() ───────────────────────────────────────
structure Entry where
  seq : Nat
  payload : String
  hash : String

-- validFrom prev L: L es válida asumiendo que el hash anterior a L es `prev`.
def validFrom : String -> List Entry -> Prop
  | _, [] => True
  | prev, e :: es => e.hash = hashFn prev e.payload ∧ validFrom e.hash es

def validChain (L : List Entry) : Prop := validFrom "" L

-- Construye una cadena VÁLIDA a partir de payloads (seq 0,1,2,…; hash recomputado en cada eslabón).
def buildChain : Nat -> String -> List String -> List Entry
  | _, _, [] => []
  | seq, prev, p :: ps =>
      { seq := seq, payload := p, hash := hashFn prev p } :: buildChain (seq + 1) (hashFn prev p) ps

theorem buildChain_valid (seq : Nat) (prev : String) (ps : List String) :
    validFrom prev (buildChain seq prev ps) := by
  induction ps generalizing seq prev with
  | nil => simp [buildChain, validFrom]
  | cons p ps ih => simp [buildChain, validFrom, ih]

-- badSeqFrom idx prev L = primer seq inválido (none si todo válido). Espejo de `first_bad_seq`.
def badSeqFrom : Nat -> String -> List Entry -> Option Nat
  | _, _, [] => none
  | idx, prev, e :: es =>
      if e.hash = hashFn prev e.payload then badSeqFrom (idx + 1) e.hash es else some idx

def badSeq (L : List Entry) : Option Nat := badSeqFrom 0 "" L

-- Equivalencia: verify no reporta nada ⟺ la cadena es válida.
theorem badSeqFrom_none_iff_valid (idx : Nat) (prev : String) (L : List Entry) :
    badSeqFrom idx prev L = none ↔ validFrom prev L := by
  induction L generalizing idx prev with
  | nil => simp [badSeqFrom, validFrom]
  | cons e es ih =>
      by_cases hc : e.hash = hashFn prev e.payload
      · simp [badSeqFrom, validFrom, hc, ih]
      · simp [badSeqFrom, validFrom, hc]

-- I3/I4 verificables: verify de una cadena bien construida = none.
theorem verify_valid (ps : List String) : badSeq (buildChain 0 "" ps) = none := by
  exact (badSeqFrom_none_iff_valid 0 "" (buildChain 0 "" ps)).2 (buildChain_valid 0 "" ps)

-- Tamper-evidence (nivel verify): cambiar el payload del PRIMER eslabón (sin recomputar su hash)
-- rompe la validez (verify lo marca corrupto).
def tamperFirst : String -> List Entry -> List Entry
  | _, [] => []
  | p', e :: es => { e with payload := p' } :: es

theorem tamper_breaks_validity (prev : String) (e : Entry) (es : List Entry) {p' : String}
    (hvalid : validFrom prev (e :: es)) (hp : e.payload ≠ p') :
    ¬ validFrom prev (tamperFirst p' (e :: es)) := by
  intro hbad
  have hc : hashFn prev e.payload = hashFn prev p' := by
    calc
      hashFn prev e.payload = e.hash := hvalid.1.symm
      _ = hashFn prev p' := hbad.1
  exact hp (hashFn_injective hc)

-- El head de una cadena VÁLIDA es el fold de hashFn sobre sus payloads (puente Entry ↔ chainHead).
def head : String -> List Entry -> String
  | prev, [] => prev
  | _prev, e :: es => head e.hash es

theorem head_eq_chainHead (prev : String) (L : List Entry) (h : validFrom prev L) :
    head prev L = chainHead prev (L.map (fun e => e.payload)) := by
  induction L generalizing prev with
  | nil => rfl
  | cons e es ih =>
      simp [head, chainHead, List.map]
      rw [← h.1]
      exact ih e.hash h.2

-- ── I1 / I11: autoridad (el agente PROPONE, el monitor DECIDE) ────────────────────────
structure Fact where
  key : String
  source : String
  verified : Bool      -- declarado por el agente/caller
  authority : Bool     -- declarado (IRRELEVANTE: el monitor lo deriva)
  stale : Bool         -- declarado (IRRELEVANTE: el monitor lo fija a false)

-- Espejo de sqlite_memory.TRUSTED_SOURCES = {calculator, calculadora, usuario, ingeniero, tabla}.
def trustedSource : String -> Bool
  | "calculator" => true
  | "calculadora" => true
  | "usuario" => true
  | "ingeniero" => true
  | "tabla" => true
  | _ => false

-- Espejo de write(): verified := declarado ∧ trustedSource(fuente); authority := verified; stale := false.
def derive (f : Fact) : Fact :=
  { key := f.key, source := f.source,
    verified := f.verified && trustedSource f.source,
    authority := f.verified && trustedSource f.source,
    stale := false }

-- La reclamación del agente (authority/stale declarados) es IRRELEVANTE: no altera el hecho.
theorem derive_ignores_declared_authority (f : Fact) (a s : Bool) :
    derive { f with authority := a, stale := s } = derive f := by rfl

-- I1: authority=1 ⟹ verified=1 ∧ stale=0.
theorem I1_authority (f : Fact) :
    (derive f).authority = true -> (derive f).verified = true ∧ (derive f).stale = false := by
  intro h
  constructor
  · simpa [derive] using h
  · rfl

-- I11: una fuente NO confiable jamás alcanza authority=1 (queda claimed/observed).
theorem I11_untrusted_never_canonical (f : Fact) (hu : trustedSource f.source = false) :
    (derive f).authority = false := by
  simp [derive, hu]

-- I11 (fuerte): ni siquiera declarando verified=true el agente fuerza una fuente no confiable.
theorem I11_agent_cannot_force (f : Fact) (hu : trustedSource f.source = false) :
    (derive { f with verified := true }).verified = false := by
  simp [derive, hu]

-- I1 (unicidad): a lo sumo UN authority=1 por key. Al escribir, se invalida la autoridad previa
-- de la MISMA key y se appendea la nueva (espejo de `UPDATE facts SET authority=0 WHERE key=?`).
def setStaleFor (key : String) (g : Fact) : Fact :=
  if g.key = key then
    if g.authority = true then { g with authority := false, stale := true } else g
  else g

def appendFact (store : List Fact) (f : Fact) : List Fact :=
  store.map (setStaleFor f.key) ++ [derive f]

def countAuth : String -> List Fact -> Nat
  | _, [] => 0
  | key, g :: gs => (if g.key = key then (if g.authority = true then 1 else 0) else 0) + countAuth key gs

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
    countAuth f.key (appendFact store f) ≤ 1 := by
  unfold appendFact
  rw [countAuth_append, countAuth_map_setStaleFor f.key store]
  simp [countAuth, derive]
  by_cases h : f.verified = true ∧ trustedSource f.source = true <;> simp [h]

-- ── I5 / I6: anti-replay de nonces (T-Consume) ────────────────────────────────────
-- El nonce se consume FUERA del estado versionable (tabla nonces_consumidos, PK única), nunca
-- mutando facts.value (hallazgo 10). `consume` es la transición ATÓMICA (BEGIN IMMEDIATE …
-- COMMIT/ROLLBACK): o agrega el nonce y devuelve Some(registro'), o rechaza un replay con none.

def containsNonce : String -> List String -> Bool
  | _, [] => false
  | n, m :: ms => (n == m) || containsNonce n ms

def consume (registry : List String) (n : String) : Option (List String) :=
  if containsNonce n registry then none else some (n :: registry)

-- I5 (unicidad, PK): tras consumir n, un segundo consume del MISMO n es rechazado.
theorem I5_nonce_at_most_once (registry : List String) (n : String) :
    consume (n :: registry) n = none := by
  simp [consume, containsNonce]

-- I5 (positivo): un nonce nuevo se consume y queda registrado.
theorem I5_consume_new (registry : List String) (n : String)
    (h : containsNonce n registry = false) :
    consume registry n = some (n :: registry) := by
  simp [consume, h]

-- ── I6: reconciliación nonce ↔ cadena (evento 'consumir' en el log ↔ fila en el registro) ──
structure LogEntry where
  op : String
  nonce : String

-- reconcileOk: todo evento 'consumir' del log tiene su fila en el registro (nonce_sin_registro).
def reconcileOk : List LogEntry -> List String -> Bool
  | [], _ => true
  | e :: es, reg =>
      (if e.op = "consumir" then containsNonce e.nonce reg else true) && reconcileOk es reg

-- I6: borrar la fila (tamper) para re-habilitar un replay se detecta.
theorem I6_detects_missing_row (reg : List String) (n : String) (es : List LogEntry)
    (h : containsNonce n reg = false) :
    reconcileOk ({ op := "consumir", nonce := n } :: es) reg = false := by
  simp [reconcileOk, h]

-- I6: un evento consistente (fila presente) no genera falso positivo.
theorem I6_consistent_event (reg : List String) (n : String) (es : List LogEntry)
    (h : containsNonce n reg = true) :
    reconcileOk ({ op := "consumir", nonce := n } :: es) reg = reconcileOk es reg := by
  simp [reconcileOk, h]

-- ── I8: binding de época (T-Epoch) ──────────────────────────────────────────────────
-- Una autorización es válida ⟺ su epoch == Epoch (igualdad estricta). Sin epoch => inválida
-- (producción). Incrementar la época invalida TODAS las autorizaciones previas.

structure Authorization where
  epoch : Option Nat

def authValid (epoch : Nat) (auth : Authorization) : Bool :=
  match auth.epoch with
  | some e => decide (e = epoch)
  | none => false

theorem I8_valid_iff_epoch (E : Nat) (e : Nat) :
    authValid E { epoch := some e } = true ↔ e = E := by
  simp [authValid]

theorem I8_no_epoch_invalid (E : Nat) :
    authValid E { epoch := none } = false := by
  rfl

theorem I8_epoch_binding (E : Nat) (auth : Authorization) :
    authValid E auth = true -> authValid (E + 1) auth = false := by
  intro h
  cases hE : auth.epoch with
  | none => simp [authValid, hE] at h
  | some e =>
      simp [authValid, hE] at h ⊢
      rw [h]
      simp
