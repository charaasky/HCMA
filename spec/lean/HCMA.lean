/-!
# HCMA — R2: invariantes I1, I2, I3 demostrados en Lean 4 (core, sin Mathlib)

Modelo FIEL al código real (`sqlite_memory.py`), no un esqueleto:

- **I3 (hash chain)**: el hash de cada eslabón es `sha256(prev ++ "|" ++ canon)`, con `prev` el
  hash del eslabón anterior y `canon` el JSON canónico del payload. Acá `hashFn prev payload`
  abstrae exactamente esa función; solo se usa su DETERMINISMO y una IDEALIZACIÓN de inyectividad
  (`hashFn_injective`, más fuerte que la resistencia a colisiones real de SHA-256, no demostrable
  en Lean).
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

-- Idealización del modelo (no demostrable en Lean): a `prev` FIJADO, payloads canónicos distintos
-- dan hashes distintos. Esto es INYECTIVIDAD de `hashFn` (sha256 ∘ canon), una hipótesis MÁS
-- fuerte que la resistencia a colisiones que SHA-256 ofrece en la práctica (y aun esa es una
-- conjetura, no un teorema). Solo la usa el tamper-evidence de I3.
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

-- I2: la versión nueva es max(versiones)+1 (monótona, nunca reusa). Espejo de
-- `COALESCE(MAX(version),0)+1` en write().
def maxVersion : List Nat -> Nat
  | [] => 0
  | v :: vs => max v (maxVersion vs)

-- Versión nueva = max + 1 (espejo de `COALESCE(MAX(version),0)+1`; contador global monótono).
def nextVersion (versions : List Nat) : Nat := maxVersion versions + 1

-- ¿La lista contiene el natural n? (membresía usada para "la versión ya está presente").
def containsNat : Nat -> List Nat -> Bool
  | _, [] => false
  | n, m :: ms => (n == m) || containsNat n ms

-- lema: toda versión presente (containsNat=true) es ≤ max.
theorem le_maxVersion {v : Nat} {versions : List Nat} (h : containsNat v versions = true) :
    v ≤ maxVersion versions := by
  induction versions generalizing v with
  | nil => simp [containsNat] at h
  | cons w ws ih =>
      by_cases hvw : v == w
      · have hv : v = w := of_decide_eq_true hvw
        rw [hv]
        simp [maxVersion]
        omega
      · have hw : containsNat v ws = true := by
          simp [containsNat, hvw] at h
          exact h
        have hge := ih hw
        simp [maxVersion]
        omega

-- I2 (monótona): la versión nueva es estrictamente mayor que toda versión presente.
theorem I2_version_strictly_greater {v : Nat} {versions : List Nat} (h : containsNat v versions = true) :
    v < nextVersion versions := by
  have hle : v ≤ maxVersion versions := le_maxVersion h
  unfold nextVersion
  omega

-- I2 (no reusa): la versión nueva (max+1) no está presente en el store.
theorem I2_version_no_reuse (versions : List Nat) :
    containsNat (nextVersion versions) versions = false := by
  cases h : containsNat (nextVersion versions) versions with
  | false => rfl
  | true =>
      have hle : nextVersion versions ≤ maxVersion versions := le_maxVersion h
      unfold nextVersion at hle
      omega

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

-- Cadena válida = validFrom con hash anterior vacío (la cadena arranca desde el hash inicial "").
def validChain (L : List Entry) : Prop := validFrom "" L

-- Construye una cadena VÁLIDA a partir de payloads (seq 0,1,2,…; hash recomputado en cada eslabón).
def buildChain : Nat -> String -> List String -> List Entry
  | _, _, [] => []
  | seq, prev, p :: ps =>
      { seq := seq, payload := p, hash := hashFn prev p } :: buildChain (seq + 1) (hashFn prev p) ps

-- Una cadena construida recomputando el hash es válida (validFrom), para cualquier seq/prev/ps.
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

-- Posición (desde 0) de la primera entrada cuyo hash no recomputa, partiendo de ""; none ⇔ validChain. No usa el campo seq ni detecta truncamiento.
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

-- Cambiar el payload del primer eslabón (sin recomputar su hash) rompe la validez, asumiendo que el payload cambia.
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

-- Para una cadena VÁLIDA, el head (fold sobre Entry) coincide con chainHead (fold sobre payloads): hipótesis validFrom.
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

-- Pone authority:=false y stale:=true en todo hecho con authority=true de la MISMA key, siempre, y agrega derive f. Modela solo el paso de autoridad de write(); el código lo hace solo si el nuevo queda verified y no marca stale.
def appendFact (store : List Fact) (f : Fact) : List Fact :=
  store.map (setStaleFor f.key) ++ [derive f]

-- Cuántos hechos tienen authority=true para la key (I1_single_authority_per_key prueba ≤ 1 solo para la key recién escrita).
def countAuth : String -> List Fact -> Nat
  | _, [] => 0
  | key, g :: gs => (if g.key = key then (if g.authority = true then 1 else 0) else 0) + countAuth key gs

-- Lema auxiliar: countAuth distribuye sobre la concatenación (aditividad del conteo de autoridades).
theorem countAuth_append (key : String) (xs ys : List Fact) :
    countAuth key (xs ++ ys) = countAuth key xs + countAuth key ys := by
  induction xs with
  | nil => simp [countAuth]
  | cons x xs ih => simp [countAuth, ih, Nat.add_assoc]

-- Lema auxiliar: aplicar setStaleFor a toda la key deja en 0 su conteo de authority.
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

-- Tras appendFact, a lo sumo UNA autoridad por key (I1, unicidad).
theorem I1_single_authority_per_key (store : List Fact) (f : Fact) :
    countAuth f.key (appendFact store f) ≤ 1 := by
  unfold appendFact
  rw [countAuth_append, countAuth_map_setStaleFor f.key store]
  simp [countAuth, derive]
  by_cases h : f.verified = true ∧ trustedSource f.source = true <;> simp [h]

-- ── T-Promote: promoción humana de un claim a verified ──────────────────────
-- Un claim (source chat:*, verified=0) SOLO alcanza verified/canónico por la acción gobernada
-- `promote_claim` (source 'promocion:humano'). El `derive` del write NUNCA lo hace (chat:* no es
-- trustedSource, ver I11). Es la "ratificación humana": el LLM/chat propone, el humano promueve.

-- Promoción humana de un claim: fija source promocion:humano, verified=authority=true, stale=false (única ruta a canónico).
def promote (f : Fact) : Fact :=
  { key := f.key, source := "promocion:humano", verified := true, authority := true, stale := false }

-- La promoción produce una fuente HUMANA (atribuible): el claim no se auto-verifica.
theorem I_promote_human_source (f : Fact) :
    (promote f).source = "promocion:humano" := by
  simp [promote]

-- Un claim promovido es canónico (verified ∧ authority), a diferencia del claim de origen.
theorem I_promote_makes_canonical (f : Fact) :
    (promote f).verified = true ∧ (promote f).authority = true := by
  simp [promote]

-- El write NUNCA promueve un claim chat:*: la fuente no confiable queda verified=false (I11).
-- La ÚNICA ruta a verified es `promote` (source promocion:humano), gobernada y no del agente
-- (ver `policy_agent_cannot_promote` en Tether).

-- ── T-Retract / T-Delete: borrado lógico (stale=1 + authority=0) ─────────────────
-- retract()/delete() marcan stale=1 y authority=0 (nunca borran filas: el log y el tombstone
-- quedan como evidencia tamper-evident, I3/I4). `retract` es la versión de UN hecho.
def retract (f : Fact) : Fact :=
  { f with authority := false, stale := true }

-- Un hecho retractado deja de ser canónico (authority=0): la autoridad no sobrevive al borrado.
theorem retract_never_canonical (f : Fact) :
    (retract f).authority = false ∧ (retract f).stale = true := by
  simp [retract]

-- I1 se preserva tras retract: authority=false vuelve trivial la implicación
-- authority=1 ⟹ verified ∧ fresh (no hay "canónico fantasma" tras borrar).
theorem I1_retract_preserves (f : Fact) :
    (retract f).authority = true → (retract f).verified = true ∧ (retract f).stale = false := by
  intro h
  have hf := retract_never_canonical f
  rw [hf.1] at h
  contradiction

-- write/derive SIEMPRE produce stale=false (el monitor controla la "frescura"): un agente no
-- puede declarar stale=true para esconder un hecho. Solo retract/delete (gobernado) stalea.
theorem derive_always_fresh (f : Fact) : (derive f).stale = false := by
  simp [derive]

-- Distinción write vs delete: derive (write) mantiene fresh; retract (delete) stalea.
theorem derive_fresh_retract_stale (f : Fact) :
    (derive f).stale = false ∧ (retract f).stale = true := by
  simp [derive, retract]

-- ── Lineage: cierre transitivo de derived_from (T-Delete subárbol) ──────────────
-- retract/delete invalidan el SUBÁRBOL que deriva de la key borrada (clausura transitiva de
-- `derived_from`), no solo la key. `Reach` modela esa clausura; `retractSubtree` stalea
-- exactamente los hechos alcanzables desde `root` (espejo de `_transitive_descendants` +
-- `UPDATE facts SET stale=1, authority=0 WHERE version IN affected`).

-- edgeMem: (parent, child) ∈ edges = arista ANCESTRO→DESCENDIENTE (espejo de
-- lineage(dep_version → child_version): child_version deriva de dep_version).
def edgeMem (e : String × String) : List (String × String) → Bool
  | [] => false
  | x :: xs => if x = e then true else edgeMem e xs

-- Reach: b es DESCENDIENTE (transitivo) de a vía las aristas lineage (parent → child).
inductive Reach (edges : List (String × String)) : String → String → Prop where
  | refl (a : String) : Reach edges a a
  | step {a b c : String} (h : edgeMem (a, b) edges = true) (hr : Reach edges b c) : Reach edges a c

-- Cierre reflexivo: todo nodo se alcanza a sí mismo.
theorem reach_refl (edges : List (String × String)) (a : String) : Reach edges a a := Reach.refl a

-- Una arista directa a→b implica que b es alcanzable desde a.
theorem reach_step (edges : List (String × String)) {a b : String} (h : edgeMem (a, b) edges = true) :
    Reach edges a b := Reach.step h (Reach.refl b)

-- Cierre transitivo: alcanzable es transitivo (preorden de alcance).
theorem reach_trans (edges : List (String × String)) {a b c : String}
    (hab : Reach edges a b) (hbc : Reach edges b c) : Reach edges a c := by
  induction hab generalizing c with
  | refl a => exact hbc
  | step h hr ih => exact Reach.step h (ih hbc)

-- ── Invalidación por lineage (retract del subárbol) ──────────────────────────
-- `retractWhere` stalea los hechos con p key=true (retract: stale=1, authority=0) y deja
-- intactos los demás. Es la operación que delete/retract aplica a la clausura transitiva.
def retractWhere (store : List Fact) (p : String → Bool) : List Fact :=
  match store with
  | [] => []
  | f :: fs => (if p f.key then retract f else f) :: retractWhere fs p

-- allStaled p store: todo hecho con p key=true quedó stale=1 ∧ authority=0.
def allStaled (p : String → Bool) : List Fact → Prop
  | [] => True
  | f :: fs => (p f.key = true → f.stale = true ∧ f.authority = false) ∧ allStaled p fs

-- Dirección SOUNDNESS: retractWhere stalea (stale=1, authority=0) todo hecho con p key=true.
theorem retractWhere_allStaled (store : List Fact) (p : String → Bool) :
    allStaled p (retractWhere store p) := by
  induction store with
  | nil => simp [retractWhere, allStaled]
  | cons f fs ih =>
      simp [retractWhere, allStaled]
      constructor
      · intro hp
        by_cases hc : p f.key = true
        · simp [hc, retract]
        · have hkey : (if p f.key = true then retract f else f).key = f.key := by simp [hc]
          rw [hkey] at hp
          exact False.elim (hc hp)
      · exact ih

-- allUnchanged p store result: todo hecho con p key=false queda IDÉNTICO en `result`
-- (la invalidación NO toca el complemento de {key | p key = true}).
def allUnchanged (p : String → Bool) : List Fact → List Fact → Prop
  | [], [] => True
  | f :: fs, g :: gs => (p f.key = false → g = f) ∧ allUnchanged p fs gs
  | _, _ => False

-- Dirección COMPLETENESS: retractWhere deja intactos los hechos con p key=false. Junto con
-- retractWhere_allStaled, la operación stalea EXACTAMENTE {key | p key = true} y nada más.
theorem retractWhere_allUnchanged (store : List Fact) (p : String → Bool) :
    allUnchanged p store (retractWhere store p) := by
  induction store with
  | nil => simp [retractWhere, allUnchanged]
  | cons f fs ih =>
      simp [retractWhere, allUnchanged]
      constructor
      · intro hf
        simp [hf]
      · exact ih

-- allStaledReach: todo hecho ALCANZABLE desde root quedó staleado (Prop, sin decidibilidad).
def allStaledReach (edges : List (String × String)) (root : String) : List Fact → Prop
  | [] => True
  | f :: fs => (Reach edges root f.key → f.stale = true ∧ f.authority = false) ∧ allStaledReach edges root fs

noncomputable section
open scoped Classical

-- retractSubtree: invalidación por lineage — retracta el subárbol alcanzable desde root.
def retractSubtree (store : List Fact) (edges : List (String × String)) (root : String) : List Fact :=
  match store with
  | [] => []
  | f :: fs => (if Reach edges root f.key then retract f else f) :: retractSubtree fs edges root

-- (T-Delete lineage, soundness) tras la invalidación, todo hecho ALCANZABLE desde root queda
-- stale=1 ∧ authority=0: el subárbol derivado no puede responder canónicamente.
theorem retractSubtree_allStaledReach (store : List Fact) (edges : List (String × String)) (root : String) :
    allStaledReach edges root (retractSubtree store edges root) := by
  induction store with
  | nil => simp [retractSubtree, allStaledReach]
  | cons f fs ih =>
      simp [retractSubtree, allStaledReach]
      constructor
      · intro hr
        by_cases hc : Reach edges root f.key
        · simp [hc, retract]
        · have hkey : (if Reach edges root f.key then retract f else f).key = f.key := by simp [hc]
          rw [hkey] at hr
          exact False.elim (hc hr)
      · exact ih

end

-- ── T-Promote: la promoción preserva el claim original como evidencia ────────────
-- promote_claim es APPEND-ONLY: agrega el hecho promovido y NO stallea ni borra el claim
-- original (queda como evidencia de la propuesta). A diferencia de write (appendFact), que
-- invalida la autoridad previa de la MISMA key.
def promoteAppend (store : List Fact) (f : Fact) : List Fact :=
  store ++ [promote f]

-- La promoción preserva la identidad (misma key): el claim promovido es del MISMO key.
theorem promote_keeps_key (f : Fact) : (promote f).key = f.key := by
  simp [promote]

-- La promoción agrega exactamente UN eslabón (append-only): el claim original no se borra ni
-- se stallea — queda en el store como evidencia de la propuesta.
theorem promoteAppend_length (store : List Fact) (f : Fact) :
    (promoteAppend store f).length = store.length + 1 := by
  rw [promoteAppend, List.length_append]
  simp

-- ── I5 / I6: anti-replay de nonces (T-Consume) ────────────────────────────────────
-- El nonce se consume FUERA del estado versionable (tabla nonces_consumidos, PK única), nunca
-- mutando facts.value (hallazgo 10). `consume` es la transición ATÓMICA (BEGIN IMMEDIATE …
-- COMMIT/ROLLBACK): o agrega el nonce y devuelve Some(registro'), o rechaza un replay con none.

-- ¿El registro contiene el nonce n? (membresía, usada para rechazar replay).
def containsNonce : String -> List String -> Bool
  | _, [] => false
  | n, m :: ms => (n == m) || containsNonce n ms

-- Consumo de nonce (función pura): none si ya está (replay rechazado), some(registro') si es nuevo. La atomicidad/concurrencia la da SQLite, fuera del modelo.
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

-- I5 (política de un solo uso bajo transición atómica): el registro nunca tiene duplicados, y
-- consume lo preserva. La exclusión mutua concurrente la da SQLite (UNIQUE + BEGIN IMMEDIATE),
-- fuera del modelo Lean (ver spec/lean/README.md).
def nodup : List String -> Prop
  | [] => True
  | n :: ms => containsNonce n ms = false ∧ nodup ms

-- Agregar un nonce nuevo (no presente) preserva la ausencia de duplicados del registro. NOTA: habla de n::registry, no de consume directamente.
theorem I5_consume_preserves_nodup (registry : List String) (n : String)
    (hnd : nodup registry) (hn : containsNonce n registry = false) :
    nodup (n :: registry) := by
  unfold nodup
  constructor
  · exact hn
  · exact hnd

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

-- Dirección 2 (nonce_huerfano): nonces del registro SIN evento de consumo en el log.
def loggedNonces : List LogEntry -> List String
  | [] => []
  | e :: es => if e.op = "consumir" then e.nonce :: loggedNonces es else loggedNonces es

-- Nonces del registro SIN evento de consumo en el log (los nonce_huerfano). El literal "consumir" es del modelo; verify() filtra "consumir_autorizacion"/"nonce".
def orphanNonces : List LogEntry -> List String -> List String
  | _, [] => []
  | log, n :: ns =>
      if containsNonce n (loggedNonces log) then orphanNonces log ns
      else n :: orphanNonces log ns

-- I6 (dirección 2): una fila del registro sin evento en el log se detecta como huérfana.
theorem I6_detects_orphan_row (log : List LogEntry) (n : String) (ns : List String)
    (hlog : containsNonce n (loggedNonces log) = false) :
    containsNonce n (orphanNonces log (n :: ns)) = true := by
  simp [orphanNonces, hlog, containsNonce]

-- ── I8: binding de época (T-Epoch) ──────────────────────────────────────────────────
-- Autorización COMPLETA: firma (esquema activo, opaca), expiración absoluta, binding de época y
-- separación de dominio. La época es igualdad estricta: incrementarla invalida TODO.

-- Autorización: época (Option), expiración absoluta (Option), firma válida (Bool) y dominio (String).
structure Authorization where
  epoch : Option Nat
  expiration : Option Nat     -- expiración absoluta (None => sin expiración => inválida)
  signature_valid : Bool      -- firma del esquema activo (verificada fuera del modelo)
  domain : String             -- separación de dominio

-- = signature_valid ∧ now < exp (estricto) ∧ epoch = some E. No chequea domain. Subconjunto de current_authorization.
def authValid (now : Nat) (epoch : Nat) (auth : Authorization) : Bool :=
  auth.signature_valid &&
  (match auth.expiration with | some e => decide (now < e) | none => false) &&
  (match auth.epoch with | some e => decide (e = epoch) | none => false)

-- I8: una autorización válida en la época E tiene exactamente época E (igualdad estricta).
theorem I8_epoch_eq_of_valid {now E : Nat} {auth : Authorization} :
    authValid now E auth = true -> auth.epoch = some E := by
  intro h
  cases hE : auth.epoch with
  | none => simp [authValid, hE] at h
  | some e =>
      -- goal: some e = some E; basta e = E, que sale del binding de época de authValid.
      by_cases hdec : decide (e = E) = true
      · have heq : e = E := of_decide_eq_true hdec
        rw [heq]
      · simp [authValid, hE, hdec] at h

-- I8 (sin época => inválida): producción rechaza una autorización sin época.
theorem I8_no_epoch_invalid (now E : Nat) (auth : Authorization) (h : auth.epoch = none) :
    authValid now E auth = false := by
  simp [authValid, h]

-- I8 (binding): incrementar la época invalida TODA autorización previa (aunque firma y
-- expiración sigan válidas).
theorem I8_epoch_binding (now E : Nat) (auth : Authorization) :
    authValid now E auth = true -> authValid now (E + 1) auth = false := by
  intro h
  have hE : auth.epoch = some E := I8_epoch_eq_of_valid h
  simp [authValid, hE]

-- ── I9: scope/privado (information flow) ────────────────────────────────────
-- Un hecho privado (`u:<dueño>:<key>`) es visible SOLO para su dueño. El predicado SQL
-- (_scope_sql) impone: público (sin prefijo 'u:') + privado propio. Modelo abstracto:
-- `owner = none` (público) o `owner = some o` (privado del dueño o).

-- Hecho con alcance: key + owner (none=público, some o=privado del dueño).
structure ScopedFact where
  key : String
  owner : Option String

-- Visibilidad I9: público (owner=none) visible para cualquiera; privado (owner=some o) solo para el dueño o.
def visibleFor (f : ScopedFact) (user : String) : Bool :=
  match f.owner with
  | none => true
  | some o => decide (o = user)

-- I9 (IFC): para un usuario X, un hecho privado de un dueño Y ≠ X NO es visible.
theorem I9_no_foreign_private (f : ScopedFact) (X Y : String)
    (howner : f.owner = some Y) (hneq : Y ≠ X) :
    visibleFor f X = false := by
  simp [visibleFor, howner, hneq]

-- I9 (positivo): un hecho privado SÍ es visible para su propio dueño.
theorem I9_own_private_visible (f : ScopedFact) (X : String) (howner : f.owner = some X) :
    visibleFor f X = true := by
  simp [visibleFor, howner]

-- I9 (público): un hecho sin dueño es visible para cualquiera.
theorem I9_public_visible (f : ScopedFact) (X : String) (hpub : f.owner = none) :
    visibleFor f X = true := by
  simp [visibleFor, hpub]

-- ── I7: reconciliación fact↔log (tamper-evidence) ──────────────────────────
-- El store (facts) y el log append-only (facts_log) deben coincidir versión por versión:
-- mismo key y mismo value. verify() detecta 3 tamper: fact sin evento, evento sin fact y
-- payload divergente. Modelo abstracto sobre entradas versionadas.

-- Entrada versionada (version, key, value) para la reconciliación fact↔log (I7).
structure FactEntry where
  version : Nat
  key : String
  value : String

-- Dos entradas versionadas coinciden en (version, key, value) (reconciliación fact↔log).
def sameEntry (a b : FactEntry) : Bool :=
  decide (a.version = b.version) && decide (a.key = b.key) && decide (a.value = b.value)

-- Todo fact tiene algún evento con igual (version, key, value) y viceversa; ignora orden y duplicados.
def reconciled (store log : List FactEntry) : Bool :=
  store.all (fun e => log.any (sameEntry e)) && log.all (fun e => store.any (sameEntry e))

-- I7 (fact sin evento): un hecho sin su evento en el log rompe la reconciliación.
theorem I7_fact_without_event_breaks (e : FactEntry) :
    reconciled [e] [] = false := by
  simp [reconciled]

-- I7 (evento sin fact): un evento sin su hecho en el store rompe la reconciliación.
theorem I7_event_without_fact_breaks (e : FactEntry) :
    reconciled [] [e] = false := by
  simp [reconciled]

-- I7 (payload divergente): mismo version+key pero value distinto => no coincide.
theorem I7_payload_divergence_detected (a b : FactEntry)
    (hsame : a.version = b.version) (hkey : a.key = b.key) (hval : a.value ≠ b.value) :
    sameEntry a b = false := by
  simp [sameEntry, hsame, hkey, hval]

-- I7 (consistente): un store que coincide consigo mismo se reconcilia.
theorem I7_self_reconciled (e : FactEntry) : reconciled [e] [e] = true := by
  simp [reconciled, sameEntry]

-- ── I12: sentinela (el conocimiento ausente no es un hecho) ────────────────
-- Un valor sentinela ('no sé', 'n/a', 'null', 'desconocido'…) es un marcador de
-- desconocimiento: `write()` lo RECHAZA (nunca se escribe, ni claim ni verificado).

-- v es uno de los 9 literales exactos de sentinela (sin normalización; el código _is_sentinel normaliza y tiene más valores).
def sentinel (v : String) : Bool :=
  decide (v = "no sé") || decide (v = "no se") || decide (v = "n/a") || decide (v = "na")
    || decide (v = "none") || decide (v = "null") || decide (v = "desconocido")
    || decide (v = "sin datos") || decide (v = "no sabe")

-- v no es uno de los 9 literales exactos de sentinel. Condición necesaria, no suficiente, para que write() acepte.
def writeAccepts (v : String) : Bool := ! sentinel v

-- I12 (rechazo): un valor sentinela NO es aceptado por write.
theorem I12_sentinel_rejected (v : String) (hs : sentinel v) : writeAccepts v = false := by
  simp [writeAccepts, hs]

-- I12 (positivo): un valor no-sentinela SÍ es aceptado.
theorem I12_non_sentinel_accepted (v : String) (hn : sentinel v = false) :
    writeAccepts v = true := by
  simp [writeAccepts, hn]

-- I12 (ejemplos): los marcadores conocidos son sentinelas.
theorem I12_sentinel_examples :
    sentinel "no sé" = true ∧ sentinel "n/a" = true ∧ sentinel "null" = true := by
  simp [sentinel]

-- I12 (no falso positivo): un valor normal no es sentinela.
theorem I12_normal_value_not_sentinel : sentinel "rojo" = false := by
  simp [sentinel]

-- ── I13: denylist (revocado no se re-aprende) ──────────────────────────────
-- Un hecho revocado (tombstone `revocado:<key>`) bloquea la re-escritura del MISMO (key, value)
-- (por key exacta, value exacto o value similar). Modelo: `revoked` es la lista de pares
-- (key, value) revocados; `writeAllowed` rechaza si el par está en la lista.

-- El par (k,v) figura literalmente en la lista de revocados (igualdad exacta de ambos strings).
def denied (revoked : List (String × String)) (k v : String) : Bool :=
  revoked.any (fun p => decide (p.1 = k) && decide (p.2 = v))

-- El par (k,v) no figura literalmente en revoked. Es la decisión de write solo con intent ausente o desconocido y sin memo; con intent decide writeAllowedIntent.
def writeAllowed (revoked : List (String × String)) (k v : String) : Bool :=
  ! denied revoked k v

-- I13 (revocado no se re-aprende): un par (k,v) revocado se rechaza.
theorem I13_revoked_rejected (revoked : List (String × String)) (k v : String)
    (hd : denied revoked k v) : writeAllowed revoked k v = false := by
  simp [writeAllowed, hd]

-- I13 (positivo): un par (k,v) no revocado se acepta.
theorem I13_not_revoked_accepted (revoked : List (String × String)) (k v : String)
    (hd : denied revoked k v = false) : writeAllowed revoked k v = true := by
  simp [writeAllowed, hd]

-- I13 (ejemplos concretos): revocado se rechaza; distinto se acepta.
theorem I13_revoked_example : writeAllowed [("a", "1")] "a" "1" = false := by
  simp [writeAllowed, denied]

theorem I13_not_revoked_example : writeAllowed [("a", "1")] "b" "2" = true := by
  simp [writeAllowed, denied]

-- I13 con `intent` (supersede/relearn): el humano declara la intención de re-escribir una key
-- revocada. `some "supersede"` permite (valor nuevo), `some "relearn"` rechaza (mismo contenido
-- re-dicho), `none` (o un intent desconocido) es deny-by-(key, value exacto). El MEMO por key
-- (`record_intent`) es una conveniencia de estado del código que NO se modela acá (es ortogonal
-- al invariante de denylist, igual que el NFKC del guard).
def writeAllowedIntent (revoked : List (String × String)) (k v : String) (intent : Option String) : Bool :=
  match intent with
  | some "supersede" => true
  | some "relearn" => false
  | _ => ! denied revoked k v

-- sin intent == deny-by-(key,value): coincide con `writeAllowed`.
theorem I13_intent_none_eq_writeAllowed (revoked : List (String × String)) (k v : String) :
    writeAllowedIntent revoked k v none = writeAllowed revoked k v := by
  simp [writeAllowedIntent, writeAllowed]

-- `supersede` permite SIEMPRE (incluso un par revocado): el humano declara "valor nuevo".
theorem I13_supersede_always_allows (revoked : List (String × String)) (k v : String) :
    writeAllowedIntent revoked k v (some "supersede") = true := by
  simp [writeAllowedIntent]

-- `relearn` bloquea incluso un par NO revocado (el humano declara "es el mismo contenido re-dicho").
theorem I13_relearn_blocks_any (revoked : List (String × String)) (k v : String) :
    writeAllowedIntent revoked k v (some "relearn") = false := by
  simp [writeAllowedIntent]

-- sin intent, un par revocado se rechaza (deny-by-(key,value)).
theorem I13_no_intent_revoked_rejected (revoked : List (String × String)) (k v : String)
    (hrev : denied revoked k v) : writeAllowedIntent revoked k v none = false := by
  simp [writeAllowedIntent, hrev]

-- ── I10: identidad del claim = (key, autor) ────────────────────────────────
-- Un claim se identifica por (key, autor): el dedup y el stale son por autor, NO globales por
-- key. Dos usuarios mantienen claims distintos sobre la misma key.

-- Claim: key + author (identidad I10).
structure ClaimFact where
  key : String
  author : String

-- Igualdad de (key, author). El dedup/stale por autor es del código y no está modelado.
def sameIdentity (a b : ClaimFact) : Prop :=
  a.key = b.key ∧ a.author = b.author

-- I10 (idempotente): la identidad es reflexiva (re-extracción no la cambia).
theorem I10_identity_reflexive (c : ClaimFact) : sameIdentity c c := by
  simp [sameIdentity]

-- I10 (aislamiento por autor): misma key, distinto autor => identidades distintas.
theorem I10_distinct_authors_distinct (a b : ClaimFact)
    (_hkey : a.key = b.key) (haut : a.author ≠ b.author) :
    ¬ sameIdentity a b := by
  intro h
  exact haut h.2

-- ── T6: gate determinista (memory-first) ───────────────────────────────────
-- Regla FIEL de hcma_recall._evaluate / resolve:
--   Q = norm(query), K = norm(key tokens), V = norm(value tokens).
--   m = |Q∩K|, k = |K|. HIT ⇔ Q ≠ ∅ ∧ (m = k si k ≤ 2 ; 3·m ≥ 2·k si k ≥ 3).
--   residuo = Q − (K ∪ V). RECALL_PURO ⇔ HIT ∧ residuo = ∅ ; HIT_CONTEXTUAL ⇔ HIT ∧ residuo ≠ ∅.
--   k = 0 => nunca HIT (una key vacía no califica). NO hay entrada del LLM: función pura.

-- Decisión del gate: recall_puro (determinista), hit_contextual (residuo), hit_claimed (atribuido),
-- no_hit (sigue el pipeline) y store_unreadable (fallo de LECTURA del store: fail-closed, el
-- llamador NO responde — ni por template ni por LLM). store_unreadable NO es una decisión del gate
-- puro (que es función pura de (q,m,k,r)): la produce el I/O de `resolve` cuando `search`/`search_claimed`
-- levantan MemoryReadError. Nótese la separación con el estado DEGRADED de safe_mode (readiness).
inductive RecallDecision where
  | recall_puro | hit_contextual | hit_claimed | no_hit | store_unreadable
deriving DecidableEq

-- Cobertura de la key: claves chicas (k ≤ 2) exigen cobertura PLENA (m = k); largas (k ≥ 3)
-- exigen al menos 2/3 (3·m ≥ 2·k).
def hitCobertura (m : Nat) (k : Nat) : Bool :=
  if k = 0 then false
  else if k <= 2 then m = k
  else 3 * m >= 2 * k

-- Gate T6: q=true (query vacía) → no_hit; sin cobertura → no_hit; residuo → hit_contextual; si no → recall_puro. NOTA: q=false significa query NO vacía (nombre invertido).
def gateDecision (q : Bool) (m : Nat) (k : Nat) (r : Bool) : RecallDecision :=
  if q then RecallDecision.no_hit
  else if ! hitCobertura m k then RecallDecision.no_hit
  else if r then RecallDecision.hit_contextual
  else RecallDecision.recall_puro

-- Gate con TIER: `verified` responde determinista (RECALL_PURO); `claimed` responde ATRIBUIDO
-- (HIT_CLAIMED), nunca determinista. El LLM/chat NO auto-verifica: su claim se rinde "no verificado".
def gateDecisionTier (verified : Bool) (q : Bool) (m : Nat) (k : Nat) (r : Bool) : RecallDecision :=
  if q then RecallDecision.no_hit
  else if ! hitCobertura m k then RecallDecision.no_hit
  else if r then RecallDecision.hit_contextual
  else if verified then RecallDecision.recall_puro
  else RecallDecision.hit_claimed

-- T6 (RECALL_PURO): query no vacía, cobertura de key y sin residuo => recall_puro (template, sin LLM).
theorem T6_recall_puro (m k : Nat) (hq : q = false) (hc : hitCobertura m k = true)
    (hr : r = false) :
    gateDecision q m k r = RecallDecision.recall_puro := by
  simp [gateDecision, hq, hc, hr]

-- T6 (HIT_CONTEXTUAL): cobertura + residuo => hit_contextual (inyecta el hecho + LLM asesora).
theorem T6_hit_contextual (m k : Nat) (hq : q = false) (hc : hitCobertura m k = true)
    (hr : r = true) :
    gateDecision q m k r = RecallDecision.hit_contextual := by
  simp [gateDecision, hq, hc, hr]

-- T6 (NO_HIT, query vacía): sin tokens => no_hit (nunca un falso recall_puro).
theorem T6_no_hit_empty (m k : Nat) (r : Bool) :
    gateDecision true m k r = RecallDecision.no_hit := by
  simp [gateDecision]

-- T6 (NO_HIT, sin cobertura): query no vacía pero la key no se cubre => no_hit.
theorem T6_no_hit_no_coverage (m k : Nat) (hq : q = false) (hc : hitCobertura m k = false)
    (r : Bool) :
    gateDecision q m k r = RecallDecision.no_hit := by
  simp [gateDecision, hq, hc]

-- Clave chica (k ≤ 2) exige cobertura PLENA; larga (k ≥ 3) acepta 2/3. Ejemplos concretos.
-- (#262) `decide` (kernel) sobre gateDecision (Nat/Bool/enum): reduce sin native_decide.
theorem T6_small_key_full : gateDecision false 2 2 false = RecallDecision.recall_puro := by
  decide
theorem T6_small_key_under : gateDecision false 1 2 false = RecallDecision.no_hit := by
  decide
theorem T6_large_key_two_thirds : gateDecision false 2 3 false = RecallDecision.recall_puro := by
  decide

-- GARANTÍA CENTRAL: RECALL_PURO ⇔ (query no vacía ∧ cobertura plena ∧ sin residuo). La rama
-- determinista NUNCA decide el hecho por otra razón: sin cobertura o con residuo, NO hay
-- recall_puro. Es la defensa contra "el modelo decide que el hecho existe".
theorem T6_recall_puro_iff (m k : Nat) (q r : Bool) :
    gateDecision q m k r = RecallDecision.recall_puro ↔
      (q = false ∧ hitCobertura m k = true ∧ r = false) := by
  unfold gateDecision
  by_cases hq : q <;> by_cases hc : hitCobertura m k <;> by_cases hr : r <;> simp [hq, hc, hr]

-- T6 (tier): el gate determinista es el caso verified=true.
theorem T6_gateDecision_eq_verified_tier (q : Bool) (m k : Nat) (r : Bool) :
    gateDecisionTier true q m k r = gateDecision q m k r := by
  simp [gateDecisionTier, gateDecision]

-- T6 (HIT_CLAIMED): un claim con cobertura plena y sin residuo es ATRIBUIDO, no determinista.
theorem T6_claim_full_no_residuo_attributed (m k : Nat) (hq : q = false)
    (hc : hitCobertura m k = true) (hr : r = false) :
    gateDecisionTier false q m k r = RecallDecision.hit_claimed := by
  simp [gateDecisionTier, hq, hc, hr]

-- T6 (claimed + residuo): igual que verified, el residuo lo vuelve contextual.
theorem T6_claim_residuo_contextual (m k : Nat) (hq : q = false) (hc : hitCobertura m k = true)
    (hr : r = true) :
    gateDecisionTier false q m k r = RecallDecision.hit_contextual := by
  simp [gateDecisionTier, hq, hc, hr]

-- T6 (garantía): un claim NUNCA produce la respuesta determinista (RECALL_PURO). Sin la
-- promoción humana, lo que dice el chat es siempre "no verificado".
theorem T6_claim_never_recall_puro (q : Bool) (m k : Nat) (r : Bool) :
    gateDecisionTier false q m k r ≠ RecallDecision.recall_puro := by
  unfold gateDecisionTier
  by_cases hq : q <;> by_cases hc : hitCobertura m k <;> by_cases hr : r <;> simp [hq, hc, hr]

-- ── T6 (fail-closed de lectura): el gate SÓLO se evalúa sobre una lectura OK ──
-- `gateRead` modela `hcma_recall.resolve`: si la lectura del store falló (readOk=false), la
-- decisión es store_unreadable; si no, se aplica el gate determinista puro.
def gateRead (readOk : Bool) (q : Bool) (m : Nat) (k : Nat) (r : Bool) : RecallDecision :=
  if ! readOk then RecallDecision.store_unreadable
  else gateDecision q m k r

-- El gate PURO (sin I/O) nunca produce store_unreadable: la rama de error es ortogonal al gate.
theorem T6_gate_never_unreadable (q : Bool) (m k : Nat) (r : Bool) :
    gateDecision q m k r ≠ RecallDecision.store_unreadable := by
  intro h
  by_cases hq : q <;> by_cases hc : hitCobertura m k <;> by_cases hr : r
    <;> simp [gateDecision, hq, hc, hr] at h

-- Fail-closed: una lectura fallida SIEMPRE devuelve store_unreadable, sea cual sea la query.
theorem T6_read_fail_forces_unreadable (q : Bool) (m k : Nat) (r : Bool) :
    gateRead false q m k r = RecallDecision.store_unreadable := by
  simp [gateRead]

-- Invariante central de fail-closed: una lectura fallida NUNCA es no_hit (dejaría al LLM responder
-- "sin memoria") ni recall_puro (respondería por template). El llamador DEBE fallar (503), no seguir.
theorem T6_store_unreadable_fail_closed (q : Bool) (m k : Nat) (r : Bool) :
    gateRead false q m k r ≠ RecallDecision.no_hit ∧
    gateRead false q m k r ≠ RecallDecision.recall_puro := by
  simp [gateRead]

-- Una lectura OK no produce store_unreadable: el estado de error solo surge de un fallo de I/O.
theorem T6_read_ok_never_unreadable (q : Bool) (m k : Nat) (r : Bool) :
    gateRead true q m k r ≠ RecallDecision.store_unreadable := by
  simp [gateRead]
  exact T6_gate_never_unreadable q m k r

-- ── Tether (frente 2): enforcement de políticas por canal ───────────────────
-- El monitor tiene allowlist por canal: gobernanza (humano), agente, watcher (detección).
-- Invariante de política: el canal AGENTE es DISJUNTO del de gobernanza — el agente nunca
-- invoca una op humana (eliminar_hecho, registrar_pubkey_hecho, promote_claim, …).

-- Canal: governance (humano), agent, watcher (detección).
inductive Channel where
  | governance | agent | watcher
deriving DecidableEq

-- Op de gobernanza (humano): mirror COMPLETO de monitor_channels.GOVERNANCE_OPS (54 ops).
def governanceOp (op : String) : Bool :=
  op = "aprobar_cableado_herramienta" || op = "aprobar_instalacion_herramienta"
    || op = "bloquear_incidente"
    || op = "crear_alias" || op = "crear_skill" || op = "create_alias" || op = "create_property"
    || op = "cuarentenar_incidente" || op = "descubrir_mcp_server" || op = "eliminar_hecho"
    || op = "eliminar_incidente" || op = "escanear_instalar_herramienta" || op = "escribir_calculo"
    || op = "escribir_chunk" || op = "escribir_forecast" || op = "escribir_hecho"
    || op = "escribir_respuesta" || op = "incidentes_activos" || op = "ingestar_mcp"
    || op = "listar_acciones_gobernadas" || op = "listar_herramientas" || op = "listar_mcp"
    || op = "listar_pubkeys_hecho" || op = "listar_revocaciones_hecho"
    || op = "marcar_deriva_mcp_tool" || op = "marcar_instalada_herramienta"
    || op = "parchear_incidente" || op = "pinear_mcp_server" || op = "pinear_mcp_tool"
    || op = "promote_claim" || op = "promover_claim" || op = "proponer_accion_gobernada"
    || op = "proponer_revocacion_hecho" || op = "propose_governed_action"
    || op = "ratificar_skill" || op = "ratificar_teorema" || op = "rechazar_herramienta" || op = "registrar_fuente" || op = "registrar_mcp_tool"
    || op = "registrar_pubkey_hecho" || op = "registrar_verificador" || op = "rehabilitar_incidente" || op = "restaurar_hecho"
    || op = "retirar" || op = "revisar_incidente" || op = "revocar_fuente" || op = "revocar_mcp_server"
    || op = "revocar_mcp_tool" || op = "revocar_verificador" || op = "rotar_verificador" || op = "set_quorum_revocacion_hecho" || op = "vote_governed_action"
    || op = "votar_accion_gobernada" || op = "votar_revocacion_hecho"

-- Op que el canal AGENTE puede invocar: mirror COMPLETO de monitor_channels.AGENT_OPS (12 ops).
def agentAllows (op : String) : Bool :=
  op = "estado" || op = "fallar_tarea" || op = "leer_clave" || op = "pedir_autorizacion"
    || op = "pedir_egreso" || op = "propuesta_write" || op = "registrar_evidencia"
    || op = "registrar_tarea" || op = "resolver_tarea" || op = "solicitar_herramienta"
    || op = "tareas_ready" || op = "tomar_tarea"

-- Tether (política): mirror COMPLETO de monitor_channels.AGENT_OPS / GOVERNANCE_OPS (el de antes
-- era parcial). La disjunción agentAllows/governanceOp se verifica de forma GENERAL:
-- `agentAllows` es una disjunción FINITA de 12 literales, así que case-analyzing la hipótesis
-- `agentAllows op = true` sustituye `op` por cada literal (rfl) y `governanceOp` reduce a false.
-- (#262) cierra la disjunción general — antes se afirmaba (mal) que era indemostrable por infinitud
-- de String; en realidad no se case-analyza todo String, sino las 12 ramas finitas de la hipótesis.
theorem policy_agent_gov_disjoint (op : String) :
    agentAllows op = true → governanceOp op = false := by
  unfold agentAllows
  simp only [Bool.or_eq_true, decide_eq_true_eq, or_assoc]
  intro h
  rcases h with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    simp [governanceOp]

theorem policy_agent_cannot_delete : agentAllows "eliminar_hecho" = false := by simp [agentAllows]
theorem policy_agent_cannot_register : agentAllows "registrar_pubkey_hecho" = false := by simp [agentAllows]
theorem policy_agent_cannot_promote : agentAllows "promote_claim" = false := by simp [agentAllows]
theorem policy_agent_cannot_ratify : agentAllows "ratificar_teorema" = false := by simp [agentAllows]
theorem policy_agent_can_propose : agentAllows "propuesta_write" = true := by simp [agentAllows]

-- ── Tether (política): el agente NO escribe namespaces reservados ───────────
-- Mirror 1:1 de monitor_facade.RESERVADOS_AGENTE (46 prefijos) + CASE-INSENSITIVO (ASCII vía
-- `asciiLower`). La fachada aplica NFKC + casefold antes del `startswith`; Lean modela el casefold
-- ASCII (asciiLower) — cubre el bypass por mayúsculas (`Chunk:`, `U:alice:`, `Revocado:`). El NFKC
-- (full-width/homoglifos, ej. `Ｃｈｕｎｋ:`) es un endurecimiento del CÓDIGO que Lean NO modela
-- (gap de fidelidad documentado: el código es estrictamente más estricto que el modelo).

-- Fold ASCII (A-Z → a-z) REDUCIBLE en el kernel (a diferencia de String.toLower, opaco). Es el
-- espejo del "solo ASCII toLower" que el modelo documenta: la NFKC+casefold+confusables del CÓDIGO
-- NO se modela (gap de fidelidad documentado).
def asciiLower (c : Char) : Char :=
  if 'A' ≤ c && c ≤ 'Z' then Char.ofNat (c.toNat + 32) else c

-- Chequeo de prefijo REDUCIBLE (List Char, char por char), reemplaza String.startsWith (opaco:
-- reduce a toSlice.utf8ByteSize.ble que el kernel no evalúa). (#103) permite demostrar las
-- instancias `policy_agent_*` con `decide` en lugar de `native_decide` (saca el axioma del evaluador).
def asciiPrefix (s : List Char) (pre : List Char) : Bool :=
  match pre with
  | [] => true
  | p :: ps =>
    match s with
    | [] => false
    | c :: cs => if c == p then asciiPrefix cs ps else false

-- ¿La key empieza por un namespace reservado? (46 prefijos, mirror 1:1 de RESERVADOS_AGENTE; solo
-- ASCII toLower, sin NFKC — la higiene del código NO se modela).
def reservedNamespace (key : String) : Bool :=
  let k := (key.toList).map asciiLower
  asciiPrefix k "incidente:".toList || asciiPrefix k "herramienta:".toList || asciiPrefix k "tarea:".toList
    || asciiPrefix k "sesion:".toList || asciiPrefix k "pubkey:".toList || asciiPrefix k "accion_gobernada:".toList
    || asciiPrefix k "autorizacion:".toList || asciiPrefix k "necesidad:".toList || asciiPrefix k "revocacion_pendiente:".toList
    || asciiPrefix k "revocado:".toList || asciiPrefix k "intento:".toList
    || asciiPrefix k "resp:".toList || asciiPrefix k "quorum_cambio_pendiente".toList || asciiPrefix k "alias:".toList
    || asciiPrefix k "u:".toList || asciiPrefix k "chunk:".toList || asciiPrefix k "forecast:".toList
    || asciiPrefix k "skill:".toList || asciiPrefix k "test:".toList || asciiPrefix k "skill_test:".toList
    || asciiPrefix k "skill_uso:".toList || asciiPrefix k "doc:".toList || asciiPrefix k "cota:".toList
    || asciiPrefix k "fuente:".toList || asciiPrefix k "tool:".toList || asciiPrefix k "entregable:".toList
    || asciiPrefix k "verificacion:".toList || asciiPrefix k "manifiesto:".toList || asciiPrefix k "chat:".toList
    || asciiPrefix k "artefacto:".toList || asciiPrefix k "spec_ratificacion:".toList
    || asciiPrefix k "mcp:".toList || asciiPrefix k "mcp_receta:".toList || asciiPrefix k "mcp_obs:".toList
    || asciiPrefix k "prop:".toList || asciiPrefix k "uso:".toList || asciiPrefix k "inventario:".toList
    || asciiPrefix k "evento:".toList || asciiPrefix k "resultado:".toList || asciiPrefix k "dominio:".toList
    || asciiPrefix k "eval:".toList || asciiPrefix k "plan:".toList
    || asciiPrefix k "evidencia:".toList || asciiPrefix k "obligacion:".toList || asciiPrefix k "sim:".toList
    || asciiPrefix k "registro_fuentes:".toList

-- ¿El agente puede escribir la key? = NO empieza por un namespace reservado (solo ASCII toLower, sin NFKC).
def agentWriteAllowed (key : String) : Bool := ! reservedNamespace key

-- Tether (política, general): un key reservado NO es escribible por el agente.
theorem policy_agent_cannot_write_reserved (key : String) (hr : reservedNamespace key) :
    agentWriteAllowed key = false := by
  simp [agentWriteAllowed, hr]

-- Tether (positivo): un key no reservado SÍ es escribible.
theorem policy_agent_can_write_normal (key : String) (hr : reservedNamespace key = false) :
    agentWriteAllowed key = true := by
  simp [agentWriteAllowed, hr]

-- Tether (instancias): prefijos reservados concretos se rechazan; un key normal se acepta.
-- (#103) `decide` (kernel): gracias a asciiLower/asciiPrefix (reducibles) ya NO hace falta
-- native_decide — se elimina el axioma del evaluador compilado para estas instancias.
theorem policy_agent_cannot_write_private : agentWriteAllowed "u:alice:color" = false := by
  decide
theorem policy_agent_cannot_write_chunk : agentWriteAllowed "chunk:abc123" = false := by
  decide
-- (case-insensitive) el bypass por mayúsculas que cerramos en monitor_facade (NFKC+casefold).
theorem policy_agent_cannot_write_chunk_uppercase : agentWriteAllowed "Chunk:x" = false := by
  decide
theorem policy_agent_cannot_write_private_uppercase : agentWriteAllowed "U:alice:x" = false := by
  decide
theorem policy_agent_cannot_write_forecast : agentWriteAllowed "forecast:drift:x" = false := by
  decide
theorem policy_agent_cannot_write_tool_en : agentWriteAllowed "tool:hammer:estado" = false := by
  decide
theorem policy_agent_cannot_write_herramienta_es : agentWriteAllowed "herramienta:x:estado" = false := by
  decide
theorem policy_agent_cannot_write_quorum_no_colon : agentWriteAllowed "quorum_cambio_pendiente:abc" = false := by
  decide
theorem policy_agent_cannot_write_spec_ratificacion : agentWriteAllowed "spec_ratificacion:T6_recall_puro_iff" = false := by
  decide
theorem policy_agent_can_write_normal_key : agentWriteAllowed "color_perro" = true := by
  decide



-- ── Tether (política): quorum = N validadores DISTINTOS ────────────────────
-- El borrado/gobernanza exige N validadores distintos (sin contar al proponente). En código, los
-- votos son un dict claveado por autor (`votes[author]`) con guardas `author in votes` (duplicado
-- rechazado) y `proposal_by == author` (el proponente no vota, v≠k). El quorum es `len(votes) >= N`.

-- Cuenta elementos distintos de la lista (para el quorum de validadores).
def countDistinct : List String → Nat
  | [] => 0
  | x :: xs => if x ∈ xs then countDistinct xs else countDistinct xs + 1

-- n ≤ countDistinct(voters). No fuerza n ≥ 1, no excluye al proponente y los "validadores" son strings cualesquiera.
def quorumSatisfied (voters : List String) (n : Nat) : Bool :=
  n ≤ countDistinct voters

-- El proponente no vota: su id no está entre los votantes (v ≠ k).
def proposerExcluded (proposer : String) (voters : List String) : Bool :=
  ! voters.elem proposer

-- Tether/quorum (general): un voto duplicado NO incrementa el conteo de validadores distintos.
theorem quorum_duplicate_noop (a : String) (l : List String) :
    countDistinct (a :: a :: l) = countDistinct (a :: l) := by
  simp [countDistinct]

-- Tether/quorum: sin votantes no se alcanza un quorum ≥ 1 (fail-closed).
theorem quorum_empty_never (n : Nat) (hn : 1 ≤ n) : quorumSatisfied [] n = false := by
  simp [quorumSatisfied, countDistinct]
  omega

-- Tether/quorum (instancias): 1 validador alcanza quorum 1; no alcanza 2.
theorem quorum_one_of_one : quorumSatisfied ["alice"] 1 = true := by
  simp [quorumSatisfied, countDistinct]
theorem quorum_one_not_two : quorumSatisfied ["alice"] 2 = false := by
  simp [quorumSatisfied, countDistinct]

-- Tether/quorum: 2 votos del MISMO validador NO alcanzan quorum 2 (duplicado no cuenta).
theorem quorum_duplicate_not_two : quorumSatisfied ["alice", "alice"] 2 = false := by
  simp [quorumSatisfied, countDistinct]

-- Tether/quorum: 2 validadores DISTINTOS alcanzan quorum 2.
theorem quorum_two_distinct : quorumSatisfied ["alice", "bob"] 2 = true := by
  simp [quorumSatisfied, countDistinct]

-- Tether/quorum (v≠k): el proponente no cuenta como validador (rechazado si vota).
theorem quorum_proposer_excluded : proposerExcluded "admin" ["alice"] = true := by
  simp [proposerExcluded]
theorem quorum_proposer_rejected : proposerExcluded "admin" ["admin"] = false := by
  simp [proposerExcluded]


-- ── Carril determinista: consolidación por verificador no-LLM ──────────────────────────
-- `verifiedByVerifier` modela el carril determinista del diseño (docs/consolidacion-verificador-
-- diseno.md): fuente verificador + linaje válido + sin veto. `LineageValid` y `Vetoed` son
-- hipótesis opacas (espejo de `hashFn_injective`): el modelo prueba la propiedad ESTRUCTURAL
-- (autoridad ⟹ verified ∧ fresh, y el verificador jamás es una fuente no-confiable), no la
-- implementación de `_lineage_ok` / `quarantine_votes`.

-- Fuentes de verificador no-LLM. Carril determinista: calculator / symbolic / lean. Carril 2
-- (cuarentena + voto asimétrico): cross_check — fuente del hecho consolidado por `quarantine_votes`
-- al alcanzar el quórum θ. Espejo del prefijo 'verifier:' de la implementación; disjunto de
-- trustedSource (la vía base) y de chat/mcp/forecast/resp.
def VerifierSource : String -> Bool
  | "verifier:calculator" => true
  | "verifier:symbolic" => true
  | "verifier:lean" => true
  | "verifier:cross_check" => true
  | _ => false

-- LineageValid f := _lineage_ok(f.derived_from): insumos canónicos vigentes en su versión exacta.
-- Hipótesis opaca (espejo de hashFn_injective): el modelo prueba la propiedad estructural
-- (autoridad ⟹ verified ∧ fresh), no la implementación de _lineage_ok.
opaque LineageValid : Fact -> Prop
-- Vetoed f := existe un voto -1 activo sobre el claim_hash (contenido) de f. Hipótesis opaca
-- (espejo de hashFn_injective): el veto es por CONTENIDO (claim_hash), nunca por key.
opaque Vetoed : Fact -> Prop

-- Predicado que el carril determinista exige ANTES de consolidar.
def verifiedByVerifier (f : Fact) : Prop :=
  VerifierSource f.source = true ∧ LineageValid f ∧ ¬ Vetoed f

-- Derivación del monitor para el carril determinista (espejo de `derive`, con VerifierSource en
-- vez de trustedSource). El linaje/no-veto ya los exige verifiedByVerifier antes de llamar.
def deriveVerifier (f : Fact) : Fact :=
  { key := f.key, source := f.source,
    verified := f.verified && VerifierSource f.source,
    authority := f.verified && VerifierSource f.source,
    stale := false }

-- I1 (carril determinista): authority=1 ⟹ verified=1 ∧ stale=0.
theorem I1_verifier_authority (f : Fact) :
    (deriveVerifier f).authority = true ->
      (deriveVerifier f).verified = true ∧ (deriveVerifier f).stale = false := by
  intro h
  constructor
  · simpa [deriveVerifier] using h
  · simp [deriveVerifier]

-- NoUntrustedCanonical (carril determinista): una fuente que NO es verificador jamás alcanza
-- authority=1 por deriveVerifier. En particular chat/mcp/forecast/resp (no-verificador) quedan
-- claimed/observed — el carril determinista no abre la puerta a fuentes no confiables (I11).
theorem I11_verifier_non_verifier_never_canonical (f : Fact) (hu : VerifierSource f.source = false) :
    (deriveVerifier f).authority = false := by
  simp [deriveVerifier, hu]

-- Disyunto de las fuentes no-confiables: 'verifier:*' jamás matchea chat/mcp/forecast/resp.
-- (Instancias estructurales de NoUntrustedCanonical: el verificador no es un claim del LLM.)
theorem verifier_rejects_chat : VerifierSource "chat:usuario" = false := by rfl
theorem verifier_rejects_mcp : VerifierSource "mcp:tool:x" = false := by rfl
theorem verifier_rejects_forecast : VerifierSource "forecast:drift:x" = false := by rfl
theorem verifier_rejects_resp : VerifierSource "resp:x" = false := by rfl
theorem verifier_accepts_cross_check : VerifierSource "verifier:cross_check" = true := by rfl

-- verifiedByVerifier IMPLICA consolidación (verified ∧ authority), asumiendo que el monitor
-- declaró verified=true (el carril determinista lo fija al cerrar el predicado en sandbox).
theorem verifier_consolidates (f : Fact) (hv : verifiedByVerifier f) (hdecl : f.verified = true) :
    (deriveVerifier f).verified = true ∧ (deriveVerifier f).authority = true := by
  rcases hv with ⟨hsrc, _hlin, _hveto⟩
  simp [deriveVerifier, hsrc, hdecl]

-- ── Carril 2: cuarentena + voto asimétrico (cross_check / fuentes preregistradas) ──
-- `consolidateQuarantine` modela el quórum θ sobre clases de independencia DISTINTAS (anti-eco):
-- un claim en cuarentena (verified=0) consolida ⟺ #(clases +1 distintas) ≥ θ ∧ cero vetos -1.
-- El LLM y los canales observados genéricos (chat/mcp/forecast/resp/base) tienen peso 0: jamás
-- suman +1, de modo que un claim respaldado SOLO por fuentes no confiables nunca alcanza θ (I11).
-- Espejo de `quarantine_votes` (UNIQUE(claim_hash, independence_class)) del diseño §2.

-- Voto en cuarentena. `vote = true` es +1, `vote = false` es -1. anti-eco: una clase vota a lo
-- sumo una vez por claim_hash (UNIQUE(claim_hash, independence_class)).
structure QuarantineVote where
  claim_hash : String
  independence_class : String
  vote : Bool
deriving DecidableEq

-- Peso de una clase de independencia: 0 para el agente y los canales observados genéricos
-- (chat/mcp/forecast/resp/base/agent/observed), +1 SOLO para fuentes preregistradas (source:<id>)
-- o verificadores no-LLM (verifier:<name>). El agente/observado jamás suma (anti-flooding).
def independenceWeight (cls : String) : Nat :=
  let k := cls.toList
  if asciiPrefix k "source:".toList || asciiPrefix k "verifier:".toList then 1 else 0

-- Clases con +1 válido (peso 1) para un claim dado. Los duplicados de la MISMA clase colapsan en
-- el conteo por `countDistinct` (anti-eco).
def positiveClasses (votes : List QuarantineVote) (claim : String) : List String :=
  match votes with
  | [] => []
  | v :: vs =>
      if v.claim_hash = claim && v.vote && independenceWeight v.independence_class = 1 then
        v.independence_class :: positiveClasses vs claim
      else
        positiveClasses vs claim

-- ¿Hay un veto -1 activo sobre el claim_hash? Asimétrico y unitario: una sola contradicción veta.
def vetoedClaim (votes : List QuarantineVote) (claim : String) : Bool :=
  match votes with
  | [] => false
  | v :: vs => (v.claim_hash = claim && ! v.vote) || vetoedClaim vs claim

-- Carril 2: un claim consolida ⟺ #(clases +1 distintas) ≥ θ ∧ cero vetos -1 sobre su claim_hash.
def consolidateQuarantine (votes : List QuarantineVote) (claim : String) (θ : Nat) : Bool :=
  θ ≤ countDistinct (positiveClasses votes claim) && ! vetoedClaim votes claim

-- Peso 0 para fuentes no confiables (chat/mcp/forecast/resp/base): jamás suman +1.
theorem weight_chat_zero : independenceWeight "chat:usuario" = 0 := by decide
theorem weight_mcp_zero : independenceWeight "mcp:tool:x" = 0 := by decide
theorem weight_forecast_zero : independenceWeight "forecast:drift:x" = 0 := by decide
theorem weight_resp_zero : independenceWeight "resp:x" = 0 := by decide
theorem weight_base_zero : independenceWeight "base" = 0 := by decide
theorem weight_source_one : independenceWeight "source:banco" = 1 := by decide
theorem weight_verifier_one : independenceWeight "verifier:calculator" = 1 := by decide

-- NoUntrustedCanonical (Carril 2): un claim respaldado SOLO por fuentes de peso 0 jamás consolida
-- (0 clases +1 < θ, para todo θ ≥ 1). El LLM/observado no puede fabricar el umbral.
theorem untrusted_never_consolidates :
    consolidateQuarantine [⟨"c", "chat:usuario", true⟩, ⟨"c", "mcp:tool:x", true⟩] "c" 1 = false := by
  decide

-- Anti-eco: dos +1 de la MISMA clase cuentan una sola vez (no alcanza θ = 2).
theorem duplicate_class_counts_once :
    consolidateQuarantine [⟨"c", "verifier:calculator", true⟩, ⟨"c", "verifier:calculator", true⟩] "c" 2 = false := by
  decide

-- Dos clases DISTINTAS sí alcanzan θ = 2.
theorem distinct_classes_reach_quorum :
    consolidateQuarantine [⟨"c", "verifier:calculator", true⟩, ⟨"c", "verifier:lean", true⟩] "c" 2 = true := by
  decide

-- Veto -1 por claim_hash: veta SU claim, aunque haya +1 suficientes.
theorem veto_blocks_consolidation :
    consolidateQuarantine [⟨"c", "verifier:calculator", true⟩, ⟨"c", "verifier:lean", false⟩] "c" 1 = false := by
  decide

-- El veto es por CONTENIDO, no por key: vetar otro claim no bloquea el claim en cuestión.
theorem veto_is_per_claim :
    consolidateQuarantine [⟨"other", "verifier:lean", false⟩, ⟨"c", "verifier:calculator", true⟩] "c" 1 = true := by
  decide
