# Diseño concreto — Mecanismo de consolidación por verificador no-LLM (dos carriles)

**Estado:** diseño (no implementado) · a evaluar en `feat/verifier-vote-consolidation`
**Complementa:** `docs/adr-consolidacion-verificador.md` (brecha + voto asimétrico + impacto formal)
**Restricción de esta iteración:** solo docs, **sin tocar `hcma/` ni `MANIFEST.sha256`**.

Este documento fija el **contrato previo al código**: el DDL/triggers, las firmas Lean/TLA+ y el
plan mínimo de pruebas adversarias. Separa explícitamente dos carriles con complejidad distinta:
**determinista** (1 paso, sin votos) y **cuarentena + voto asimétrico**.

---

## 0. Primitivas que ya existen y que reutiliza el diseño

| Primitiva | Dónde vive | Rol en el diseño |
|---|---|---|
| Derivación de `verified` por `source ∈ TRUSTED_SOURCES ∧ _lineage_ok(derived_from)` | `hcma/_core/sqlite_memory.py::write` | plantilla del carril determinista |
| `_lineage_ok`: cada `derived_from` debe ser `current` (`authority=1 ∧ verified=1 ∧ stale=0`) en su versión | `hcma/_core/sqlite_memory.py::_lineage_ok` | gate de linaje común a ambos carriles |
| `calculator ∧ ¬derived_from ⟹ verified=False` (sin auto-certificación) | `hcma/_core/sqlite_memory.py::write` | regla que se generaliza a todo verificador |
| `staging_events` (fuera de `facts`/`facts_log`) + `enqueue_staging` + `promote_batch` (recibo en cadena) | `hcma/_core/_sqlite_staging.py` | patrón de cuarentena del carril 2 |
| Aislamiento auto-seleccionado (microVM → gVisor → bwrap → rechazo) | `architecture/scripts/lean_verifier.py`, `architecture/scripts/sandbox.py` | sandbox del verificador |
| `effective_risk = max(estático, argumento, declarado)` + tabla estática | `architecture/scripts/connectors.py` | riesgo del verificador (el modelo solo puede subirlo) |
| Aprobación de herramienta solo-humano (`aprobar_instalacion_herramienta`, …) | `architecture/scripts/monitor_channels.py::GOVERNANCE_OPS` | "whitelist aprobada una vez por gobernanza" |
| I11 (`facts_{chat,mcp,forecast,resp}_claimed_bi/bu`) | `hcma/_core/_sqlite_schema.py` | blindaje que **no se toca** |

---

## 1. Carril determinista (1 paso, sin votos)

**Aplica a verificadores deductivos**: `calculator`, `symbolic_verification`, `lean_verifier`.
El agente **solo propone**; el Monitor **verifica y consolida** sin humano por ítem.

### 1.1 Flujo

```
agente ──propuesta_write──▶ monitor (base, verified=0)        # nunca verified=1
monitor:
  1. verifica _lineage_ok(derived_from)                        # insumos canónicos vigentes
  2. corre el verificador no-LLM en sandbox                    # microVM/gVisor/bwrap según pin
  3. si el predicado cierra → write(source="verifier:<name>", verified=True, derived_from)
```

### 1.2 Whitelist de verificador (aprobada **una vez** por gobernanza)

Un verificador solo consolida si está **aprobado y pineado**. La aprobación es una acción de
gobernanza (humano), no por ítem:

```sql
CREATE TABLE verifier_config (
    verifier    TEXT PRIMARY KEY,      -- 'calculator' | 'symbolic' | 'lean'
    isolation   TEXT NOT NULL CHECK(isolation IN ('microvm','gvisor','bwrap','reject')),
    pin         TEXT NOT NULL,         -- versión + hash de imagen/árbol (fail-closed)
    risk        INTEGER NOT NULL CHECK(risk IN (0,1,2)),
    approved_by TEXT NOT NULL,         -- session_id del aprobador (gobernanza)
    approved_at TEXT NOT NULL
);
```

- `pin` espeja `LEAN_IMAGE_SHA256` / `LEAN_VERSION` (`lean_verifier.py`) y los pins de
  `capabilities.TOOLS` (`docs/cve_rotation.md`): la imagen se verifica **antes** de arrancar.
- `isolation='reject'` ⟹ el verificador no consolida (fail-closed si no hay sandbox disponible).
- `risk` usa `connectors.effective_risk`; el modelo solo puede **subir** el riesgo, nunca bajarlo.

### 1.3 Contrato de consolidación determinista

`consolidar(f)` exige **todas**:
1. `f.fuente ∈ TRUSTED_SOURCES ∪ {"verifier:calculator","verifier:symbolic","verifier:lean"}`.
2. `f.fuente ∈ verifier_config` (whitelist) y `isolation ≠ 'reject'`.
3. `_lineage_ok(f.derived_from)` (insumos canónicos vigentes en la versión exacta).
4. el predicado no-LLM cerró en sandbox (sin `eval`/`exec`; salida byte-exacta auditada).

Si falla **cualquiera** ⟹ el hecho queda `verified=0` (no consolida). No hay voto ni humano: es
determinista y atómico. Es la generalización de `_op_write_calculation` a `symbolic` y `lean`.

### 1.4 Follow-up pendiente (no refactorizar en esta iteración)

- **Mover el sandbox fuera de `BEGIN IMMEDIATE` (dos fases).** Hoy `promote_batch` ejecuta el
  verificador (sandbox, lento) DENTRO del lock de escritura, así que no hay ventana de retract
  concurrente pero el lock queda tomado durante la ejecución. Antes de escalar Lean en producción
  conviene: (1) resolver config + validar `_lineage_ok` y correr el sandbox FUERA del lock;
  (2) re-adquirir el lock y re-validar `_lineage_ok` + INSERT. La re-validación TOCTOU ya está
  implementada en `promote_batch` como guard defensivo; este follow-up solo mueve la fase (1) fuera
  del lock.

---

## 2. Carril de cuarentena + voto asimétrico (`cross_check` / fuentes preregistradas)

**Aplica a hechos contingentes** que entran por `cross_check` o por **fuente preregistrada firmada**.
Aquí la consolidación depende de **votos ortogonales** sobre `verified=0`.

### 2.1 Clases de independencia (anti-eco / anti-flooding)

`independence_class` es la dimensión por la que se **deduplica** el voto: una clase vota a lo sumo
una vez por claim. Conjunto finito:

| `independence_class` | Peso `+1` | Origen |
|---|---|---|
| `agent` (`base`, `chat:*`, `resp:*`) | **0** | el LLM — jamás suma |
| `observed` (`mcp:*`, `forecast:*`) | **0** | canal externo genérico — jamás suma |
| `source:<id>` | **+1** | fuente preregistrada firmada (`fuente:<id>`/`cota:<id>`), una por id |
| `verifier:calculator` | **+1** | verificador no-LLM |
| `verifier:symbolic` | **+1** | verificador no-LLM |
| `verifier:lean` | **+1** | verificador no-LLM |
| `verifier:cross_check` | **+1** | verificador no-LLM (dos caminos independientes) |
| `verifier:physical` | **+1** | verificador no-LLM |
| `verifier:work` | **+1** | verificador no-LLM |

**Anti-eco:** el `PRIMARY KEY (claim, independence_class)` garantiza que el *mismo* verificador (o
la *misma* fuente, o el LLM repitiendo) no infla el contador. **Anti-flooding:** `agent` y `observed`
tienen peso 0 y además no se persisten como votos (no llenan la tabla).

### 2.2 Tabla de votos (fuera de `facts_log`)

Los votos son **transient**: no entran al hash-chain (el resultado sí). Viven en una tabla dedicada
que se puede GC:

```sql
-- Referencia el claim en staging_events; ON DELETE CASCADE limpia los votos al hacer GC del claim.
-- UNIQUE(claim_hash, independence_class) impone anti-eco A NIVEL DB: una clase vota a lo sumo una
-- vez por CONTENIDO (hash), aunque el mismo contenido se re-encole bajo otro staging_seq.
CREATE TABLE quarantine_votes (
    staging_seq        INTEGER NOT NULL REFERENCES staging_events(seq) ON DELETE CASCADE,
    claim_hash         TEXT NOT NULL,   -- hash de contenido del claim (anti-eco entre re-ingestas)
    independence_class TEXT NOT NULL,   -- 'source:<id>' | 'verifier:<name>'
    vote               INTEGER NOT NULL CHECK(vote IN (1, -1)),
    ts                 TEXT NOT NULL,
    UNIQUE(claim_hash, independence_class)
) WITHOUT ROWID;
```

El claim en cuarentena usa `staging_events` (ya fuera de `facts`/`facts_log`), con una columna
`ttl_until` (o `meta.ttl`) para la retención.

### 2.3 Semántica exacta del veto `-1`

| Situación | Verdicto | Camino |
|---|---|---|
| `-1` de un canal, **sin** `+1` fuerte previo y **sin** conflicto contra canónico | descarte silencioso | `rejected` + GC por TTL (no STOP-AND-ASK) |
| `-1` de una clase fuerte `Y`, habiendo `+1` de otra clase fuerte `X` (X≠Y) | conflicto entre vías fuertes | **STOP-AND-ASK** (no se elige ganador en silencio) |
| claim cuyo valor contradice `current(key)` (`authority=1`) | contradicción contra canónico | **STOP-AND-ASK** (reusa `meta.conflicts_with` + `needs_clarification` supersede/relearn) |
| `-1` de verificador deductivo con linaje (contradicción verificada) | veto autónomo | `rejected` + se registra el veto en el recibo (sin humano) |

Regla de oro: **el `-1` es asimétrico y unitario** — una sola contradicción verificada veta. El
STOP-AND-ASK solo se dispara cuando hay **desacuerdo entre fuentes fuertes** o **choque contra lo
ya canónico**; nunca por un `-1` aislado.

### 2.4 Umbral de consolidación y retención/TTL (escala a millones)

- **Umbral (parametrizado por riesgo):** `consolidar(claim)` ⟺ `count(+1 por independence_class) ≥ θ
  ∧ count(-1 activo) = 0`, con `θ = effective_risk` de `connectors.effective_risk`:
  - riesgo bajo/medio (`0`/`1`) → **θ = 2** clases independientes distintas;
  - riesgo alto (`2`) → **θ = 3** clases independientes distintas.
  El modelo solo puede **subir** el riesgo (nunca bajarlo), así que `θ` nunca se reduce por input del agente.
- **TTL (ventana fija, no deslizante):**
  - **7d** para un claim **sin** ningún `+1` válido (desde `ts_enqueued`);
  - **30d** desde el **primer `+1`** válido (no se extiende con votos posteriores);
  - **tombstone ≥ 90d** (o atado al `epoch`) para claims **vetados con `-1`** (preserva la evidencia
    del veto sin re-aprender el contenido, espejo de I13).
- **GC:** al vencer la ventana, el GC del Monitor hace `DELETE` de `staging_events` + `quarantine_votes`
  **sin** appender a `facts_log` (nunca fue un hecho). El tombstone de vetados no se borra por TTL
  corto: queda hasta `90d`/epoch.
- **Cota de store:** `max_pending` por key (el patrón `enqueue_staging` ya deduplica por `event_id`);
  `quarantine_votes` se limpia en cascada (ON DELETE CASCADE). El único crecimiento no acotado es el de
  hechos **consolidados**, que es legítimo (un write por hecho, con recibo compacto en la cadena).
- **Recibo compacto en la cadena:** al consolidar, un único `write` lleva en su payload
  `meta.consolidation_receipt = {classes:[...], threshold:θ, vetoes:0, lineage:<hash>}` — el auditor
  puede re-derivar la decisión sin reproducir cada voto.

---

## 3. Contrato formal previo al código

### 3.1 DDL + triggers SQLite (I11 intacto)

Se **mantienen** sin cambio: `facts_{chat,mcp,forecast,resp}_claimed_bi/bu` (I11), el `CHECK
(authority=0 OR (verified=1 AND stale=0))` + `ux_auth` (I1), y `facts_log` append-only (I3/I4).

Se **añade** (defensa en profundidad, espejo DB de la regla Python):

```sql
-- Defensa en profundidad (espejo DB de la regla Python). Por TIPO de verificador:
--   verifier:calculator       ⟹ derived_from ≠ ∅ (el cálculo exige insumos verificados)
--   verifier:lean | symbolic  ⟹ proof_digest + verifier_config_hash no vacíos (teoremas puros SIN
--                               insumos contingentes no quedan bloqueados por derived_from vacío)
CREATE TRIGGER facts_verifier_bi BEFORE INSERT ON facts
WHEN NEW.verified=1 AND NEW.fuente LIKE 'verifier:%' BEGIN
    SELECT CASE
        WHEN NEW.fuente = 'verifier:calculator' AND NEW.derived_from = '{}'
             THEN RAISE(ABORT, 'verifier:calculator requires non-empty derived_from')
        WHEN NEW.fuente IN ('verifier:lean','verifier:symbolic')
             AND (json_extract(NEW.meta,'$.proof_digest') IS NULL
                  OR json_extract(NEW.meta,'$.verifier_config_hash') IS NULL)
             THEN RAISE(ABORT, 'verifier:lean/symbolic requires proof_digest + verifier_config_hash')
        ELSE NULL
    END;
END;
CREATE TRIGGER facts_verifier_bu BEFORE UPDATE OF verified, authority ON facts
WHEN NEW.verified=1 AND NEW.fuente LIKE 'verifier:%' BEGIN
    SELECT CASE
        WHEN NEW.fuente = 'verifier:calculator' AND NEW.derived_from = '{}'
             THEN RAISE(ABORT, 'verifier:calculator requires non-empty derived_from')
        WHEN NEW.fuente IN ('verifier:lean','verifier:symbolic')
             AND (json_extract(NEW.meta,'$.proof_digest') IS NULL
                  OR json_extract(NEW.meta,'$.verifier_config_hash') IS NULL)
             THEN RAISE(ABORT, 'verifier:lean/symbolic requires proof_digest + verifier_config_hash')
        ELSE NULL
    END;
END;
```

Nota: la **whitelist** (`verifier_config`) y el chequeo de **linaje real** (`_lineage_ok` sobre cada
`derived_from`, si lo hubiera) se validan en el write-path del Monitor (Python), no en el trigger. El
trigger solo impone la propiedad estructural por tipo: `calculator ⟹ derived_from ≠ ∅` y
`lean/symbolic ⟹ proof_digest + verifier_config_hash ≠ ∅` (un teorema puro sin insumos contingentes
puede tener `derived_from = {}`).

### 3.2 Firma Lean 4 (`spec/lean/HCMA.lean`)

```lean
def VerifierSource : Set String :=
  {"verifier:calculator", "verifier:symbolic", "verifier:lean",
   "verifier:cross_check", "verifier:physical", "verifier:work"}

def verifiedByVerifier (f : Fact) : Prop :=
  f.source ∈ VerifierSource ∧ f.derived_from ≠ ∅ ∧ LineageValid f ∧ ¬ Vetoed f

-- a probar: el camino del verificador preserva I1
theorem verifier_preserves_authority (f : Fact)
  : verifiedByVerifier f → f.authority = 1 → f.verified = 1 := by ...

-- a mantener (espejo de NoUntrustedCanonical, ahora sin excepción por voto)
theorem untrusted_never_canonical (f : Fact)
  : f.source ∈ UntrustedSource ∪ {"chat", "mcp", "forecast", "resp"} → f.authority = 0 := by ...
```

`LineageValid f` es el espejo Lean de `_lineage_ok`; `Vetoed f` espeja `count(-1) > 0`. El teorema
`verifiedByVerifier → (authority=1 → verified=1)` conserva `NoUntrustedCanonical` **y** el axioma de
que el agente nunca produce `verified=1`.

### 3.3 Firma TLA+ (`spec/tla/HCMA.tla`)

```tla
CONSTANT VerifierSource        -- ⊆ TrustedSource ∪ (fuentes verificadas), disjunto de UntrustedSource
VARIABLE vetoes               -- [Key -> Set] : contradicciones verificadas por key

MonitorVerifyCommit ==
  \E f \in proposed:
    LET s == f.source
        ok == s \in (TrustedSource \cup VerifierSource)
              /\ lineageValid(f)
              /\ Cardinality(vetoes[f.key]) = 0
    IN /\ ok
       /\ committed' = committed \cup {[f EXCEPT !.verified = 1, !.authority = 1]}
       /\ proposed'  = {}
       /\ UNCHANGED <<nonces, epoch, proposals, votes, executed, vetoes>>

Veto ==
  \E k \in Key:
    /\ vetoes' = [vetoes EXCEPT ![k] = @ \cup {"verified_contradiction"}]
    /\ UNCHANGED <<committed, proposed, nonces, epoch, proposals, votes, executed>>

-- invariante reforzado (conserva la original)
NoUntrustedCanonical' ==
  [](\A f \in committed:
       f.source \notin (TrustedSource \cup VerifierSource) => f.authority = 0)
```

`MonitorCommit` original (`v = IF s ∈ TrustedSource THEN 1 ELSE 0`) queda como caso particular; el
nuevo `MonitorVerifyCommit` añade `VerifierSource` + linaje + no-veto. `AgentPropose` sigue sin
poder producir `verified=1` (el monitor re-deriva `a = v`).

### 3.4 Plan mínimo de pruebas adversarias (antes de tocar `hcma/`)

1. **Eco/flooding** — el LLM (o el mismo verificador) vota `+1` N veces: el contador sube a 1 (anti-eco).
2. **Auto-promoción** — `propuesta_write` intenta `verified=1` (o `+1` sobre sí): bloqueado (I11 + sin write-path de agente).
3. **Fuente no confiable canónica** — `chat/mcp/forecast/resp` emite `+1`: peso 0, jamás consolida (`NoUntrustedCanonical`).
4. **Linaje roto** — consolidación con `derived_from` vacío/stale/no-verificado: rechazada (trigger `facts_verifier_bi` + `_lineage_ok`).
5. **Veto `-1`** — (a) contradicción verificada veta; (b) conflicto entre dos clases fuertes → STOP-AND-ASK; (c) choque contra `current` → STOP-AND-ASK (`conflicts_with`).
6. **TTL/GC** — cuarentena vencida se elimina sin entrada en `facts_log`; `store.db` acotado (`max_pending`).
7. **Whitelist** — verificador no aprobado (ausente de `verifier_config`) → no consolida.
8. **Sandbox fail-closed** — aislamiento no disponible (`isolation='reject'` o sin `bwrap`) → no consolida.
9. **Hash-chain** — la consolidación produce exactamente un `write` con recibo compacto; `verify()`/`hcma_audit.py` intactos.

Cada caso debe tener un test que inyecte el estado adversario por SQL directo (como `architecture/
benchmark/faults.py`) y verifica el `verified=0`/`rejected`/STOP-AND-ASK esperado.

---

## Referencias

- `docs/adr-consolidacion-verificador.md` (brecha + voto asimétrico + impacto formal).
- `hcma/_core/sqlite_memory.py::write` + `_lineage_ok`; `hcma/_core/_sqlite_helpers.py::TRUSTED_SOURCES`.
- `hcma/_core/_sqlite_schema.py` (I11 triggers, `staging_events`); `hcma/_core/_sqlite_staging.py` (`enqueue_staging`, `promote_batch`).
- `architecture/scripts/monitor_channels.py` (AGENT_OPS/GOVERNANCE_OPS); `monitor_facade.py::_op_proposal_write`; `_monitor_ops_memory_gov.py::_op_write_calculation`.
- `architecture/scripts/lean_verifier.py` (`LEAN_IMAGE_SHA256`, 3 fases); `architecture/scripts/sandbox.py::run_sandboxed`; `architecture/scripts/connectors.py::effective_risk`.
- `spec/lean/HCMA.lean`; `spec/tla/HCMA.tla`; `docs/formal_spec.md` (I1–I13); `docs/cve_rotation.md` (pins).
