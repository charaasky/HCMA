# ADR — Consolidación por verificador no-LLM: brecha contra §4–§5 y propuesta de voto asimétrico

**Estado:** propuesta (a evaluar en la rama `feat/verifier-vote-consolidation`)
**Referencia autoritativa:** `docs/workshop_paper_hcma_architecture.md` §4 (write-governance) y §5 (verificadores no-LLM)
**Metáfora (no spec):** Paper 3 *"Expert intuition / Drosophila metaphor"* (DOI `10.17605/OSF.IO/T92AY`), citado igual que en `README.md` — *"Distributed encoder (DAN/MBON, Kenyon sparse) as an **implementation metaphor**"*. Es una analogía de implementación, no un contrato formal ni una fuente normativa de consolidación.

---

## Contexto

HCMA es **write-governed**: el agente *propone*, el monitor *decide*. El paper fija una
**self-ratification boundary** (§4):

> *"**deducible** facts are auto-verified by a **non-LLM verifier**; **contingent** facts require a
> pre-registered source or a **STOP-AND-ASK**."*

Y §5 enumera los 6 verificadores no-LLM: `calculator`, `symbolic_verification`, `physical_verifier`,
`cross_check`, `work_verification`, `lean_verifier` — cada uno un predicado determinista, bajo el
principio *"the LLM proposes, the verifier disposes"*.

Este ADR documenta: (1) la brecha entre ese diseño y el núcleo endurecido actual, (2) una propuesta
de voto asimétrico para recuperar la auto-consolidación deducible sin STOP-AND-ASK por ítem, y (3)
el impacto formal si el Monitor consolida automáticamente hechos respaldados por verificador no-LLM
o fuente preregistrada — manteniendo **intacto** que el agente nunca escribe `verified=1`.

---

## 1. Brecha actual contra §4–§5 (write-paths reales)

Columnas: **canal**, **fuente** que escribe, **resultado** `verified/authority`, **clase de
independencia** (peso para `+1`), **linaje** (`derived_from` con `verified=1 ∧ stale=0`), y
**¿exige humano?**.

| Op | Canal (`monitor_channels.py`) | `fuente` escrita | `verified/authority` resultante | Independencia (peso `+1`) | Linaje | ¿Humano? |
|---|---|---|---|---|---|---|
| `propuesta_write` | `AGENT_OPS` (vsock/agente) | `base` (fijada por el monitor; no declarable) | `0/0` (claim) | **peso 0** — es el LLM, jamás suma `+1` | vacío (el agente no declara `derived_from`) | no (entra claim) |
| `escribir_hecho` | `GOVERNANCE_OPS` | `chat:usuario` | `0/0` (claim) | **peso 0** — declaración humana de chat, no verificación | opcional (chat), no exigido para verified | sí (humano de dashboard) |
| `escribir_calculo` | `GOVERNANCE_OPS` | `calculadora` | `verified=1` **sii** `source ∈ TRUSTED_SOURCES ∧ _lineage_ok(derived_from)` | **+1 válido** — verificador no-LLM (AST evaluator, sin `eval`/`exec`) | **exigido**: `derived_from` no vacío y cada insumo `current` = `authority=1 ∧ verified=1 ∧ stale=0` en esa versión | no (auto-verify) — pero vive en gobernanza, no en el agente |
| `promover_claim` | `GOVERNANCE_OPS` | `promocion:humano` | `verified=1, authority=1` | **+1 humano** (aprobación) | `derived_from={key: claimed_version}` (arista de evidencia) | sí |
| `ratificar_teorema` | `GOVERNANCE_OPS` | `ratificacion:humano` | `verified=1, authority=1` | **+1 humano firmado** (validador `pubkey:`) | `hash_lean` = manifest por declaración (no `derived_from` de hechos) | sí (firma) |
| `escribir_respuesta` | `GOVERNANCE_OPS` | `resp:*` | `0/0` (I11) | **peso 0** | — | sí (gobernanza) |
| `escribir_chunk` / `crear_skill` / `crear_alias` | `GOVERNANCE_OPS` | `chunk:*` / `modelo` / `alias:*` | `0/0` | **peso 0** | — | sí (gobernanza) |
| `ingestar_mcp` / `escribir_forecast` | `GOVERNANCE_OPS` | `mcp:*` / `forecast:*` | `0/0` (I11, observed) | **peso 0** | — | sí (gobernanza) |

**Hallazgo central (la brecha).** El paper permite auto-verificación de hechos *deducibles* por
cualquiera de los 6 verificadores no-LLM. La implementación endurecida:

1. **Solo cablea 1 de 6** verificadores como write-path: `escribir_calculo` (`calculator`). Los otros
   5 no tienen op en `AGENT_OPS`/`GOVERNANCE_OPS` (verificado en `monitor_channels.py`): no consolidan
   hechos canónicos por la vía del monitor.
2. **`lean_verifier` está cableado, pero human-firmado**: `ratificar_teorema` exige firma de un
   validador registrado (`multisignatures.verify_ratification`), es decir `ratificacion:humano`, no
   auto-verificación. El *contenido* es un teorema Lean, pero el *paso a `verified=1`* es humano.
3. **El único auto-verify (`escribir_calculo`) vive en `GOVERNANCE_OPS`**, inalcanzable desde el
   agente (`vsock`). El agente solo puede `propuesta_write` → `base` → `0/0`. En la práctica, **todo**
   camino a `verified=1` requiere dispararse desde el canal de gobernanza, aunque el paper lo
   clasifica como "deducible → auto-verificado por verificador no-LLM".

**Requisito de linaje real** (`hcma/_core/sqlite_memory.py::_lineage_ok`): para auto-verificar,
`derived_from` debe ser no vacío y cada `(key, version)` referenciado debe resolverse en `current(key)`
(`authority=1`), con `verified=1`, `stale=0` y `version` exacta. Además hay regla explícita:
`source ∈ {"calculator","calculadora"} ∧ ¬derived_from ⟹ verified=False` (un cálculo sin insumos
verificados no se auto-certifica).

**Fuentes confiables** (`TRUSTED_SOURCES` en `hcma/_core/_sqlite_helpers.py`):
`{"calculator", "calculadora", "usuario", "ingeniero", "tabla"}`. **I11** (`_sqlite_schema.py`
triggers `facts_{chat,mcp,forecast,resp}_claimed_bi/bu`) bloquea que `chat:*`/`mcp:*`/`forecast:*`/
`resp:*` alcancen `verified=1`/`authority=1`.

---

## 2. Propuesta (a evaluar en esta rama): voto asimétrico ortogonal

Objetivo: recuperar la consolidación deducible a escala, **sin** STOP-AND-ASK por ítem y **sin**
que el canal del LLM pueda fabricar el umbral.

### 2.1 Reglas de voto

- **`+1` solo ortogonal al LLM.** Un `+1` solo lo emite (a) un **verificador no-LLM** cuyo predicado
  cerró sobre el artefacto real (no sobre el texto del agente), o (b) una **fuente preregistrada
  firmada**. El agente (`base`), el chat (`chat:*`) y los observados (`mcp:*`/`forecast:*`/`resp:*`)
  tienen **peso 0**: jamás suman `+1`, nunca se auto-promocionan (I11 intacto).
- **`-1` fuerte y asimétrico.** Una sola **contradicción verificada** (p. ej. `cross_check` con
  control de mutación que no cierra, o un fallo de sandbox en `lean_verifier`) veta la consolidación
  de esa key — sin requerir consenso. Es el análogo autónomo del veto que hoy solo existe como
  **I13 (denylist)** por revocación multi-firma humana.
- **Umbral de consolidación.** Un claim en cuarentena (`verified=0`) se promueve a `verified=1` cuando
  `#(+1) ≥ θ ∧ #(-1) = 0`, con `θ` configurable (p. ej. `θ=1` para deducible puro, `θ≥2` para
  contingente multi-fuente). El `+1` que proviene del *mismo* verificador no cuenta dos veces (anti-doble
  voto, espejo de `quorum_duplicate_noop` del Lean).

### 2.2 Encaje en el esquema actual (sin tocar `hcma/` todavía)

- **Cuarentena sobre `verified=0`:** los claims ya entran `verified=0`. La propuesta agrega un estado
  de *voto* por `(key, version)` (tabla nueva o subespacio, fuera de `facts`), que el **Monitor**
  (single-writer) actualiza; el agente nunca lo toca.
- **`cross_check` como primer verificador ortogonal cableable:** ya existe `architecture/scripts/
  cross_check.py` (dos caminos independientes + control de mutación). Su resultado "cierra / no cierra"
  es el `+1`/`-1` natural. Igual que `escribir_calculo`, la escritura del voto la haría el monitor, no
  el guest.
- **Sin STOP-AND-ASK por ítem:** el humano deja de aprobar cada resultado deducible; solo audita los
  `-1` (vetos) y los casos donde `#(+1) < θ` tras N verificadores (escalada acotada, no rutinaria).
- **Límite honesto:** los contingentes multi-fuente (`chat:*`/`mcp:*`) **siguen** exigiendo fuente
  preregistrada o STOP-AND-ASK; esta propuesta **no** reabre la auto-promoción de ese bucket (es el
  vector de ataque que cerró I11).

### 2.3 Qué NO cambia

El agente nunca escribe `verified=1`; `propuesta_write` sigue `base`/`0/0`. I11, I13 y
`TRUSTED_SOURCES` permanecen. El cambio es **solo** un camino adicional *del Monitor* para derivar
`verified=1` a partir de voto ortogonal + linaje válido + `-1=0`.

---

## 3. Impacto formal si el Monitor consolida por verificador no-LLM

Supuesto: el Monitor obtiene un camino nuevo `MonitorVerifyCommit` que promueve un claim `verified=0`
a `verified=1, authority=1` **solo si** `fuente ∈ VerifierSource ∪ TrustedSource ∧ _lineage_ok ∧ ¬veto`.

### 3.1 Triggers SQLite (`hcma/_core/_sqlite_schema.py`)

- **Intactos:** `facts_{chat,mcp,forecast,resp}_claimed_bi/bu` (I11) y `CHECK (authority=0 OR
  (verified=1 AND stale=0))` + `ux_auth` (I1). El agente sigue sin poder escribir `verified=1`.
- **A extender (defensa en profundidad):** un `CHECK`/trigger que impida `verified=1` con
  `fuente ∈ VerifierSource` y `derived_from` vacío (espejo DB de la regla Python
  `calculator ∧ ¬derived_from ⟹ verified=False`), para que un bypass del write-path no consolide un
  verificador sin insumos verificados.

### 3.2 `architecture/scripts/hcma_audit.py` (auditor independiente)

Hoy re-verifica **I1, I3/I4, I5/I6, I7, I9, I10** (+ ancla externa). **No** re-verifica I11 (lo hace
el trigger). Para darle respaldo independiente al nuevo camino habría que sumar:

1. **Chequeo I11 explícito:** `COUNT(verified=1 WHERE fuente LIKE 'chat:%' OR 'mcp:%' OR 'forecast:%'
   OR 'resp:%') = 0` (hoy es solo trigger, no auditor).
2. **Chequeo de linaje de verificador:** todo `verified=1` con `fuente ∈ VerifierSource` debe tener
   `derived_from` no vacío y cada insumo `authority=1 ∧ verified=1 ∧ stale=0` en la versión exacta
   (re-verificar `_lineage_ok` fuera del monitor).
3. **Chequeo de veto:** si existe el estado de voto `-1`, todo hecho con `-1` activo debe tener
   `authority=0` (un veto no puede coexistir con canónico).

### 3.3 Lean 4 (`spec/lean/HCMA.lean`)

El modelo actual ya tiene `Fact`, `trustedSource` (espejo de `TRUSTED_SOURCES`), `reservedNamespace`,
I1/I2/I3/I4 y los teoremas de quorum (0 `sorry` en el spec). Para el nuevo camino:

- **Predicado nuevo** `verifiedByVerifier f := f.source ∈ VerifierSource ∧ lineageValid f ∧ ¬vetoed f`.
- **Teorema a probar** `verifiedByVerifier f → authority f = 1 → verified f = 1` (el camino del
  verificador preserva I1).
- **Teorema a mantener** (espejo de `NoUntrustedCanonical`): `f.source ∈ UntrustedSource → authority f = 0`,
  ahora sobre `UntrustedSource ∪ {chat, mcp, forecast, resp}` **sin excepción** por voto.
- **Anti-auto-promoción:** reforzar que `AgentPropose` nunca produce `verified=1` y que solo
  `MonitorCommit`/`MonitorVerifyCommit` lo hacen, con `+1` ortogonal y `-1=0`.

### 3.4 TLA+ (`spec/tla/HCMA.tla`)

Hoy `MonitorCommit` deriva `v = IF s ∈ TrustedSource THEN 1 ELSE 0` y `a = v`; `AuthorityInvariant`
exige `authority=1 ⟹ verified=1 ∧ source ∈ TrustedSource`; `NoUntrustedCanonical` prohíbe canónico
con fuente no confiable. Para el nuevo camino:

- **Acción nueva** `MonitorVerifyCommit` con `v = 1` **sii** `s ∈ TrustedSource ∪ VerifierSource ∧
  lineageValid ∧ Cardinality(vetoes[k]) = 0`; `NoUntrustedCanonical` se re-escribe como
  `source ∉ TrustedSource ∪ VerifierSource ⟹ authority = 0`.
- **Estado nuevo** `vetoes : [Key → Set]` y acción `Veto` (un verificador que no cierra emite `-1`,
  idempotente y sin quorum — el `-1` es unitario, no requiere `≥ Quorum`).
- **Invariante a chequear con TLC:** `AuthorityInvariant'` (autoridad ⟹ verified ∧ fuente confiable/verificada
  ∧ sin veto) y **anti-replay de voto** (un verificador no cuenta dos veces), además de conservar I5/I8
  y el single-writer (a lo sumo una propuesta en vuelo).

---

## Referencias

- `docs/workshop_paper_hcma_architecture.md` §4–§5 (fuente normativa en-repo).
- Paper 3, *Expert intuition / Drosophila metaphor* — DOI `10.17605/OSF.IO/T92AY` (metáfora de implementación).
- `architecture/scripts/monitor_channels.py` (`AGENT_OPS` / `GOVERNANCE_OPS`).
- `architecture/scripts/monitor_facade.py::_op_proposal_write`; `architecture/scripts/_monitor_ops_memory_gov.py::_op_write_calculation` / `_op_promote_claim` / `_op_ratify_theorem`.
- `hcma/_core/sqlite_memory.py::write` (derivación de `verified`) y `_lineage_ok`; `hcma/_core/_sqlite_helpers.py::TRUSTED_SOURCES`.
- `hcma/_core/_sqlite_schema.py` (triggers I1/I11).
- `architecture/scripts/hcma_audit.py` (I1/I3/I4/I5/I6/I7/I9/I10 + ancla).
- `spec/lean/HCMA.lean` (I1/I2/I3/I4, `trustedSource`, `reservedNamespace`, quorum); `spec/tla/HCMA.tla` (`MonitorCommit`, `NoUntrustedCanonical`, `AuthorityInvariant`).
- `docs/formal_spec.md` (invariantes I1–I13 y transiciones T-Write/T-Promote).
