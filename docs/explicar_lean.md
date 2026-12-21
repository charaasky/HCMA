# Skill `explicar_lean` — ratificación NL ↔ formal (capa determinista)

**Estado:** implementado (determinista). La capa opcional por LLM es una propuesta **no verificada** (no implementada como auto-confiable).

## 1. Problema que resuelve

Un formalismo generado por un modelo (el spec Lean, escrito por Fable) **compila**, pero puede no
capturar la **intención** en lenguaje natural. "Compila ⇒ dice lo correcto" es la falla de
arXiv:2610.08144. Resolver esa ambigüedad automáticamente es **indecidible** (la ambigüedad
formal↔NL tiene complejidad SCI=∞).

HCMA no la resuelve: la hace **auditable y ratificable** por un humano, en su idioma. Es el mismo
patrón del resto del sistema: *el modelo propone, el humano ratifica*.

## 2. Decisión: dónde vive el skill

**En el host (dashboard de gobernanza), NO en la VM.**

| Razón | Detalle |
|---|---|
| La VM es la frontera **no confiable** | En Firecracker corre el agente/LLM; no puede ser la fuente de una herramienta de gobernanza |
| El spec vive en el host | `spec/lean/HCMA.lean` es parte del repo, auditado y content-addressed |
| La herramienta es **read-only y determinista** | Como `hcma_audit.py` / `lean_verifier.py`: parsea, no escribe, no llama a un LLM |
| Costo | `0` (O(n) sobre el archivo, sin red, sin modelo) |

**No es un skill del router semántico** (`router_skills.py`). Esos skills son declarativos
(`{inputs, formulas}`) y `execute_skill` los evalúa; `explicar_lean` es **procedimental** (parsea
un `.lean`). Si el router lo "usara", inyectaría una descripción al LLM y reintroduciría la
ambigüedad que queremos eliminar.

## 3. Spec (contrato)

Dado el nombre de una declaración (`theorem` / `def` / `axiom` / …) en `spec/lean/HCMA.lean`,
devolver, **sin LLM**:

- `nl`: la descripción en lenguaje natural (el comentario `--` que antecede a la declaración), y
- `enunciado`: la proposición formal exacta que Lean verifica.

La **ratificación** ("¿es eso lo que quise decir?") la da el humano; no la da el skill.

## 4. Impl

`architecture/scripts/lean_spec_audit.py` (stdlib, determinista):

```python
import lean_spec_audit as LA

LA.explicar_teorema("spec/lean/HCMA.lean", "T6_recall_puro_iff")
# -> {"kind", "nombre", "nl", "enunciado"}  |  None si no existe

LA.explicar_todos("spec/lean/HCMA.lean")   # -> lista de todas las declaraciones
```

CLI (capa de uso por defecto):

```sh
python3 architecture/scripts/lean_spec_audit.py --teorema T6_recall_puro_iff  # un teorema
python3 architecture/scripts/lean_spec_audit.py --list                          # nombres
python3 architecture/scripts/lean_spec_audit.py --json out.json                 # manifiesto content-addressed
```

Verificación: `python3 architecture/scripts/test_lean_spec_audit.py` (0 FAIL).

## 5. Ratificación humana (el output real)

El reporte (`--out-md`) lista, por declaración, (1) la intención NL, (2) el enunciado formal, y
(3) un casillero `[ ] ratificado · [ ] ambiguo · [ ] rechazado` con nota en el idioma del humano.
El manifiesto JSON (`--json`) es **content-addressed**: guarda `sha256(spec/lean/HCMA.lean)`, de
modo que la decisión queda atada a la versión exacta del spec.

El resultado de la decisión se persiste como hecho gobernado `spec_ratificacion:<teorema> =
{estado, nota, idioma, hash_lean}` vía la op humana **`ratificar_teorema`** (`GOVERNANCE_OPS`, fuente
dedicada `ratificacion:humano`, verified=1 authority=1): **solo el humano** ratifica; el agente no
puede (no puede invocar la op, y `spec_ratificacion:` es namespace reservado de escritura
— también bloqueado en `escribir_hecho`, `escribir_calculo` y `promover_claim`).

El monitor **re-computa el spec actual** (sha256 + nombres de declaraciones) y falla cerrado: no
acepta un teorema inexistente ni un `hash_lean` que no sea el vigente; para `estado=ratificado` el
`hash_lean` es obligatorio. La ruta del spec se configura con `HCMA_LEAN_SPEC` (por defecto,
`spec/lean/HCMA.lean`).

## 6. Capa LLM opcional (NO implementada como auto-confiable)

Explicar "formal → NL" con un LLM es una **traducción nueva**, con la misma ambigüedad del paper.
Si se agrega, es una **propuesta no verificada**: se muestra al humano y se ratifica, nunca se
auto-confía. No se incluye por defecto, y no se debe auto-traducir el NL (la traducción reintroduce
la ambigüedad). El *ground truth* es lo que el humano escribe en su idioma (ES/EN/…).

## 7. Límites

- No resuelve la ambigüedad (indecidible); la **flaggea y deriva a humano**.
- No prueba que el spec sea correcto; prueba que el spec es **auditable** y que su enunciado quedó
  emparejado con una intención NL que un humano puede aprobar o rechazar.
- No auto-traduce: el humano ratifica en su idioma, no el modelo.
- **La vigencia se valida al ratificar, no al leer** (pendiente, dictamen Fable 5.2): el monitor
  comprueba el `hash_lean` contra el spec del momento de la firma, pero aún no hay un consumidor
  (gate de CI) que derive, al leer, si una ratificación sigue vigente tras un cambio del `.lean`.
- **Circularidad del comentario `--`** (pendiente): el NL que acompaña cada teorema lo escribió el
  mismo modelo que generó el spec, así que ratificar contra él no rompe el círculo. Se mitiga
  capturando la intención humana *a ciegas* y mostrando tablas `#eval` (ver §8).

## 8. Estado de los hallazgos de Fable 5.2

**Cerrados** (dictamen Fable 5.2):
- E7 — `spec_ratificacion:*` solo lo escribe `ratify_spec` (guard en `write()` y `promote_claim()`;
  fuente dedicada `ratificacion:humano`).
- E6/E5 — el monitor re-computa el spec, rechaza teorema inexistente y `hash_lean` que no sea el
  vigente (obligatorio si `ratificado`); rechaza `idioma` inválido; el test ya no hardcodea el hash.
- E4/E9 — audit de axiomas honesto (`native_decide.ax_1_1` declarado) y sobre-afirmaciones Tether
  corregidas (“instancias concretas”, no “disjuntas por construcción”; espejo mantenido a mano).
  (#262) cierra del todo la disjunción: `policy_agent_gov_disjoint` demuestra
  `agentAllows op → ¬ governanceOp op` de forma general (12 ramas finitas), y `native_decide` queda
  eliminado de todos los teoremas (`T6_*` → `decide`).
- `ratificar_teorema` modelado como instancia de política (`governanceOp` + `policy_agent_cannot_ratify`).
- **Corrección #1** — extractor en Lean: enunciado *elaborado* (`#check`) + axiomas (`#print axioms`)
  + hash **por declaración** en `spec/lean/HCMA.declarations.json` (content-addressed + atestado en
  `MANIFEST.sha256`). El monitor valida contra el hash de la declaración, no del archivo: editar UN
  teorema invalida solo SU ratificación.
- **Corrección #2** — tablas de verdad `#eval` en el reporte (ratificables sin leer Lean) +
  `test_lean_differential.py`: diferencial Lean↔Python de `reservedNamespace`/`agentAllows`/
  `governanceOp`/`trustedSource`/`hitCobertura`/`gateDecision` (33 casos).
- **Mirror completo** — `agentAllows`/`governanceOp` en Lean ahora enumeran TODAS las ops de
  `monitor_channels.AGENT_OPS`/`GOVERNANCE_OPS` (12 + 47), y el test diferencial las verifica
  bidireccionalmente (59 ops × 2 = 122 casos + negativos). Cierra el residual de E9.
- **Corrección #5** — el reporte ordena `opaque`/`axiom`/`inductive`/`structure`/`def` PRIMERO
  (ahí vive el significado) y marca los teoremas triviales como `[derivado]` (67/87). El hash de un
  `def`/`inductive`/`structure` ahora incluye el CUERPO (no solo el tipo `#check`): editar la lista
  de ops de `governanceOp` cambia su hash. Cierra el límite cuerpo-vs-tipo.
- **Post-Fable (revisión de los 21 NL)** — Fable encontró 8 errores + 4 imprecisiones en los NL que
  propuse; corregidos. Además: el reporte ahora MUESTRA el cuerpo (`cuerpo`) de def/inductive/structure
  (el humano ve lo que firma); el parser ya no fusiona comentarios no contiguos (contaminación de
  encabezados de sección); NL para las 12 defs/tipos que destapó el parser + los 7 teoremas
  sustantivos. Resultado: 0 def/axioma/tipo sin NL; 17 corolarios sin NL por diseño.

**Pendientes** (todos requieren decisión tuya):

1. **Capturar la intención humana a ciegas** y rotular el `--` como propuesta del modelo (rompe la
   circularidad). — decisión de UX/flujo.
2. **Firmar la atestación** con la pubkey del validador (hoy `autor` es un string libre). — decisión
   de esquema de firma.
3. **Gate de vigencia en CI** + consumidor real de `spec_ratificacion:*` (qué declaraciones son
   obligatorias de ratificar). — decisión de política.

**Nota de alcance (honesta):** `ratificar_teorema` está modelado en Lean solo como *instancia de
política* (`governanceOp`/`agentAllows`). La **semántica** del hecho (`ratify_spec` escribe un
canónico `spec_ratificacion:*` con validación de hash) **no** está formalizada en Lean todavía.

## 9. Diseño de los 3 pendientes (1B/2B/3A)

### 1B — `origen` como campo (IMPLEMENTADO)
- Manifiesto: campo `nl_origen: "modelo"` (todo el `--` es del modelo).
- Se quitó el prefijo `[propuesta modelo]` del texto (40 comentarios): el NL queda como "la intención".
- El reporte renderiza `origen: modelo`. **No rompe la circularidad** (solo higiene/auditabilidad).

### 3A — gate de presencia (IMPLEMENTADO)
- `architecture/scripts/ratification_coverage.py --db <store>`: exige, para TODAS las declaraciones
  con significado (`opaque`/`axiom`/`inductive`/`structure`/`def`, hoy 64 tras #103), un
  `spec_ratificacion:<nombre>` con `estado=ratificado` y `hash_lean == hash` actual. Exit 1 si falta
  o está stale. `--include-sustantivos` suma los teoremas con `derivado: false` (total DINÁMICO desde
  `HCMA.declarations.json`, NO el conteo fijo 74 viejo). Es PRESENCIA, no fidelidad. Host-side.
- Nuevo (2B): `--export SNAP` (vuelca el payload completo firmado) y `--check-snapshot SNAP
  --pubkeys ...` (re-verifica presencia + vigencia + firma contra pubkeys autorizadas).

### 2B — firma de la atestación (IMPLEMENTADO, default ML-DSA `mldsa44`)
- `autor` = usuario validador registrado (`pubkey:<autor>`); nuevo campo `firma` obligatorio.
- Mensaje canónico: `canon({teorema, hash_declaracion, estado, idioma, nota, autor})` con dominio
  `spec_ratificacion` (`multisignatures.message_ratification`/`sign_ratification`/`verify_ratification`).
- El monitor (`_op_ratify_theorem`) exige pubkey registrada + firma válida (fail-closed).
- CLI `architecture/scripts/sign_ratification.py` (`--generar-clave` + firma). Esquema: `HCMA_SIGNATURE_SCHEME`
  (default `mldsa44`; el docstring de `sign_ratification.py` lo menciona, `signature_scheme` lo fija).
- **Clave OFFLINE dedicada (Opción B, #205):** `sign_ratification.py` es 100 % CLI fuera de banda
  (recibe `--priv`, nunca habla con `hcma-signer.service`). La clave a registrar en
  `HCMA_RATIFY_PUBKEYS` debe ser un par **offline dedicado**, distinto de las claves gestionadas por
  `hcma-signer` (que solo firma votos del quórum web).
