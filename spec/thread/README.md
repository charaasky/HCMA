# Thread — esquema de sesión cerrada (E-scope, fase 1)

**Estado:** borrador v0.1 (materialización inicial; pendiente de validar semántica con el diseño).

Materializa el "esquema de sesión cerrada" (#2) del diseño E-scope: una **sesión cerrada** es la
unidad experimental inmutable y sellada por hash que vincula el diseño, los perfiles, el registro
de claims y el ground truth **antes** de correr, de modo que modificar claims tras ver resultados
sea detectable.

## Entidades

| Entidad | Campo clave | Notas |
|---|---|---|
| `Profile` | `profile_id`, `role` | participante (modelo/persona) |
| `ClaimRegistry` | `scope`, `claim_ids` | registro de claims con **alcance declarado** |
| `Claim` | `claim_id`, `claim_seed_id`, `drift_policy` | claim con política de drift |
| `GroundTruth` | `truth_id`, `hash` | ground truth con hash (integridad) |
| `Schedule` | `arms[]` | calendario de brazos/condiciones |
| `DesignParams` | `registry_scope`, `blocking_arm` | los **2 factores obligatorios** |

## Factores obligatorios

- `registry_scope` (3 niveles): `global` | `partial` | `none`.
- `blocking_arm` (2 niveles): `blocked` | `unblocked`.

## Los 13 invariantes

**5 estructurales (JSON Schema)** — `sesion_cerrada.schema.json`:
1. `registry_scope` ∈ {global, partial, none}.
2. `blocking_arm` ∈ {blocked, unblocked}.
3. Campos requeridos presentes (`session_id`, `status`, `design`, `claims`, `seal_hash`).
4. `claim_seed_id` no vacío.
5. `drift_policy` ∈ {reject, allow, quarantine}.

**8 vía validador (cross-object / temporales)** — `sesion_cerrada.py`:
1. **Consistencia de `claim_seed_id`** — claims con el mismo `claim_seed_id` deben tener el mismo `statement` (o un mismo `derived_from`).
2. **Aislamiento entre celdas** — un claim solo puede derivar (`derived_from`) de claims de la MISMA celda (`registry_scope` × `blocking_arm`).
3. **Propagación de contaminación** — si un claim es `contaminated`, sus descendientes (`derived_from`) también.
4. **Hash del ground truth** — el `hash` debe coincidir con el contenido declarado del truth.
5. **Alcance del registro** — `registry.scope` debe coincidir con `design.registry_scope`, y `claim_ids` debe respetar el alcance (`none`=vacío, `global`=todos, `partial`=subconjunto estricto no vacío), sin referencias colgantes ni duplicados.
6. **Sello de cierre** — con `status == "closed"`, `seal_hash` debe ser el sha256 del contenido canónico (sin `seal_hash`/`status`).
7. **Monotonicidad del schedule** — los timestamps de `arms` no decrecen.
8. **Integridad de perfiles** — `profile_id` únicos y toda referencia a perfil existe.

## Supuestos que hay que confirmar (borrador v0.1)

- Los **valores exactos** de `registry_scope` (3) y `blocking_arm` (2) son nombres provisorios; su
  **semántica ya está definida**: `registry_scope` = `none`→nada registrado, `global`→todos,
  `partial`→subconjunto estricto no vacío (invariante 5).
- `drift_policy` ∈ {reject, allow, quarantine} es provisorio.
- El `hash` del ground truth se asume `sha256` hex de 64 chars.
- La "celda" = `(registry_scope, blocking_arm)`; el aislamiento se chequea por `derived_from`.
- La "sesión cerrada" se sella con `sha256(canonical(session sin seal_hash/status))`.

## Generador (`generador.py`)

`generar(design, ...)` produce una sesión cerrada **válida y sellada** para los 2 factores. La convención
provisoria de alcance del registro es:

- `registry_scope=global` → registra **todos** los claims.
- `registry_scope=partial` → registra un **subconjunto** (claims de índice par).
- `registry_scope=none` → registra **ningún** claim (`claim_ids=[]`).

Es determinista (mismo `seed` ⇒ mismo `seal_hash`), lo que lo hace apto para poblar el dataset y para
el round-trip `generador → validador → tamper → detección` (ver `python3 generador.py`).

## Filtro (`filtro.py`) — determinista vs juez LLM

Criterios del filtro (#3): dado un `statement` (claim) y un `content` (ground truth), `evaluar(...)`
devuelve `{"verdict": accept|reject|quarantine, "score", "variant", ...}`.

- **`determinista`** (offline): igualdad normalizada + Jaccard de tokens de contenido.
  - Blind spots conocidos: NO detecta sustitución de un token (París→Madrid) ni negación — ambos dan
    Jaccard alto → `accept`. Y "sin solapamiento" → `reject`, aunque lo correcto sería `quarantine`.
- **`juez_llm`** (OpenRouter vía `llm_config`): el LLM devuelve JSON con `verdict`/`score`/`justificacion`.
  - Sin key → `quarantine` fail-closed (no hace llamadas).

**Piloto (batería de 6 pares, `openai/gpt-4o-mini`):** determinista 3/6, juez LLM 4/6. El juez capta
los dos casos semánticos duros (sustitución y negación) que el determinista pierde. Las dos "fallas"
del juez (#3 "París es una ciudad francesa"→`accept`, #6 "capital de Italia"→`reject`) son
**ambigüedad de la taxonomía** `accept/reject/quarantine` para afirmaciones verdaderas pero no iguales
al ground truth, no errores claros. Ver `run_filtro.py`.

## Cómo probarlo

```bash
python3 spec/thread/test_sesion_cerrada.py   # 17 checks: esquema + generador
python3 spec/thread/generador.py             # demo round-trip + tamper
python3 spec/thread/test_filtro.py           # filtro determinista (offline)
python3 spec/thread/run_filtro.py            # batería determinista vs juez LLM (requiere key)
```
