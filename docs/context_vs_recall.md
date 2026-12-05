# HCMA no extiende contexto: es recall determinista (y por qué importa)

**Estado:** nota de diseño — aclara una confusión recurrente ("¿HCMA aumenta la ventana de
contexto?") y compara HCMA con RAG, MemGPT y long-context nativo.
**Fecha:** 2026-12-05

## TL;DR

HCMA **no** extiende la ventana de atención del LLM. Hace algo distinto y más específico: un
**recall determinista y gobernado** que decide (sin el LLM) qué hecho exacto entra al prompt.
No es "recordar más", es "recordar bien y verificable".

## 1. Taxonomía: cuatro cosas distintas que se llaman "contexto"

| Concepto | Qué es | Quién lo limita |
|---|---|---|
| **A. Ventana de atención** | tokens que el transformer *atiende* en un forward pass (KV-cache, posicionales) | la arquitectura (O(n²)) |
| **B. Working set inyectado** | qué entra al prompt en un turno | vos / el retrieval |
| **C. Memoria externa + retrieval** | lo que se trae on-demand desde un store | el store + el retriever |
| **D. Compresión** | resumir el pasado (lossless = zstd/tokenización; lossy = LLM/embedding) | el compresor |

- HCMA / RAG / MemGPT actúan sobre **B y C** (curan qué entra en A). **No tocan A**.
- Long-context nativo actúa sobre **A** (y por eso es O(n²) o sub-cuadrático con trucos).
- "HCMA extiende el contexto" es un error de categoría: deja A igual y elige mejor B/C.

## 2. La tensión fundamental

```
determinismo / verificabilidad  ⟷  anchura de recall (semántica)
```

- Más **determinista y auditable** ⇒ más **estrecho** (HCMA: match léxico de keys, sin sinónimos).
- Más **semántico** ⇒ más **amplio** pero menos verificable *por qué* trajo eso (RAG con embeddings).
- Más **delegado al LLM** ⇒ más **flexible** pero más **alucinable** el propio paso de memoria (MemGPT).

HCMA eligió el extremo izquierdo **a propósito** (memory-first: "el LLM nunca decide si un hecho
existe"). No es una limitación, es el producto.

## 3. Qué hace HCMA exactamente (grounded en el código)

- Gate léxico determinista `hcma_recall.py`: `RECALL_PURO` (la key cubre la query y no sobra nada →
  respuesta por template, sin LLM), `HIT_CONTEXTUAL` (la key está cubierta pero la pregunta pide
  algo más → inyecta el hecho y el LLM asesora), `NO_HIT` (sigue el pipeline: cortex / LLM).
  Regla: `cob_key` de la key + `residuo`. **Sin** sinónimos, paráfrasis, entailment ni cruce de
  idioma ("perro" ≠ "dog") — ver README "Deterministic recall".
- El agente **propone**, el monitor **dispone**: `propuesta_write` siempre queda `unverified`; el
  monitor deriva `verified` / `authority` / `version` a partir de source + lineage. El agente nunca
  auto-promueve (ver `docs/containment_modes.md`).
- Cada hecho: procedencia + versión monótona + lineage + hash-chain (tamper-evident entre reinicios).

## 4. Matriz comparativa

| Dimensión | HCMA | RAG | MemGPT/Letta | Long-context nativo |
|---|---|---|---|---|
| Qué resuelve | recall **determinista** de hechos estructurados (key:value) | QA semántico sobre texto no estructurado | memoria jerárquica de sesión larga | razonamiento global sobre un corpus entero |
| Quién decide qué traer | gate léxico determinista (`hcma_recall.py`) | modelo de embeddings (top-k por similitud) | el LLM (function calls) | nadie: todo está ahí |
| Riesgo de alucinar el paso de memoria | **nulo** (el gate es código, no modelo) | medio (retrieval miss / drift) | alto (el LLM "recuerda" mal) | medio ("lost in the middle") |
| Verificabilidad / procedencia | **fuerte** (hash-chain + provenance + lineage + authority derivada) | débil (similitud opaca) | débil (sin ground-truth verificable) | nula (sin procedencia) |
| Auditabilidad | **alta** (cada hecho versionado + tamper-evident) | baja | baja | nula |
| Ante adversario (prompt injection / modelo hostil) | **fuerte** (el agente no auto-promueve) | débil (poisoning de chunks/embeddings) | débil (el LLM manipula su memoria) | débil (inyección sobre todo el contexto) |
| Anchura de recall | **estrecha** (léxico, sin sinónimos) | amplia (semántica) | amplia pero no confiable | total (todo visible) |
| Razonamiento global en un solo paso | **no** (solo ve el hecho exacto) | no | no | **sí** |
| Costo/latencia de recall | **cero tokens + gate local** | embedding + top-k | pasos de LLM extra | O(n²) o sub-cuadrático |

## 5. Cuándo conviene cada uno

- **HCMA** → cuando importa **la verdad gobernada**: audit trail, compliance, "el sistema no puede
  inventar", hechos con dueño/scope/quorum. El caso de uso no es "recordar más", es "recordar bien
  y verificable".
- **RAG** → QA abierto sobre corpora grandes no estructurados, donde el match exacto falla y la
  procedencia fina no es crítica.
- **MemGPT/Letta** → sesiones de agente largas donde el LLM debe *autogestionar* qué conservar,
  aceptando que puede equivocarse.
- **Long-context nativo** → tareas que exigen ver todo a la vez: comparar, resumir, razonar sobre la
  estructura completa, codebase-wide. Es el único que hace *razonamiento global* en un paso.

**No son excluyentes.** Una arquitectura seria los combina: long-context para el working set actual,
RAG para búsqueda semántica, MemGPT-style paging para estado de sesión, y **HCMA como la fuente de
verdad gobernada** (lo único que puede decir "esto es cierto y quién lo dijo").

## 6. Dónde HCMA gana y dónde NO (honestidad, sin overclaim)

**Gana (verificado en el código):**
- El paso de recall es **determinista y auditable** (`hcma_recall.py` + hash-chain). Ninguna de las
  otras tres lo garantiza.
- Ante un **modelo hostil**, el agente no puede inyectar autoridad ni decidir qué es un hecho
  (`propuesta_write` queda unverified; el monitor deriva todo).
- El claim correcto no es "más contexto": es *"el LLM nunca decide si un hecho existe → cero tokens
  + cero alucinación en recall puro"*.

**No gana (y no debería pretenderlo):**
- **Recuperación semántica** (sinónimos/paráfrasis). El gate es léxico por diseño; si necesitás
  "tonalidad" para "color", necesitás RAG *además*, no HCMA.
- **Razonamiento global en un solo paso.** HCMA no te deja ver el corpus entero de una; solo el hecho
  exacto. Para eso necesitás long-context o iteración.

## 7. El claim honesto (para el README / paper)

> **"El LLM nunca decide si un hecho existe → cero tokens + cero riesgo de alucinación en recall
> puro."**

No es "HCMA amplía la ventana de contexto". Es "HCMA reduce lo que entra al contexto a lo
estrictamente verificable, con procedencia". La ventaja es epistémica (verdad gobernada), no de
longitud.
