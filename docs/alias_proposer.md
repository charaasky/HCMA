# Diseño: cobertura semántica sin tocar el gate — A) alias_proposer, B) `NO_HIT` semántico

Borrador de diseño · 8 de diciembre de 2026 · **verificado contra el código** (grep + lectura) el 2026-12-08.

> Dos módulos **opcionales, apagados por defecto**, que corren **antes** (A: ratificación humana) o
> **después** (B: ruta `NO_HIT`) de la decisión del gate, nunca dentro de ella. Por eso no reabren
> los papers. §1–§7 describen A; §8b describe B; §9–§11 cubren ambos.

## 1. Objetivo y no-objetivos (módulo A — alias ratificados)

**Objetivo.** Mejorar la cobertura del recall léxico de HCMA (hoy "can" no encuentra `color_perro`,
"dog" tampoco) **sin tocar la puerta determinista ni los invariantes**.

**No-objetivos de A.**
- No reemplaza ni complementa en línea la puerta de recall (`hcma_recall.py`).
- No decide si un hecho existe ni su autoridad.
- A no es un RAG ni busca texto por similitud en tiempo de consulta: A solo **propone alias** que un
  humano ratifica fuera del camino de consulta. La búsqueda por similitud en tiempo de consulta es
  la alternativa **B** (§8b).
- No afirma ninguna mejora sobre los resultados de los papers (ver §8).

## 2. Principio

El embedding **propone**, un humano **ratifica**, y la puerta **solo lee alias ratificados**. Un
candidato nunca influye en una respuesta antes de ser ratificado. Así la precisión de la puerta
depende de la ratificación y no del modelo, y el invariante "lo no verificado no se autopromueve"
se conserva.

## 3. Flujo

1. Un proceso **batch** (nunca en el camino de consulta) lee las claves canónicas visibles según el
   alcance y los `surface` strings observados en el uso.
2. El modelo de embeddings calcula candidatos `surface → clave canónica` y filtra por umbral,
   margen sobre el segundo candidato y las reglas de §5.
3. Cada candidato se guarda como propuesta **unverified**, fuera de lo que indexa el recall (ver
   §5, "Candidatos fuera del recall"), con metadatos (clave destino, similitud, identificador y
   hash del modelo, versión del índice), y queda registrado en la cadena de hashes.
4. Un humano revisa la cola en el dashboard y aprueba o rechaza.
5. **Aprobar es llamar a `create_alias`**, la operación de gobierno que ya existe (`GOVERNANCE_OPS`,
   solo humana). Materializa `alias:<surface>`, que es lo que la puerta ya sabe leer.
6. Un rechazo registra el par `(surface, destino)` en una lista para no volver a proponerlo.

## 4. Dónde corre

- Fuera del camino de consulta, como tarea batch **apagada por defecto** (`HCMA_ALIAS_PROPOSER=off`).
- Modelo de embeddings **local y sin red**. La infraestructura de inferencia CPU en el guest (Fase
  3.5: `llama-server` + pesos como segundo disco + forwarder vsock) ya existe, así que un modelo de
  embeddings chico puede correr ahí sin exigir el modo GPU. Si fuera externo, se rige por la
  política de salida existente y **nunca** se le envían hechos secret.
- Las bibliotecas de embeddings van en un **extra opcional** (como el extra `full` de hoy) y en un
  proceso aparte, para que el núcleo siga siendo stdlib-only.
- El índice vectorial es un dato derivado: se reconstruye desde el store y se descarta si el store
  cambia de versión.

## 5. Reglas de seguridad

> Nota de consistencia: §3 (paso 3) dice que los candidatos viven **fuera** de lo que indexa el
> recall, y §5 ("Candidatos fuera del recall") lo exige como **prueba** (M7). Si una cambia, la otra
> cambia con ella.

- **Alcance.** Un alias privado nunca se propone ni materializa fuera del alcance de su dueño. Un
  alias público solo puede apuntar a una clave pública.
- **Entidades.** Se rechaza un candidato que mapee un surface a más de una clave canónica o que cruce
  bloques de entidad ("caballo de san martin" vs "caballo de delaware").
- **Borrado.** No se proponen alias hacia claves revocadas (`revocado:*`). Si se revoca una clave,
  sus alias se invalidan en cascada por linaje. **Con prueba de regresión**: revocar o reemplazar
  una clave deja sin efecto sus alias (la consulta ya no resuelve al hecho obsoleto).
- **Ambigüedad.** Si el margen entre el primer y el segundo candidato es bajo, el sistema se abstiene.
- **Entrada no confiable.** Los surface strings vienen de contenido de usuarios; antes de mostrarse
  al revisor pasan por el escaneo del Memory SOC (directivas de prompt, Unicode invisible, secretos).
- **Transparencia de resolución.** Toda respuesta que se resolvió por un alias declara el mapeo
  (p. ej. «interpreté 'can' como `color_perro`»), tanto en `RECALL_PURO` (template) como en
  `HIT_CONTEXTUAL` (contexto inyectado). Un mapeo malo queda detectable por el usuario, no silencioso.
- **Volumen.** Se limita la cantidad de propuestas pendientes para no saturar la cola de revisión.
- **Reproducibilidad.** Se registran modelo, versión, hash de pesos, semilla y versión del índice en
  los metadatos de cada candidato.
- **Candidatos fuera del recall (verificado, hueco real).** Hay **dos** índices FTS en
  `sqlite_memory.py`: `facts_fts` (solo `authority=1`) y `facts_fts_claimed` (todo `verified=0`).
  Un `alias_candidate:*` guardado como hecho claimed caería en `facts_fts_claimed` y llegaría al LLM
  vía `claimed_block` (HIT_CONTEXTUAL atribuido). Por eso el candidato debe excluirse de **ambos**
  índices: o un trigger que excluya `alias_candidate:%` de `facts_fts_claimed`, o una tabla aparte
  fuera del FTS. Se prueba con una consulta que coincide con un candidato y debe dar `NO_HIT`.
- **Prefijo (verificado, no es el riesgo).** Todo el código usa `alias:` **con dos puntos**
  (`LIKE 'alias:%'`, `substr(...s+":")`, `RESERVADOS_AGENTE` `"alias:"`). `alias_candidate:` (guion
  bajo) no colisiona con ninguna de esas comprobaciones. El riesgo de fuga no es el prefijo, es el
  índice FTS de claims.

## 5b. Qué puede salir mal al recuperar un dato (riesgos y qué los cubre)

| # | Riesgo | Qué lo cubre | Residual |
|---|---|---|---|
| 1 | **Alias equivocado → respuesta falsa y segura.** "gato" mapeado a `color_perro` da `RECALL_PURO`: respuesta por template, sin LLM que la matice. Es el peor caso. | Ratificación humana (§6), abstención por ambigüedad (§5), M2, **transparencia de resolución** (§5) | Un revisor puede aprobar algo malo; por eso M2 y la transparencia, no solo la ratificación |
| 2 | **Polisemia.** "banco", "gato" (animal/herramienta), "can" (verbo/sustantivo en inglés): mapeo plausible pero incorrecto. | Abstención por margen bajo (§5), negativos adversariales en el conjunto de M2 (§7) | El embedding no desambigua por contexto de uso; la ratificación debe ver ejemplos de uso |
| 3 | **Alias viejos.** Clave revocada/reemplazada con alias vivo → consulta llega a hecho obsoleto. | Invalidación en cascada por linaje **con prueba de regresión** (§5, Fase 0) | Ninguno si la prueba pasa; sin la prueba es un supuesto |
| 4 | **Fuga de alcance.** El surface sale del uso de una persona; un alias público podría revelar vocabulario de datos privados. | Regla de alcance (§5): alias privado nunca sale de su dueño; alias público solo apunta a clave pública | El surface en sí (la palabra) de un alias público es visible; no debe derivarse de hechos privados |
| 5 | **Cansancio del revisor.** Con muchos candidatos, aprobar se vuelve rutina y "ratificado por un humano" se degrada sin que nada falle. | Límite de volumen (§5), **M4 por revisor** (aprobaciones y tiempo) | Es una degradación silenciosa; M4 la hace observable, no la impide |
| 6 | **Respuestas distintas entre usuarios o en el tiempo.** Con alias privados, dos usuarios obtienen respuestas distintas a la misma consulta. | No es error: M6 (determinismo dado el mismo set de alias ratificados) + transparencia de resolución lo hacen explicable | Hay que poder explicarlo, no evitarlo |

## 6. Ratificación (verificado)

La ratificación **ya existe** y es humana. Verificado en el código:

- `create_alias` está en `GOVERNANCE_OPS` (`monitor_multiplex.py`), y el canal vsock del agente solo
  acepta `AGENT_OPS`. El agente **no** puede llamar `create_alias` ni `escribir_hecho`.
- `propuesta_write` (op del agente) además rechaza el namespace reservado `alias:`
  (`monitor_facade.RESERVADOS_AGENTE`). Doble bloqueo.
- El backfill (`backfill_alias.py --confirm`) escribe `create_alias` por el **socket de gobernanza**
  (`/run/hcma/gobernanza.sock`) con `verified=True` — confirmación humana, no auto-materialización.

**Consecuencia:** no hay que inventar un mecanismo de ratificación. El revisor ve el surface, la
clave destino, ejemplos de uso y la similitud, y aprueba llamando a `create_alias` (que materializa
`alias:<surface>` con `verified=True`), o rechaza. Para un solo usuario la ratificación es directa y
queda auditada en la cadena de hashes. El cuórum es opcional: un alias mal ratificado degrada
**precisión**, no seguridad en sentido estricto.

## 7. Qué se mide (borrador de pre-registro)

**Brazos.**
- **A0**: sin alias generados (estado actual).
- **A1**: alias escritos a mano por una persona.
- **A2**: alias del proponente, ratificados por un humano.

**Conjunto de consultas.** Etiquetado e independiente del proponente, congelado antes de ejecutar.
Incluye paráfrasis, sinónimos, multilingüe y negativos adversariales: misma categoría con otra
entidad ("gato" vs "perro"), antónimos e hiperónimos.

**Métricas.**
- **M1, cobertura**: fracción de consultas con intención válida que pasan de `NO_HIT` a una respuesta
  correcta (`RECALL_PURO` o `HIT_CONTEXTUAL`).
- **M2, `RECALL_PURO` incorrecto**: tasa de respuestas puras que apuntan a una clave que no
  corresponde, medida sobre los negativos. Es la métrica que protege la precisión de la puerta. Hoy
  esa afirmación es **cualitativa** (una propiedad de la puerta léxica, comprobada en
  `test_hcma_recall.py` con el bloque "léxico, no semántico") y no una tasa medida, así que la
  medición **se construye antes de activar nada**.
- **M3, calidad del proponente**: proporción de candidatos aprobados y motivos de rechazo por tipo.
- **M4, carga humana y aprobación automática**: candidatos por cada 100 hechos, tiempo de revisión,
  y —por revisor— cuántos candidatos aprobó y en cuánto tiempo, para detectar aprobación
  rutinaria/automática (cansancio del revisor).
- **M5, regresión**: la batería B0–B3 y la suite de fallas (`faults.py`, `redteam.py`), que miden
  integridad y no recall, deben dar resultados idénticos con el módulo activo. Los tests de
  conformidad de Lean deben seguir pasando.
- **M6, determinismo**: misma entrada y mismos alias ratificados producen la misma respuesta (se
  compara un hash de las salidas).
- **M7, aislamiento de candidatos**: una consulta que coincide con un candidato pero no con un alias
  ratificado devuelve `NO_HIT`, y solo `create_alias` cambia la respuesta.

**Criterios.** Los umbrales (por ejemplo, el margen de no inferioridad de M2 de A2 frente a A0) se
fijan antes de ejecutar y se registran. Se reportan N e intervalos de Wilson.

**Desviaciones.** Cualquier cambio posterior al registro se documenta en `docs/DEVIATIONS.md` y los
resultados obtenidos después se rotulan como exploratorios.

## 8. Qué no se afirma

No se afirma que el módulo mejore el TRE ni ninguna cifra de los papers. Esos resultados describen
la configuración sin alias generados. Con el módulo apagado, esa configuración no cambia.

## 8b. Alternativa B: embeddings solo en la ruta `NO_HIT` (contexto semántico advisory)

> Módulo **distinto** de A (alias). Garantías distintas, métrica de fallo distinta. Se documenta
> acá porque comparte el criterio de no tocar el gate; si se implementa, probablemente merezca
> archivo propio.

### 8b.1 Qué resuelve y qué no

- **Resuelve** el caso que A no puede: una consulta genuinamente nueva, que ningún humano ratificó
  como alias, y que el gate léxico manda a `NO_HIT`. En vez de ir al LLM «a ciegas», se le ofrecen
  hechos semánticamente cercanos **como contexto atribuido**.
- **No resuelve** cobertura determinista: el resultado es siempre **advisory** (responde el LLM,
  atribuido, nunca como canon). Nunca produce `RECALL_PURO`.
- **No toca el gate.** El embedding corre **después** de que `hcma_recall.resolve` decidió
  `NO_HIT`. `RECALL_PURO` y `HIT_CONTEXTUAL` siguen exactamente iguales; T6 intacto por construcción.

### 8b.2 Dónde se engancha (verificado en `llm_gateway.chat_completions`)

Hoy `NO_HIT` tiene **tres** sub-casos en el gateway, y B solo toca el último:

| Sub-caso de `NO_HIT` | Qué hace hoy | B |
|---|---|---|
| `hechos` no vacío, `tier=verified` (hechos «relevantes» por solapamiento léxico parcial) | inyecta `context_block` | **sin cambio** |
| `hechos` no vacío, `tier=claimed` | inyecta `claimed_block` | **sin cambio** |
| `hechos` vacío (ningún solapamiento léxico) | inyecta `no_memory_block` (guardia de privacidad: «no adivines datos personales») | **acá**: buscar por embeddings; si hay candidatos que pasan los filtros, inyectar un bloque nuevo `semantic_block` (atribuido, marcado como *semántico, no léxico*); si no, `no_memory_block` como hoy |

Es decir: B solo actúa cuando el léxico **no encontró nada**. No compite con `context_block` ni
`claimed_block`; los complementa en el hueco donde hoy el LLM no recibe memoria.

### 8b.3 Colapso de versiones: ya está resuelto en escritura (verificado)

La cautela del Paper 4 (un reranker semántico se desploma a 0,432 con distractores plausibles pero
desactualizados) **no aplica si B busca solo sobre `authority=1`**. Verificado en `sqlite_memory.py`:
el índice parcial `ux_auth` garantiza una sola versión `authority=1` por clave, y el trigger
`facts_fts_ai` solo indexa `authority=1`. El colapso de versiones es **en escritura**, no en lectura.

Consecuencia: B **no** implementa colapso. Indexa en el índice vectorial únicamente hechos
`authority=1 AND stale=0` (la misma proyección que `facts_fts`), y descarta el índice si el store
cambia de versión. Un hecho obsoleto no puede ser candidato porque no está en el índice. Esto es
exactamente lo que el Paper 5 (BM25 + DPR componible con gobierno temporal) ya argumenta: el
recuperador denso propone, el gobierno de versiones (hecho en escritura) decide qué es candidato.

**Firma de invalidez del índice (implementado).** El índice vectorial cacheado se invalida con
`MAX(seq)` de `facts_log` (AUTOINCREMENT, monótono), **no** con `MAX(version)` de `facts`: el `seq`
cambia en cada op (`write`/`delete`/`restore`/`stale`), mientras que `version` solo cambia en INSERT
(`restore()` es un UPDATE y no movería `MAX(version)`). Así un hecho revocado desaparece del índice
aunque el servicio siga vivo. El cache es **por usuario** (no un solo slot) y cada request captura
el índice dentro del lock, para no reconstruir al alternar usuarios ni cruzar el índice de otro.

### 8b.4 Reglas de seguridad propias de B

- **Solo `authority=1`.** Nunca claims (`verified=0`), nunca stale, nunca `resp:*`/`forecast:*`/
  `chunk:*` sin decisión explícita. La proyección del índice vectorial es idéntica a `facts_fts`.
- **Alcance.** Misma regla que el recall léxico: público + privado propio (`u:<dueño>:`), aplicada
  **dentro** de la consulta al índice, nunca como post-filtro.
- **Umbral y margen.** Solo se inyectan candidatos por encima de un umbral de similitud fijado
  antes de medir; si el margen entre primero y segundo es bajo, se inyectan ambos marcados como
  ambiguos, o ninguno (decisión de diseño a pre-registrar).
- **Egreso.** Los candidatos pasan por la **misma** política de egreso que `context_block`
  (`secret` nunca sale a proveedor externo; `personal` opt-out). B no abre un camino nuevo de fuga.
- **Inyección.** El texto inyectado es contenido del store que ya pasó por el Memory SOC al
  escribirse; B no agrega superficie nueva, pero **tampoco la reduce**: hereda la de `context_block`.
- **Transparencia.** El bloque dice explícitamente que los hechos se seleccionaron por similitud
  semántica, no por coincidencia léxica, y el LLM debe tratarlos como *posiblemente no relacionados*.
- **Apagado por defecto** (`HCMA_SEMANTIC_NOHIT=off`). Con B apagado, el gateway hace exactamente
  lo de hoy.
- **Dependencias.** Mismo criterio que A: extra opcional, proceso aparte, núcleo stdlib-only. El
  modelo de embeddings puede correr en el guest (Fase 3.5) o en el host como proceso no-root.
- **Frontera de confianza (implementado).** El servicio dense corre como **UID dedicado `hcma-dense`**
  (no el del dashboard), lee el store read-only vía grupo `hcma-audit`, y expone un **Unix socket**
  con **SO_PEERCRED == UID del gateway** (`/run/hcma-dense/dense.sock`). El gateway pasa el usuario
  ya autenticado; un proceso local no puede elegir el `usuario` y saltar el scope. Sin red
  (`RestrictAddressFamilies=AF_UNIX`): el modelo es local. Límite documentado: el socket confía en
  el UID del gateway, así que cualquier código dentro del proceso del dashboard puede pedir el scope
  de cualquier usuario.

### 8b.5 Qué se mide (B tiene su propia métrica de fallo)

La métrica central de B **no es M2** (M2 protege `RECALL_PURO`, que B nunca produce). Es el análogo
advisory, y es justo lo que el Paper 4 midió como el fallo de los rerankers:

- **MB1, contexto erróneo inyectado**: fracción de consultas `NO_HIT` en las que B inyectó al menos
  un hecho de **otra entidad** o que **no responde** la consulta. Se mide sobre un conjunto etiquetado
  con negativos adversariales (misma categoría, otra entidad; polisemia).
- **MB2, contexto obsoleto inyectado**: fracción de consultas en las que B inyectó un hecho stale o
  superseded. **Esperado 0 por construcción** (8b.3); se mide igual como guardia de regresión, y si
  no es 0, es un bug del índice, no del diseño.
- **MB3, utilidad**: fracción de consultas `NO_HIT` con intención válida en las que la respuesta del
  LLM con `semantic_block` es correcta, vs con `no_memory_block` (A0 de B). Requiere juez o ground
  truth; es la única métrica de B que necesita evaluar la salida del LLM.
- **MB4, abstención**: fracción de `NO_HIT` en las que B no inyecta nada (umbral/margen). Alta
  abstención con MB1 bajo es el perfil deseado; abstención baja con MB1 alto es el fallo.
- **M5 y M6** (regresión e invarianza del gate): idénticos a A. Además: con B activo, la
  distribución de decisiones del gate (`RECALL_PURO`/`HIT_CONTEXTUAL`/`NO_HIT`) sobre el conjunto
  congelado debe ser **idéntica** a la de A0 (prueba de que B no toca el gate).

**Brazos de B**: B0 (`no_memory_block`, hoy) vs B1 (`semantic_block`). Independientes de A0/A1/A2;
se pueden medir A y B por separado y después combinados.

### 8b.6 A vs B: cuándo cada una

| | A (alias ratificados) | B (`NO_HIT` semántico) |
|---|---|---|
| Camino afectado | `RECALL_PURO` / `HIT_CONTEXTUAL` (vía alias) | solo `NO_HIT` sin hechos |
| Determinista | sí | no (advisory) |
| Humano en el loop | sí, por alias | no |
| Peor caso | falso `RECALL_PURO` (respuesta segura y falsa) | respuesta advisory con mal contexto, atribuida |
| Toca T6 | no | no |
| Colapso de versiones | heredado (alias apunta a clave; `authority=1` decide la versión) | heredado (índice = `authority=1`) |
| Métrica de fallo | M2 (`RECALL_PURO` incorrecto) | MB1 (contexto erróneo) + MB2 (obsoleto, esperado 0) |
| Re-abre papers | no | no |

Son complementarias: **B resuelve lo que A no puede** (consulta nueva sin alias) y **A resuelve lo
que B no puede** (respuesta determinista sin LLM). Juntas cubren el espacio sin tocar el gate.

### 8b.7 Lo que B no es

- No es un RAG sobre `chunk:*` (documentos). Eso sería otra ruta (el cortex) con otra superficie
  y otro análisis; queda **fuera** de B.
- No reemplaza `context_block`/`claimed_block` cuando el léxico sí encontró algo.
- No produce ninguna decisión determinista ni cambia `hcma_decision`.

## 9. Impacto en lo formal (verificado)

- **Invariantes I1–I13**: sin cambios, siempre que los candidatos se escriban por la vía normal del
  monitor y los alias los cree `create_alias`.
- **T6 en Lean no modela `resolve_alias`.** Verificado en `spec/lean/HCMA.lean` L533-561: T6 es
  `gateDecision (cob_key : Nat) (residuo : Bool)` — una función pura de cobertura+residuo, sin
  entrada de alias. La resolución de alias (`memory_context.resolve_alias`, hop 1) es un paso
  separado, determinista, testeado en Python (`test_alias_multipalabra.py`, `test_typed_aliases.py`),
  **no probado en Lean**. Esto se declara como **límite de conformance**: T6 garantiza la puerta,
  no la resolución de entidad.
- `docs/refinement.md`: agregar filas para `alias_candidate:*` (la puerta y el índice de claims
  nunca lo leen) y para la ratificación, con su prueba adversarial.

## 10. Plan por fases

**A (alias):**
- **Fase A0.** Construir la medición de `RECALL_PURO` incorrecto sobre un conjunto etiquetado, medir
  A0 y congelar el conjunto. Agregar el test de aislamiento de candidatos (M7) y el test de
  invalidación de alias por revocación/reemplazo de clave.
- **Fase A1, modo sombra.** El proponente genera candidatos que nadie ratifica. Solo se mide M3.
- **Fase A2.** Ratificación humana con `create_alias` y medición de A2 contra A0 y A1.
- **Fase A3.** Decidir si se habilita, con los resultados escritos y las limitaciones declaradas.

**B (`NO_HIT` semántico):**
- **Fase B0.** Congelar el conjunto de consultas `NO_HIT` etiquetado (con negativos adversariales y
  polisemia). Medir B0 (`no_memory_block`). Test de invarianza del gate (distribución de decisiones
  idéntica con B on/off).
- **Fase B1, modo sombra.** B calcula candidatos y los **registra** pero no los inyecta. Se miden
  MB1, MB2, MB4 sin tocar la respuesta.
- **Fase B2.** Inyección real (`semantic_block`) y medición de MB3 (B1 vs B0).
- **Fase B3.** Decidir si se habilita.

**Prerrequisito común (antes de A0/B0):** etiquetar el commit de cada paper (tags). Sin eso, la
frase «los papers describen la configuración de base» no es verificable por un tercero.

A y B son independientes: pueden avanzar en paralelo y medirse por separado antes de combinarse.

## 11. Supuestos verificados (contra el código, 2026-12-08)

Lo que antes estaba "sin comprobar" quedó verificado:

- `create_alias` es operación de gobierno (`GOVERNANCE_OPS`), solo humana; existe `test_alias_write_gate.py`.
- Los alias existen como mecanismo de primera clase: `create_alias`, `resolve_alias` (n-gramas
  multi-palabra), `alias_backfill.py` / `backfill_alias.py`.
- `FalseAcceptance=0` viene de `faults.py` + `redteam.py` (integridad), no del recall. La afirmación
  de recall es cualitativa y se prueba en `test_hcma_recall.py`.
- Hoy no existe ningún proponente por embeddings ni `alias_candidate:*`.
- El backfill materializa por el **socket de gobernanza** (humano), con `verified=True`.
- El agente **no** puede escribir `alias:*` (doble bloqueo: `GOVERNANCE_OPS` + `RESERVADOS_AGENTE`).
- El hueco real es el **índice FTS de claims** (`facts_fts_claimed`), no el prefijo ni la puerta léxica.
- T6 en Lean **no** contempla `resolve_alias` como entrada.

Verificado para B (2026-12-08):

- El colapso de versiones es **en escritura**: `ux_auth` (una sola `authority=1` por clave) +
  trigger `facts_fts_ai` (solo indexa `authority=1`). B hereda el colapso indexando la misma
  proyección; no lo implementa.
- `NO_HIT` tiene **tres** sub-casos en `llm_gateway.chat_completions`; solo el de `hechos` vacío
  (hoy `no_memory_block`) es el punto de enganche de B.
- Los candidatos de B pasan por la misma política de egreso que `context_block` (P0-D: `secret`
  nunca sale; `personal` opt-out).
