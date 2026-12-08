# Diseño: alias_proposer (embeddings offline → alias ratificados)

Borrador de diseño · 8 de diciembre de 2026 · **verificado contra el código** (grep + lectura) el 2026-12-08.

## 1. Objetivo y no-objetivos

**Objetivo.** Mejorar la cobertura del recall léxico de HCMA (hoy "can" no encuentra `color_perro`,
"dog" tampoco) **sin tocar la puerta determinista ni los invariantes**.

**No-objetivos.**
- No reemplaza ni complementa en línea la puerta de recall (`hcma_recall.py`).
- No decide si un hecho existe ni su autoridad.
- No es un RAG ni busca texto por similitud en tiempo de consulta.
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

- **Fase 0.** Construir la medición de `RECALL_PURO` incorrecto sobre un conjunto etiquetado, medir
  A0 y congelar el conjunto. Agregar el test de aislamiento de candidatos (M7) y el test de
  invalidación de alias por revocación/reemplazo de clave.
- **Fase 1, modo sombra.** El proponente genera candidatos que nadie ratifica. Solo se mide M3.
- **Fase 2.** Ratificación humana con `create_alias` y medición de A2 contra A0 y A1.
- **Fase 3.** Decidir si se habilita, con los resultados escritos y las limitaciones declaradas.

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
