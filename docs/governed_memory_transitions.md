# Transiciones críticas de `GovernedMemory` — hipótesis y evidencia

`GovernedMemory` (`hcma/memory.py`) es un facade delgado sobre `HCMAMemorySQLite`
(`architecture/scripts/sqlite_memory.py`); el estado y las transiciones viven en el store. Este doc
fija, para cada transición crítica, la **invariante** que afirma y una **hipótesis falsable** de dónde
podría romperse, con el veredicto medido. Es evidencia, no diseño aspiracional: cada fila se puede
reproducir con los scripts al final.

## Transiciones críticas

| # | Transición | Invariante que afirma |
|---|---|---|
| T1 | `write` verified (supersede) | ≤1 `authority=1` por key (`ux_auth`); al escribir, invalida descendientes → baja el authority viejo → inserta el nuevo |
| T2 | `write` claim (`chat:`) | siempre 0/0 (trigger `facts_chat_claimed_bi`), nunca pisa un verified; dedup por `(key, author)` |
| T3 | `write` observed (`mcp:`) | 0/0, idempotente por contenido, stalea solo observados mcp previos |
| T4 | `promote_claim` | solo un claim `chat:*` promovible; `source='promocion:humano'`; sin auto-promoción |
| T5 | `delete` (revocación) | invalida clausura transitiva; tombstone `revocado:<key>` con `value_hash`; denylist deny-by-(key,value) + `intent` (supersede/relearn), sin cross-key |
| T6 | `restore` | marca el tombstone `stale` (reaprendible); **no** revive los hechos borrados |
| T7 | `retract` (migración) | stalea + `authority=0`; **invalida descendientes** (igual que write/promote); no es denylist |
| T8 | invalidación por linaje | escribir/promover un verified invalida sus descendientes (`_invalidate_descendants`) |
| T9 | scope (privado/público) | scope = prefijo de key (`u:<owner>:`) + filtro SQL, no propiedad por versión |

## Matriz de hipótesis y veredicto

| # | Hipótesis | Veredicto | Evidencia |
|---|---|---|---|
| H1 | dos writes verified concurrentes → exactamente una `authority=1` (sin split-brain) | ✅ se sostiene | `tests/transitions_hypotheses.py` H1 |
| H2 | dos claims anónimos (`author=None`) del mismo key+value colapsan en una fila | ⚠️ confirmado (comportamiento) | H2 |
| H3 | `promote_claim` confiere authority por etiqueta (`promocion:humano`), no por verificar el actor | ⚠️ research mode salta; ✅ full mode enforza | `tests/h3_h45_evidence.py` |
| H4 | over-block: un valor distinto pero textualmente similar (≥0.75) se bloquea | 🔴→✅ **arreglado** (deny-by-(key,value)) | `tests/transitions_hypotheses.py` H4 (ahora REFUTADA) |
| H5 | under-block: una paráfrasis del valor revocado se puede re-aprender | ⚠️ confirmado (cerrado por `intent='relearn'`) | `tests/test_denylist_intent.py` |
| H6 | `delete(A)` invalida B y C (clausura transitiva) | ✅ se sostiene | `tests/transitions_hypotheses.py` H6 |
| H7 | `retract(A)` **no** invalidaba el derivado B (linaje stale con B authority=1) | 🔴→✅ **arreglado** | `architecture/scripts/test_retract_lineage.py` |
| H8 | `restore(A)` deja `current(A)=None` y no revive/re-deriva | ℹ️ comportamiento | H8 |
| H9 | no hay transición “hacer privado”; queda la key pública y se agrega `u:owner:key` | ℹ️ diseño | H9 |

## Hallazgos que importan

### H7 — `retract` no invalidaba descendientes (arreglado)

`write` y `promote_claim` llaman `_invalidate_descendants`; `retract` hacía solo
`UPDATE facts SET stale=1, authority=0 WHERE key=?` (L975-990) y **no** propagaba. Un hecho derivado
(calculator/alias) quedaba `authority=1` con una dependencia retirada — el fallo exacto que el linaje
existe para impedir. **Fix:** `retract` invoca `_invalidate_descendants(key, cause_key=key)` **antes**
de stalear la key (el CTE parte de sus versiones `verified/stale=0`). Regresión:
`architecture/scripts/test_retract_lineage.py`.

### H3 — la promoción es “humana” por etiqueta, pero full mode la contiene

`promote_claim` otorga `authority` porque `source="promocion:humano"` ∈ `TRUSTED_SOURCES`, no porque
verifique que `author` sea humano.

- **Full mode**: el transporte (`monitor_multiplex._despachar`) aplica una allowlist positiva por canal;
  `promover_claim`/`promote_claim` están en `GOVERNANCE_OPS` y **no** en `AGENT_OPS`, así que el agente
  (socket vsock) recibe `denegado`. La contención es del **monitor**, no del store.
- **Research mode**: `GovernedMemory` expone `promote_claim` directamente (sin facade) → cualquier
  llamador promueve con `author` arbitrario. **Límite declarado: research mode no enforza gobernanza.**

### H4/H5 — el denylist es textual, no semántico (dos filos del mismo problema)

Umbral `SIMILAR_THRESHOLD = 0.75` sobre Jaccard de shingles 4-gram. Curva medida (revocando
`mi contraseña secreta es hunter2`):

| Variante | Jaccard | Resultado |
|---|---|---|
| exacto | 1.000 | bloquea |
| 1 char (`hunter3`) | **0.933** | **bloquea (over-block: valor distinto)** |
| 1 palabra (`contraseña`→`clave`) | **0.472** | **acepta (under-block)** |
| 2 palabras + sufijo | 0.227 | acepta |
| paráfrasis (mismo sentido) | **0.019** | **acepta (under-block)** |

No hay umbral que separe bien: subirlo bloquea valores legítimamente distintos (cambiar un carácter),
bajarlo deja pasar el mismo secreto re-dicho con otra palabra. Es la misma ceguera léxica del gate,
aplicada al borrado.

**Los embeddings no lo resuelven, y ordenan al revés de lo que la política necesita.** Medido con
MiniLM (`tests/h45_semantic.py`), coseno contra el valor revocado:

| Variante | Jaccard | coseno | Qué es en realidad |
|---|---|---|---|
| `…hunter3` | 0.933 | **0.925** | secreto **distinto**, texto igual |
| `la clave que uso es cazador2` | 0.019 | **0.676** | **mismo** secreto, reformulado |
| `el clima de mañana…` | 0.018 | -0.065 | otro tema |

El semántico juzga **más parecidos** dos secretos *distintos* con la misma estructura (0.925) que el
*mismo* secreto reformulado (0.676). Un umbral que bloquee el reformulado (≤0.676) también bloquea el
distinto (0.925) → over-block; uno que permita el distinto (>0.925) deja pasar el reformulado →
under-block. **La tensión es del modelo de revocación por valor, no de la métrica**: ningún
similarity (textual ni semántico) puede distinguir “el mismo secreto reformulado” de “un secreto nuevo
parecido”.

**Un router/ensemble entre las dos métricas tampoco lo resuelve** (`tests/h45_router.py`). Sobre 8 casos
etiquetados (revocado: `el usuario vive en Av. Siempre Viva 123`):

| Estrategia | Acierto |
|---|---|
| Jaccard ≥0.75 (actual) | 4/8 (50%) |
| coseno ≥0.80 | 5/8 (62%) |
| OR | 5/8 (62%) |
| AND | 4/8 (50%) |
| XOR | 5/8 (62%) |

Ninguna pasa de 62%, y el caso más difícil lo fallan **todas**: `…Siempre Viva 456` (dirección
distinta, misma estructura) tiene Jaccard 0.84 y coseno 0.88 → ambos bloquean (over-block), aunque es
un hecho **distinto**. La razón de fondo: no hay **oráculo** para rutear — no sabemos si el candidato es
“el mismo hecho” o “uno distinto parecido”, que es justo lo que la política necesita decidir. El router
mueve el error, no lo elimina.

**La salida real es cambiar el modelo**, no rutear métricas: (a) el **deny por key** ya existe (el
tombstone bloquea reaprender la MISMA key) y es la parte confiable; (b) la similitud por valor queda como
heurística *best-effort* para el caso cross-key y hay que declararla como tal; (c) si se necesita más,
exigir **autorización humana explícita** para reaprender una key revocada, en vez de confiar en
similitud.

**Implementado (2026-12-08):** la salida (a)-(c) ya está en `sqlite_memory.py`. El denylist pasó a
`deny-by-(key,value)` + `intent`: `intent='supersede'` permite un update legítimo de una key revocada
(nunca se bloquea), `intent='relearn'` rechaza una reformulación (mismo contenido, otro string), y se
**eliminó la comparación cross-key por valor** (una revocación de A no bloquea ni mezcla hechos de B).
H4 queda **refutada** en `transitions_hypotheses.py` (ya no over-block); H5 se cierra declarando
`intent='relearn'` (no por similitud). Gate de aceptación: `tests/test_denylist_intent.py` (4 criterios).
`intent` es **gobernanza-only**: `monitor_facade.request()` lo rechaza fuera del canal `gobernanza`
(el agente no puede declararlo; test `tests/test_intent_governance.py`).

**Memoización (aprender a diferenciar por key):** `record_intent`/`memoized_intent` guardan la
intención declarada en `intento:<key>` (hecho gobernado, mismo alcance). Solo `relearn` se
auto-aplica (conservador: bloquea, no permite): una key marcada `relearn` bloquea reformulaciones
futuras sin re-declarar. Una key **mixta** (declarada `supersede` y `relearn`) deja de auto-aplicarse
(preguntar). Test: `tests/test_intent_memoization.py`. Medición previa: `tests/bench_clarification*.py`.

## Comportamiento a documentar (no bugs)

- **H2**: dos claims anónimos (`author=None`, sin `meta.usuario`) del mismo key+value colapsan en una
  fila (`json_extract(meta,'$.usuario') IS NULL`). Con autor nombrado, no.
- **H8**: `restore` habilita reaprender pero no revive el valor ni re-deriva los descendientes
  invalidados por el `delete` (correcto para “derecho al olvido”; un llamador no debe esperar volver al
  estado anterior).
- **H9**: el scope es por key; “hacer privado” = escribir `u:<owner>:key` y retirar la pública. No hay
  transición in-place de visibilidad.

## Reproducir

```sh
python3 tests/transitions_hypotheses.py        # H1-H9 (research mode)
python3 tests/h3_h45_evidence.py               # H3 allowlist full-mode + curva Jaccard H4/H5
.venv-semantic/bin/python tests/h45_semantic.py  # H4/H5 con embeddings (ordena al revés)
python3 architecture/scripts/test_retract_lineage.py   # regresión H7
```

Nota: `tests/*.py` no está en `MANIFEST.sha256` (BASES = `architecture`, `hcma`, `spec`); los tests de
regresión de producto sí (`architecture/scripts/test_retract_lineage.py`).
