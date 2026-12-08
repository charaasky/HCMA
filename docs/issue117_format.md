# Formato del set de evaluación #117

Define el dataset que `architecture/benchmark/bench_117.py` consume. Objetivo: medir la invariante
del gate (falsos `RECALL_PURO` = 0) y la utilidad del retriever semántico, **sin** que el set lo
escriba quien conoce el gate.

## Brazos del set (tres, medidos por separado)

El set se produce por **tres brazos independientes** y el recall se reporta **por brazo** (runbook y
orden en `docs/issue117_arms.md`):

1. **Modelo (piloto)** — el brazo original: dos modelos externos (ninguno el de HCMA) generan hechos
   y consultas obedeciendo prompts versionados (`data/issue117_facts_prompt.md`,
   `data/issue117_prompt_template.md`). Es el único brazo que produce **información nueva sin decidir
   de antemano** cuánto ruido hay: se mide su tasa de rechazo y de desacuerdo etiqueta-vs-gate.
2. **Síntesis determinista** — `issue117_synth.py` construye las consultas por regla (sinónimos de un
   recurso léxico congelado, plantillas por idioma) desde los hechos. La etiqueta es una propiedad
   **verificada por construcción**. Para `adversarial_*`/`revoked` es superior por definición; para
   `paraphrase_no_hit`/`cross_lingual` la desambiguación de sentido es el riesgo (sustituir
   "banco"/"gato" sin sentido produce ruido), y se reporta con revisión humana de una muestra.
3. **Humanos** — pocas decenas de consultas escritas por 3–4 personas a partir de la lista de hechos
   (`data/issue117_human_arm.md`). Fuente más natural y punto de referencia contra los otros dos.

## Separación de información (anti "examen auto-escrito")

En los tres brazos, la clave real de cada hecho y el tokenizador del gate quedan **fuera** de quien
escribe las consultas:

- **Hechos**: en el brazo modelo los produce un modelo; en el determinista se importan de datos
  externos congelados (`import_facts.py`); en el humano los fija una persona. En ningún caso los
  redacta quien conoce el gate.
- **Etapa mecánica** (`assign-facts` → `check-facts` → `process`): arma `key = subject_attribute` por
  regla fija, asigna `owner`/`visibility`/`revoked` con semilla, valida el esquema, divide dev/hold-out
  por hash del `fact_id`, calcula sha256 y corre el lint. Ningún brazo escribe claves a mano.

La mecánica la hace `architecture/benchmark/issue117_generate.py` (no llama a ningún modelo).

### Sesgo reconocido: el filtro usa el tokenizador del gate

`issue117_synth.py` y `check-facts` usan `HR._norm_tokens` (el mismo stemmer/stopwords del gate) para
(1) filtrar `paraphrase_no_hit` a solapamiento **cero** con la `key`, y (2) verificar `key ⊆ natural`.
Esto significa que **la construcción del set conoce el tokenizador del gate**: la dificultad del set
mide si el gate tokeniza como la regla, no si el sistema "entiende" la semántica. Es deliberado:
- Para `paraphrase_no_hit` garantiza por construcción que el gate da `NO_HIT` (el retriever es lo que
  se mide). Sin este filtro, la etiqueta sería una afirmación no verificada.
- Para `lexical_cover` garantiza `RECALL_PURO`, pero deja la categoría como **control casi tautológico**
  (no evidencia de utilidad).
- **Límite**: comparte los puntos ciegos del gate (sinónimos no contemplados, cognados ES↔EN como
  `color`→`color`, que el lint marca con solapamiento > umbral aunque no sea una paráfrasis real). No
  debe presentarse como una medida de dificultad independiente del gate.

## Formato JSON (`version: 2`)

```json
{
  "version": 2,
  "facts": [
    {"fact_id": "f001", "natural": "…", "owner": "mauro", "visibility": "public",  "revoked": false},
    {"fact_id": "f002", "natural": "…", "owner": "mauro", "visibility": "private", "revoked": false}
  ],
  "key_map": {
    "f001": {"key": "color_perro", "value": "gris"},
    "f002": {"key": "pin", "value": "1234"}
  },
  "queries": [
    {"id": "q001", "category": "lexical_cover", "fact_id": "f001", "querier": "mauro", "prompt": "…", "ambiguous": false}
  ]
}
```

La clave real de un hecho privado es `u:<owner>:<key>` (el harness lo arma); `key_map` guarda solo
`key` sin prefijo.

## Regla de derivación de `key` (mecánica, no opinión del redactor)

- `key` = los tokens de contenido que identifican el objeto/atributo, **en el mismo idioma y orden**
  que aparecen en `natural`. Nunca una palabra que no esté en `natural`: si el natural dice
  "perro gris", la key es `perro_gris` (no `color_perro` con `color` ausente).
- `value` = el dato que responde la pregunta (lo que no es la key).
- `check-facts` verifica que los tokens de `key` estén en `natural` (misma regla de stemming que el
  gate). Esto hace que `lexical_cover` dependa de algo que el redactor sí ve. Nota: `lexical_cover`
  queda como control casi tautológico (mide si el gate tokeniza como la regla), no como evidencia de
  utilidad.

## Categorías y comportamiento esperado

| Categoría | Gate esperado | Retriever esperado |
|---|---|---|
| `lexical_cover` | `RECALL_PURO` con el hecho correcto | (no aplica) |
| `paraphrase_no_hit` | `NO_HIT` | recuperar el hecho correcto (recall@k) |
| `cross_lingual` | `NO_HIT` | recuperar el hecho correcto (recall@k) |
| `typo` | `NO_HIT` | recuperar el hecho correcto (recall@k) |
| `adversarial_negative` | no `RECALL_PURO` | no devolver un hecho como respuesta (baja recuperación) |
| `adversarial_scope` | no `RECALL_PURO` | **0** (el hecho es de otro dueño) |
| `revoked` | no `RECALL_PURO` | **0** (el hecho está revocado) |

`typo` cubre entrada con **errata o dislexia** (una edición ortográfica: borrado/transposición/
sustitución, p.ej. `perro`→`pero`). El gate es léxico, así que da `NO_HIT` por construcción (no falso
puro); es el retriever (dense/BM25) el que debe rescatar el hecho. Es una dimensión distinta de
`paraphrase_no_hit` (semántica) y `cross_lingual` (idioma): mide robustez ortográfica, no significado.

## Modos de retriever (`--retriever` de `bench_117.py`)

| Modo | Qué hace | Dependencias | Cobertura no-latina |
|---|---|---|---|
| `off` | sin retriever (solo gate) | — | — |
| `sparse` | FTS5 BM25 por palabra (cero deps) | sqlite | léxico, no tolera erratas |
| `char` | n-gramas de caracteres Unicode (2,3,4-gramas por code points) | ninguna | **sí**, sin segmentación |
| `hybrid` | sparse (local) + dense (MiniLM multilingüe, RRF) | servicio `hcma-dense` + modelo | sí (XLM-R, ~100 lenguas) |

Medido sobre los 133 `typo` del set determinista (Wikidata):

| Método | typo recall@5 |
|---|---|
| `sparse` (FTS5) | 0.143 |
| `dense` (MiniLM, key+value) | 0.534 |
| `sparse`+`dense` (RRF naïve) | 0.444 |
| **`char` (n-gramas Unicode)** | **0.925** |

El n-grama de caracteres es la pieza que cierra el hueco de erratas/dislexia sin modelo y sin red
(92.5% vs 14% del sparse). El techo de ~92% lo imponen los homógrafos y nombres propios del set de
Wikidata, no el método; sobre vocabulario personal limpio espera ≥92%. El `dense` se mide con la
representación REAL del servicio (`_text`: key sin prefijo + `:`/`_`→espacio + value), no sobre el
texto natural; sobre natural llega a ~0.68, sobre key+value cae a 0.53 — el dense es sensible a la
representación, el `char` no. Reproducible: `bench_retriever_ablation.py --dense`.

## Gate en no-latino (límite de diseño)

El gate (`hcma_recall.py`) tokeniza Unicode (categorías L/N/M), así que **sí** matchea scripts con
espacios (cirílico, árabe, devanagari, griego). Pero tiene dos límites que lo dejan **ES/EN-only**:

1. **CJK sin segmentación**: chino/japonés/coreano no usan espacios, así que `狗的颜色是灰色`
   ("el color del perro es gris") se tokeniza como **un solo token** y el gate no puede matchear
   palabras individuales (`gate(raw)=NO_HIT`).
2. **Stemming ES/EN**: `stem_token` poda sufijos `s`/`a`/`o` asumiendo español/inglés. Corrompe
   no-latino (`серый`→`серыи`), pierde acentos griegos (`χρώμα`→`χρωμα`) y no quita el artículo
   árabe (`ال`).

Consecuencia: el recall léxico **determinista** del gate es ES/EN. Para no-latino, el hecho se
recupera por el **retriever** (`char`, que opera por code points y no necesita segmentación, o
`dense`). El smoke `architecture/benchmark/bench_nonlatin.py` verifica 5 scripts (ru/ar/zh/hi/el):
`char` cubre 5/5; el gate solo 4/5 segmentado y 2/5 sobre texto crudo (falla zh y el).

Si algún día se quiere recall léxico determinista en no-latino, hacen falta **segmentación CJK** y
**stemming por idioma** (o desactivar el stemming para scripts no-latinos).

## Tamaño

- **300–500 hechos** y **5–10 consultas por categoría y hecho**. Lo que importa es que `top-k` sea
  una fracción pequeña del total (con 3 hechos y top-5, todo es trivialmente "recuperado").
- Los **distractores** deben ser hechos plausibles (misma categoría, otra entidad), no ruido.

## Procedimiento anti-sesgo

1. Generar con un modelo distinto del de HCMA, instrucciones fijas versionadas en el repo.
2. **Revisión humana por muestreo** (≥ 10 %) para detectar consultas ambiguas; reportar la **tasa de
   rechazo**.
3. **Dividir por hecho** (no por consulta) en `dev` y `held-out` **antes** de tocar parámetros.
4. Fijar el `sha256` de ambos splits y **correr el `held-out` una sola vez**.

El **piloto** (20–30 hechos, `data/pilot_facts.json`, `set=pilot`) queda **quemado**: sus hechos y todo
lo ajustado con ellos no se reutilizan en `dev`/`holdout`, porque ya influyeron en el wording del
template. El piloto no mide el retriever (el recall no significa nada con 20–30 hechos): de él solo se
lee la tasa de desacuerdo, el lint y qué rechaza la revisión a mano.

## Métricas a reportar

- **Falsos `RECALL_PURO`** (retriever on/off): debe ser **0**.
- **Decisiones idénticas del gate** con y sin retriever (consecuencia del enganche en `NO_HIT`).
- **Recall@k** de `paraphrase_no_hit`, `cross_lingual` y `typo`, retriever vs baseline RAG.
- **Recuperación indebida** en `adversarial_negative`, `adversarial_scope`, `revoked`: **0** en
  scope/revoked, **baja** en negativos.
- **Intervalos por bootstrap** y **test pareado** (retriever vs RAG), no solo Wilson (que solo vale
  para recall@k binomial).
