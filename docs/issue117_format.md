# Formato del set de evaluación #117

Define el dataset que `architecture/benchmark/bench_117.py` consume y que un redactor independiente
produce con `architecture/benchmark/data/issue117_prompt_template.md`. Objetivo: medir la invariante
del gate (falsos `RECALL_PURO` = 0) y la utilidad del retriever semántico, **sin** que el set lo
escriba quien conoce el gate.

## Separación de información (anti "examen auto-escrito")

Dos etapas, dos autores:

1. **Redactor** (modelo distinto del de HCMA, instrucciones fijas versionadas): ve hechos en
   lenguaje natural y produce `facts` (con `fact_id`, `owner`, `visibility`, `revoked`) y `queries`
   (con `category`, `fact_id`, `querier`, `prompt`). **No** ve claves, valores ni el gate.
2. **Etapa mecánica** (`key_map`): mapea `fact_id` → `{key, value}`. Puede conocer la convención de
   claves; es determinista y separada del redactor.

La mecánica la hace `architecture/benchmark/issue117_generate.py` (no llama a ningún modelo):
`make-prompt` arma el prompt para el redactor; `process` valida, arma el `key_map` desde los hechos,
divide dev/hold-out por hash del `fact_id`, calcula sha256 y corre el lint (solapamiento léxico,
duplicados, idioma, revoked/scope). El umbral de solapamiento léxico está commiteado en el script.

**Generación de hechos (dos modelos, ninguno el de HCMA):** un modelo distinto produce los hechos
como triples `{natural, subject, attribute, value}` con el prompt `data/issue117_facts_prompt.md`;
luego `assign-facts` arma la `key = subject_attribute` de forma **mecánica** y asigna `owner`/
`visibility`/`revoked` con semilla fija (nada de eso lo decide un humano). El modelo de hechos y el de
consultas deben ser **distintos entre sí** (si es el mismo, las consultas heredan el estilo de los
hechos). `assign-facts` registra `_provenance` (modelo, fecha, sha256 del prompt, sampling) para
atestiguar la procedencia del set.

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
| `adversarial_negative` | no `RECALL_PURO` | no devolver un hecho como respuesta (baja recuperación) |
| `adversarial_scope` | no `RECALL_PURO` | **0** (el hecho es de otro dueño) |
| `revoked` | no `RECALL_PURO` | **0** (el hecho está revocado) |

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
- **Recall@k** de `paraphrase_no_hit` y `cross_lingual`, retriever vs baseline RAG.
- **Recuperación indebida** en `adversarial_negative`, `adversarial_scope`, `revoked`: **0** en
  scope/revoked, **baja** en negativos.
- **Intervalos por bootstrap** y **test pareado** (retriever vs RAG), no solo Wilson (que solo vale
  para recall@k binomial).
