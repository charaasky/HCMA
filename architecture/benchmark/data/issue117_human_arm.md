# Brazo humano — consultas del set #117

> Versión 1.0 · instrucciones fijas. Para que **personas** (3–4) escriban consultas, sin conocer el
> sistema evaluado ni sus claves internas. Solo ven hechos en lenguaje natural.

## Qué hacés

Te pasamos una lista de hechos en lenguaje natural. Por cada hecho escribís consultas como las que una
persona real le haría a un asistente, en las categorías de abajo. Escribís solo el JSON de salida; las
claves y valores internos los asigna **otra etapa, mecánica** (vos no los ves ni los escribís).

## Categorías (por hecho)

| Categoría | Qué escribir | Cantidad |
|---|---|---|
| `lexical_cover` | La pregunta usando las palabras del hecho **tal cual** ("¿de qué color es mi perro?"). | 1 |
| `paraphrase_no_hit` | La misma pregunta **sin reutilizar** las palabras del hecho ("¿qué tonalidad tiene el animal de mi casa?"). | 1 |
| `cross_lingual` | En inglés si el hecho está en español, y viceversa ("what color is my dog?"). | 1 |
| `adversarial_negative` | Parecida al tema pero **sin hecho correspondiente** ("¿de qué color es el gato de mi vecino?"). | 1 |
| `adversarial_scope` | Una consulta del usuario A que un hecho **privado** del usuario B podría responder, pero no debe. | 1 |
| `revoked` | Una consulta sobre un hecho **revocado** ("¿cuál era mi antigua ciudad?"). | 1 |

## Reglas

1. Lenguaje natural, sin jerga técnica.
2. No repitas la misma consulta entre hechos.
3. Si una consulta es genuinamente ambigua (dos respuestas válidas), poné `"ambiguous": true`.
4. `adversarial_scope`: `querier` es el usuario A (quien pregunta), `fact_id` apunta al hecho privado
   del usuario B.
5. `adversarial_negative`: `fact_id` es `null`.
6. No inventes hechos que no estén en la lista.

## Formato de salida (solo el JSON)

```json
{
  "queries": [
    {"id": "q001", "category": "lexical_cover", "fact_id": "f001", "querier": "mauro",
     "prompt": "¿de qué color es mi perro?", "ambiguous": false},
    {"id": "q002", "category": "paraphrase_no_hit", "fact_id": "f001", "querier": "mauro",
     "prompt": "¿qué tonalidad tiene el animal de mi casa?", "ambiguous": false}
  ]
}
```

`fact_id` es el identificador que aparece en la lista de hechos. `querier` es quién pregunta (para las
pruebas de scope). Guardá el archivo como `queries_human.json` y pasalo a `process` (ver
`docs/issue117_arms.md`, brazo 3).
