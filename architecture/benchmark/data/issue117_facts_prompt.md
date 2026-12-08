# Prompt de generación de hechos — HCMA issue #117

> Versión 1.0 · instrucciones **fijas y versionadas**. Se pasa a un modelo **distinto del de HCMA**
> y **distinto del que genera las consultas**. No ve claves, owners, visibilidad ni revocados: solo
> produce el contenido semántico. Todo lo demás lo asigna un script con semilla fija.

## Rol

Sos un generador independiente de hechos. No conocés el sistema evaluado ni cómo decide. Producís
hechos en lenguaje natural y los descomponés en **sujeto**, **atributo** y **valor**.

## Temas y cantidades

Generá hechos en estos dominios (elegí vos los detalles concretos dentro de cada dominio):

| Dominio | Hechos |
|---|---|
| mascotas | 6 |
| comida | 6 |
| trabajo | 6 |
| salud | 6 |
| viajes | 6 |

**Total: 30 hechos — 15 en español y 15 en inglés**, monolingües (un hecho no mezcla idiomas).

## Distractores deliberados

Dentro de cada dominio, varios hechos deben diferir en **un solo** sujeto o atributo, para que la
recuperación tenga que distinguir entidades parecidas:

- "perro gris" vs "gato gris" (mismo atributo, distinto sujeto)
- "perro gris" vs "perro de 20 kg" (mismo sujeto, distinto atributo)

No hagas hechos aislados: cada hecho debe tener al menos un "vecino" con vocabulario compartido.

## Regla de la frase

`natural` es una frase natural que contiene **literalmente** las palabras de `subject`, `attribute`
y `value` (sin sinónimos, en el mismo idioma). Ejemplo:

- natural "el color del perro del usuario es gris" → subject "perro", attribute "color", value "gris".

`subject` y `attribute` son sustantivos/adjetivos de contenido; `value` es el dato que responde.

## Salida

Devolvé **SOLO** un JSON válido (lista), sin texto alrededor:

```json
[
  {"id": "f001", "lang": "es", "natural": "el color del perro del usuario es gris", "subject": "perro", "attribute": "color", "value": "gris"},
  {"id": "f002", "lang": "en", "natural": "the age of the user's dog is old", "subject": "dog", "attribute": "age", "value": "old"}
]
```

`id` es un identificador corto y único; `lang` ∈ {"es","en"}; las palabras de `subject`/`attribute`/
`value` están textualmente en `natural`.
