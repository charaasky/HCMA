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
y `value` (sin sinónimos, en el mismo idioma). **Cada campo es UNA sola palabra de contenido**
(sin plurales, contracciones ni frases de varias palabras). Ejemplo de FORMATO (dominio ajeno, no lo
copies):

- natural "la tía del usuario cultiva tomates en el balcón" → subject "tía", attribute "cultiva", value "tomates".

`subject` y `attribute` son UNA palabra de contenido cada uno; `value` es una palabra o un número.

## Salida

Devolvé **SOLO** un JSON válido, un **objeto claveado por dominio** (claves = los dominios de la
tabla de arriba, tal cual). Cada hecho **no** lleva campo `domain`: la clave del bloque ya lo da.

```json
{
  "mascotas": [
    {"id": "f001", "lang": "es", "natural": "el color del perro del usuario es gris", "subject": "perro", "attribute": "color", "value": "gris"}
  ]
}
```

`id` corto y único; `lang` ∈ {"es","en"}; las palabras de `subject`/`attribute`/`value` están
textualmente en `natural`. (Ejemplo de FORMATO en dominio ajeno, no lo reproduzcas:
`{"jardineria":[{"id":"ej1","lang":"es","natural":"la tía del usuario cultiva tomates en el balcón","subject":"tía","attribute":"cultiva","value":"tomates"}]}`.)
