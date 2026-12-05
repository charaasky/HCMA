# Caso de uso: gobernar la claim "ω = 9/4" de OpenAI

**Script:** `architecture/scripts/verify_omega_94_case.py` · **Fecha:** 2026-12-05

## La claim

OpenAI publicó el 24/11/2026 el preprint *"The matrix multiplication exponent is nine fourths"*,
que afirma que el exponente de multiplicación de matrices **ω = 9/4 = 2,25** (sobre todo cuerpo,
en el modelo de circuitos aritméticos formales). La **cota superior** (ω ≤ 9/4) ya era conocida
(Shpilka ECCC TR26-281; Amanov/van den Berg/Zuiddam). Lo **nuevo** es la **cota inferior**
(ω ≥ 9/4), probada por reducción a *list distinctness*: un exponente menor comprimiría redes
tensoriales por debajo de una cota del problema de "¿son distintos los elementos de varias listas?".

**Estado:** `NEEDS REVIEW` — a 30/11/2026 no hay verificación independiente por matemáticos; el
repo de OpenAI lo declara "raw research data" de un modelo interno; la formalización en Lean cubre
solo la cota superior *sin división*.

## Qué hace el script

1. **Verifica la cota superior (mecanismo)**: Strassen 2×2 = 7 multiplicaciones, contra el producto
   escolar exacto. Confirma el marco de "algoritmos sub-cúbicos" donde vive ω ≤ 9/4.
2. **Verifica la cota inferior en casos chicos** (Corolario 1.2): `⌈n^(9/4)/2⌉` compuertas para
   n=2,3,4, consistente con los rangos conocidos (7, 21, 49).
3. **Modela la claim en memoria gobernada HCMA** como `candidata` (`source=modelo`,
   `verified=False`, `authority=0`), separando la sub-claim verificable (cota superior,
   `source=ingeniero`) de la no verificada (cota inferior, `source=modelo`).

## Lo que NO verifica (honestidad)

La prueba **asintótica** de la cota inferior (111 páginas, reducción a *list distinctness*) no se
re-verifica acá: es el resultado novedoso y sin referee. Los casos chicos solo confirman
consistencia, no demuestran la cota.

## Conclusión (la tesis de HCMA aplicada)

La claim completa queda **`candidata (autor=modelo, no canónica)`** — `current()` la excluye por
`authority=0`. Es el invariante *"the unverified never self-promotes"* sobre un resultado real de
IA: **el modelo propone (ω = 9/4), el humano (la comunidad matemática) dispone.** La cota superior
ya tiene firma humana; la inferior, no — hasta que un referee la revise, ω = 9/4 es un **teorema no
verificado**, no un hecho canónico.
