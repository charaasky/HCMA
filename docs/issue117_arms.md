# Brazos del set #117 y orden de ejecución

El set de evaluación #117 se produce por **tres brazos independientes** y el recall se reporta **por
brazo** contra el mismo harness (`architecture/benchmark/bench_117.py`). El objetivo de tener tres no
es promediarlos: es comparar una fuente natural (humanos) contra dos generadores automáticos (modelo y
síntesis determinista) y ver si difieren. Si dan parecido, se gana confianza; si difieren, la
diferencia es el dato.

## Decisión de orden (piloto primero)

El brazo modelo es el **piloto**: con lo ya construido es el único paso que produce información nueva
sin decidir de antemano el resultado. Se corre primero y se lee su **tasa de rechazo del validador** y
su **tasa de desacuerdo etiqueta-vs-gate**:

- Si la tasa es baja, la debilidad "todo cuelga de un prompt" es teórica y no hace falta reescribir
  nada antes de tener el dato.
- Si es alta, tenés el argumento con datos para pasar a la síntesis determinista.

La síntesis determinista **no reemplaza** al brazo modelo: es un **segundo brazo**. Para
`adversarial_negative`/`adversarial_scope`/`revoked` (categorías mecánicas) la construcción
determinista es superior por definición; para `paraphrase_no_hit`/`cross_lingual` el riesgo es la
desambiguación de sentido (sustituir "banco"/"gato" sin sentido produce consultas que ya no preguntan
lo mismo), y por eso se reporta con revisión humana de una muestra.

## Los tres brazos

| Brazo | Productor de hechos | Productor de consultas | Código |
|---|---|---|---|
| Modelo (piloto) | modelo externo A | modelo externo B (distinto de A y de HCMA) | `issue117_generate.py make-prompt` |
| Síntesis determinista | importador externo (`import_facts.py`) | `issue117_synth.py` + recurso léxico | `build_lex_resource.py` + `issue117_synth.py` |
| Humanos | persona (o lista fija) | 3–4 personas | `data/issue117_human_arm.md` → `issue117_generate.py process` |

Los tres brazos terminan en el **mismo** `process`, que arma el `key_map`, valida y divide dev/hold-out.
El harness no distingue el brazo: el "reporte por brazo" es correr `bench_117.py` sobre el dataset de
cada brazo y comparar las cifras.

## Runbook

### Brazo 1 — modelo (piloto)

```sh
cd /home/charasky/Documentos/HMC
B=architecture/benchmark

# 1. hechos: modelo A obedece data/issue117_facts_prompt.md y devuelve triples por dominio
#    (pegá la salida cruda en /tmp/facts_raw.json, sin editarla)

# 2. mecánica de hechos (key/owner/visibility/revoked)
python3 $B/issue117_generate.py assign-facts \
    --triples /tmp/facts_raw.json --owners mauro,bob,alice --revoked 3 --seed 0 \
    --out /tmp/facts.json --model <model-A-id> --sampling <params>

# 3. validar hechos ANTES de gastar una llamada al redactor
python3 $B/issue117_generate.py check-facts --facts /tmp/facts.json

# 4. prompt para el redactor (modelo B)
python3 $B/issue117_generate.py make-prompt --facts /tmp/facts.json --out /tmp/query_prompt.txt
#    pegá /tmp/query_prompt.txt en el modelo B y guardá la salida cruda en /tmp/queries_raw.json

# 5. dataset v2 + lint
python3 $B/issue117_generate.py process --facts /tmp/facts.json --redactor /tmp/queries_raw.json \
    --out /tmp/arm_model.json

# 6. medir
python3 $B/bench_117.py --dataset /tmp/arm_model.json
```

### Brazo 2 — síntesis determinista

```sh
cd /home/charasky/Documentos/HMC
B=architecture/benchmark

# 0. recurso léxico (una vez; requiere red para OMW)
python3 $B/build_lex_resource.py --nltk-dir .nltk_data --out $B/data/lex_resource.json

# 1. hechos externos (Wikidata hoy; ver "Fuente de hechos" abajo)
python3 $B/import_facts.py --out /tmp/facts_raw.json --limit 300

# 2. mecánica de hechos
python3 $B/issue117_generate.py assign-facts \
    --triples /tmp/facts_raw.json --owners mauro,bob,alice --revoked 3 --seed 0 \
    --out /tmp/facts.json --model wikidata --sampling n/a

# 3. validar
python3 $B/issue117_generate.py check-facts --facts /tmp/facts.json

# 4. consultas sintetizadas
python3 $B/issue117_synth.py --facts /tmp/facts.json --lex $B/data/lex_resource.json \
    --out /tmp/queries_synth.json

# 5. dataset v2 + lint
python3 $B/issue117_generate.py process --facts /tmp/facts.json --redactor /tmp/queries_synth.json \
    --out /tmp/arm_synth.json

# 6. medir
python3 $B/bench_117.py --dataset /tmp/arm_synth.json
```

### Brazo 3 — humanos

```sh
cd /home/charasky/Documentos/HMC
B=architecture/benchmark

# 1. hechos fijos (los mismos que el brazo 1 o 2, para comparar)
python3 $B/issue117_generate.py make-prompt --facts /tmp/facts.json --out /tmp/query_prompt.txt

# 2. 3–4 personas escriben consultas siguiendo data/issue117_human_arm.md → /tmp/queries_human.json

# 3. dataset v2 + lint (el mismo process valida el JSON humano)
python3 $B/issue117_generate.py process --facts /tmp/facts.json --redactor /tmp/queries_human.json \
    --out /tmp/arm_human.json

# 4. medir
python3 $B/bench_117.py --dataset /tmp/arm_human.json
```

## Fuente de hechos (decisión)

Para el **brazo determinista**, un subset de **frases personales** (Tatoeba, PersonaChat) se parece más
al uso real de HCMA ("mi perro", "mi turno") que Wikidata, cuyos hechos son sobre entidades con nombre
propio y dan poca variedad de paráfrasis. La extracción del triple `{natural, subject, attribute,
value}` desde esas frases es una **decisión del autor** y hay que documentarla (patrones, cobertura,
qué se descarta). Por ahora `import_facts.py` solo tiene Wikidata; el importador de frases personales
queda como siguiente paso explícito, no asumido.

**Licencias:** antes de commitear cualquier subset (Tatoeba, PersonaChat, OMW) al repo, verificar la
licencia y los términos de uso de cada corpus, y anotarlos junto al subset.

## Hallazgo: RRF naïve diluye al componente débil

Medido sobre los 133 `typo` del brazo determinista (ver `docs/issue117_format.md` → "Modos de
retriever"):

| Método | typo recall@5 |
|---|---|
| `sparse` (FTS5) | 0.143 |
| `dense` (MiniLM, key+value) | 0.534 |
| **`sparse`+`dense` (RRF naïve)** | **0.444** |
| `char` (n-gramas Unicode) | 0.925 |

**El RRF naïve (`1/(k+rank+1)` sumado entre componentes) NO es monótono**: fusionar `dense` (0.534)
con `sparse` (0.143) baja a 0.444, *peor que `dense` solo*. La causa es que el componente débil y
ruidoso (`sparse`) rankea hechos incorrectos en posiciones altas, y esos hechos suman score RRF y
empujan fuera al hecho correcto que `dense` sí había rankeado bien. (Igual `char`+`dense` baja de
0.925 a 0.895: sumar cualquier componente vía RRF naïve lastima.) El `dense` se mide con la
representación REAL del servicio (`_text`: key+value con separadores por espacio), no natural.

Implicancias para el híbrido (`modo='hybrid'`):
- La fusión con RRF naïve no se puede dar por buena por ser "más fuentes = mejor"; hay que **pesar
  por la confiabilidad del componente** (o filtrar el débil antes de fusionar).
- El candidato a reemplazar/aumentar `sparse` en el híbrido es `char` (n-gramas Unicode): no solo
  es mejor solo (0.925 vs 0.143 en typo), sino que no degrada el `dense` en `cross_lingual` (donde
  `dense` sigue ganando 0.571).
- Este hallazgo quedó **fijado** en `architecture/benchmark/bench_retriever_ablation.py` (correrlo
  con `--dense` reproduce la tabla). Antes estaba medido ad-hoc en `/tmp`.

## Lo que cada brazo no demuestra (límites a declarar en el README)

- **Modelo**: la procedencia es autodeclarada (modelo/fecha/sampling); lo que ata la corrida es
  `prompt_sha256` + `raw_triples_sha256`. El desacuerdo se mide contra el gate, no contra el
  significado, así que "desacuerdo = 0" no implica que las consultas sean buenas.
- **Síntesis**: el filtro usa el tokenizador del gate (`HR._norm_tokens`), así que `paraphrase_no_hit`
  es *por construcción* el conjunto de fallos del gate. Mide qué rescata el retriever, no qué fracción
  de las consultas reales cae en `NO_HIT`. Ver `docs/issue117_format.md` (sesgo reconocido).
- **Humanos**: no escala a 300–500 hechos; es un punto de referencia, no el set de producción.
- **Wikidata**: validez externa baja para memoria personal; solo sirve como brazo determinista
  exploratorio mientras no haya importador de frases personales.
