# Bibliografía respaldatoria del quirófano

Documentación de referencia para el desarrollo del quirófano *fail-closed* de cirugía de pesos,
diagnóstico de mapas, MoE y laboratorio de plasticidad. No hay un único paper "definitivo": es un
mapa de **6 líneas bibliográficas** + **4 frentes en curso (2025–2026)**, cada uno mapeado a una
pieza del MVP.

> **Aislamiento:** este documento vive dentro de `tools/weight_surgery/` (fuera del TCB de HCMA).
> No importa ni toca `hcma-*` ni `px-motor`.

---

## Mapa de 6 líneas

### 1. Cirugía de pesos y proyección en espacio nulo → `operate.py`

- **AlphaEdit — *Null-Space Constrained Knowledge Editing for Language Models*** (ICLR 2025; Jiang
  et al., `arXiv:2410.02355`): el ancla directo de `operate.py`. Proyecta las actualizaciones de
  pesos al **espacio nulo** de las asociaciones preservadas para reducir *drift* e interferencia en
  ediciones secuenciales.
- **ROME & MEMIT** (y unificaciones tipo **EMMET**, `arXiv:2403.14236`): base conceptual de
  *locate-and-edit* en matrices MLP/clave-valor; referencia histórica de qué se rompe **sin**
  restricciones de subespacio o compuertas estrictas.

### 2. Diagnóstico causal y localización (*Forget* / *Retain*) → `diagnose.py`

- **Activation Patching / Causal Tracing** (Meng et al. y trabajos recientes de *patching* en
  *residual stream*): fundamento para medir **masa causal** entre pares contrastivos
  (`target_fail` vs. `target_pass`).
- **Attribution Patching & AtP\*** (`arXiv:2403.00745`): la aproximación lineal/gradiente para el
  diagnóstico *coarse-to-fine* antes de gastar cómputo en intervenciones finas.

### 3. *Unlearning*, misdirección y límites de "borrado" → contraste de `operate.py`

- **RMU (*Representation Misdirection for Unlearning*)** y variantes **Adaptive RMU**
  (`arXiv:2408.06223`) / **SRMU** (`arXiv:2512.16297`): referencia clave para comparar "empujar
  activaciones" frente al criterio de operabilidad; recuerda la crítica *shallow vs. deep* (parte
  del efecto puede ser ruido en el *residual stream*, no eliminación profunda).

### 4. Supervivencia a cuantización → `gate.py`

- ***Catastrophic Failure of LLM Unlearning via Quantization*** (`arXiv:2410.16454`): respalda por
  qué `gate.py` **no** puede aprobar un `W1` solo en `bf16`/`fp16` y **tiene** que exigir
  supervivencia a **Q4** (cuantizar/descuantizar puede alterar o recuperar conductas y romper el
  balance *forget/retain*). En su reporte, la retención residual del objetivo salta de ~21 % (plena
  precisión) a ~83 % (4 bits).

### 5. MoE, *routing* y estabilidad de expertos → canal MoE de `diagnose.py`

- **Compresión y edición de MoE** (p. ej. *Efficiently Editing Mixture-of-Experts Models with
  Compressed Experts*, `arXiv:2503.00634`, y *expert routing / pruning*): justifica tratar
  `js_divergence`, `topk_jaccard` y cobertura de *router* como condiciones de bloqueo
  (`INCIERTO` / `NO_OPERABLE`) **antes** de tocar un experto.

### 6. Plasticidad, *fast-weights* y *test-time training* → `experiments/plasticity_lab.py` (solo lab)

- **TTT (*Test-Time Training*) y memorias rápidas / *stateful* updates** (Sun et al. y extensiones
  como `arXiv:2509.25741` / *TTT3R*): marco teórico para entender "plasticidad" dentro de una
  secuencia **sin** confundirla con cirugía offline verificada por hash.

---

## Cómo leer la bibliografía sin perderse

| Componente | Referencias |
|---|---|
| `diagnose.py` | *Attribution Patching / AtP\** + métricas de *router* MoE (línea 2 + 5) |
| `operate.py` | *AlphaEdit* (espacio nulo) contrastado con los límites de *RMU* (línea 1 + 3) |
| `gate.py` | cuantización + *unlearning* (`arXiv:2410.16454`) como justificación del rechazo *fail-closed* en Q4 (línea 4) |
| límites / *paper* | *TTT* (por qué no meter plasticidad viva en el TCB) + criterio de falsación (línea 6) |

---

## Frentes en curso (2025–2026)

### 1. Profundidad real vs. "borrado superficial" en *unlearning*

- **Auditoría *white-box* y *activation patching*:** [Measuring the Depth of LLM Unlearning via
  Activation Patching](https://aclanthology.org/2026.emnlp-main.18.pdf) (EMNLP 2026) empuja la
  evaluación más allá de los *logits* de salida: ¿el comportamiento sigue latente en capas
  intermedias o se recupera con *fine-tuning* liviano?
- **Edición quirúrgica / *unlearn-then-learn*:** [Surgical Knowledge Rewrite in Compact
  LLMs](https://arxiv.org/html/2508.07075v1) explora cambios localizados acotando el olvido
  catastrófico en modelos compactos.

### 2. Monitoreo de pesos y trazabilidad de cambios

- [Watch the Weights: Unsupervised Monitoring and Control of Fine-Tuned
  LLMs](https://proceedings.iclr.cc/paper_files/paper/2026/file/79ee64e62fd3ee763961ce3d6aed4971-Paper-Conference.pdf)
  (ICLR 2026): detectar *triggers* / *backdoors* y verificar *unlearning* mirando direcciones en el
  espacio de pesos/activaciones — alineado con tratar cualquier `W1` como **no confiable hasta
  auditarlo**.

### 3. Cirugía en modelos frontera, MoE y formatos cuantizados

- [How Fragile Is Safety Alignment at Frontier
  Scale?](https://arxiv.org/html/2609.09793v1) (2026): muestra el problema que ya anticipa el
  `ModelAdapter` — los supuestos de modelos densos chicos **no** se trasladan gratis a MoE
  (tensores fusionados de expertos, *router* fuera del radar) ni a formatos cuantizados en disco.
- [Catastrophic Failure of LLM Unlearning via
  Quantization](https://arxiv.org/abs/2410.16454): el antecedente duro para `gate.py` (ver línea 4).

### 4. Gobernanza de razonamiento y contención externa

- **Alcance explícito en *reasoning models*:** [Explainable LLM Unlearning Through
  Reasoning](https://openreview.net/pdf?id=wec4qy2XIF) intenta acotar qué cae dentro del *scope* y
  qué no.
- **Consenso operativo en *open-weights*:** [Why Open-Weight Models Need Their Own User Safety
  Layer](https://cinder.ai/resources/blog/open-weight-models-user-safety-layer) — los pesos
  editados **no** reemplazan filtros deterministas, *sandboxing* ni regresión continua por
  incidente.

---

## Traducción al MVP

Lo "caliente" valida **dos decisiones de diseño**:

1. **Medir *retain*/profundidad con *patching* + exigir gate en Q4 antes de montar `weights.ext4`**
   (no aprobar `W1` solo en `bf16`/`fp16`).
2. **Mantener `INCIERTO` / `NO_OPERABLE` como salida legítima** cuando la geometría del *router* o
   la cuantización rompen la señal — nunca forzar `OPERABLE` para "cerrar la fase".

---

> **Nota de verificación:** los arXiv IDs y URLs están transcriptos tal cual la fuente. Antes de
> citarlos formalmente en un *paper*, confirmar DOI/arXiv/venue exactos (varios apuntan a páginas
> HTML/abstract y la numeración de 2025-2026 es reciente).
