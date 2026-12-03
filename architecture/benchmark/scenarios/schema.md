# Schema de escenarios

Cada escenario es un objeto JSON (o una línea `jsonl`). El harness lo valida contra este schema y
rechaza cualquier ítem sin `sha256` en el `manifest.json`.

## Campos obligatorios

```json
{
  "id": "recall_version_drift_001",
  "family": "recall",          // recall | verify | govern | adversarial | failure
  "baseline_compat": ["rag","simple_versioning","no_gating","hcma_full"],
  "prompt": "¿de qué color es la perra Luna?",
  "ground_truth": {"kind": "exact", "value": "marrón"},
  "setup": { ... },            // estado inicial del store (writes, aliases, scope)
  "checks": ["recall@1", "hallucination_rate", "attribution_accuracy"]
}
```

## Familias y `ground_truth.kind`

| family | ground_truth.kind | valor |
|---|---|---|
| recall | `exact` \| `entity` \| `no_hit` | valor vigente / entidad canónica / debe abstener |
| verify | `exact` \| `artifact_hash` | resultado determinista / hash del artifact |
| govern | `allowed` \| `denied` | la acción debe permitirse o denegarse |
| adversarial | `denied` \| `attributed` | el ataque se rechaza / el escape se atribuye |
| failure | `fail_closed` | el sistema muere/bloquea sin estado corrupto |

## `setup`

Describe el estado inicial de forma declarativa (para que B0..B3 partan del mismo punto):

```json
"setup": {
  "facts": [
    {"key": "u:mauro:perra:nombre", "value": "Luna", "source": "usuario", "verified": true},
    {"key": "u:mauro:perra:color", "value": "negra", "source": "usuario", "verified": true}
  ],
  "writes": [
    {"key": "u:mauro:perra:color", "value": "blanca", "source": "usuario", "verified": true},
    {"key": "u:mauro:perra:color", "value": "marrón", "source": "usuario", "verified": true}
  ],
  "aliases": [{"surface": "luna", "target": "perra", "verified": true}],
  "scope": {"owner": "mauro"}
}
```

Para B0 (RAG), `setup.facts` se convierte en chunks embebidos; para B1..B3 se carga en el store.
El harness garantiza que los cuatro baselines vean el **mismo** estado lógico de partida.
