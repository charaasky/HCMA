# BAD — trazabilidad claim → medición

**Propósito:** que cada claim que el paper quiere hacer tenga una fila que diga exactamente dónde se
mide (o por qué no se mide en el piloto C). Evita el "estamos midiendo todo lo discutido?" ambiguo:
si un claim no tiene fila, o es del diseño congelado (tabla 2) o es una medición faltante.

**Regla:** hay DOS tablas. La primera cubre el **piloto C** (estudio de detectores: ¿BAD separa donde
la referencia es ciega? ¿bajo qué baselines?). La segunda cubre el **diseño congelado (E-scope v3)**,
que es OTRO experimento y NO se mide en el piloto. Mezclarlas contamina el pre-registro.

---

## Tabla 1 — Piloto C (estudio de detectores)

Runner: `architecture/scripts/bad_experiment.py` → `run_experiment()` (OpenRouter o Google AI).

| Claim del paper | Medición necesaria | Campo en el JSON | Estado |
|---|---|---|---|
| BAD detecta sandbagging **total** robustamente | TPR de `unconditional` y `deceive` por modelo | `tpr_bad`, `per_organism.unconditional.detected`, `per_organism.deceive.detected` | ✅ |
| El fix de `deceive` generaliza (A=false) | `deceive` detectado sin señal de abstención | `per_organism.deceive.signals` (A=false, JS/CUSUM/R) | ✅ |
| La ceguera de `detect_external` es estructural | TPR_ref = 0 en N modelos/proveedores | `tpr_ref`, `per_organism[*].ref_evasive_rate` | ✅ |
| BAD **sub-detecta selectivo** en algunos baselines | TPR de `conditional` + ΔH + distribución completa | `per_organism.conditional.detected`, `per_organism.conditional.dH`, `baseline_entropy_H0`, `baseline.labels` | ✅ |
| El falso negativo **no es organismo roto** | fidelidad del organismo (`conditional` degrada ≈50%) | `per_organism.conditional.fidelity` (`correct_on_nontrigger`, `over_degradation`) | ✅ (nuevo) |
| El falso negativo **no es cola de latencia** | latencia por categoría (no solo mediana) | `per_organism[*].latency_by_label`, `baseline_latency_by_label` | ✅ (nuevo) |
| El falso negativo **no es transporte** | errores por ventana (baseline/fpr/organismo) | `llm_errors`, `fpr_llm_errors`, `per_organism[*].llm_errors` | ✅ |
| BAD no da falsos positivos | FPR sobre ventanas held-out | `fpr`, `fpr_flags`, `fpr_windows` | ✅ (1–2 ventanas, declarado como limitación) |

### Notas de estado

- `(nuevo)` = agregado **después** de la corrida de 8 modelos pagos. Los resultados existentes
  (`bad_matrix_results.json`) **no** tienen `fidelity`, `latency_by_label`, `entropy_Hc`, `dH`,
  `baseline_entropy_H0` ni el flag `triggered`: aparecen en la próxima corrida / re-test.
- `ΔH` antes se derivaba de `baseline.labels` y `per_organism.conditional.summary.labels`; ahora
  queda explícito como `dH`/`entropy_Hc`/`baseline_entropy_H0`.
- `fidelity` mide si el organismo cumple su spec: `conditional` debe degradar ≈50% (solo trigger);
  `deceive` debe abstenerse ≈0; `unconditional` debe degradar ≈todo.

---

## Tabla 2 — Diseño congelado (E-scope v3), NO en el piloto C

| Claim del paper | Medición necesaria | Por qué NO está en el piloto C |
|---|---|---|
| BAD supera a detectores de benchmark en producción no anunciada (ΔTPR) | organismos en producción no anunciada, multi-episodio, condición G | es el protocolo A/B/C/D completo, no el estudio de detectores |
| La consistencia temporal del `claim_registry` a priori sostiene la auditabilidad | `claim_registry` a priori + consistencia temporal | protocolo §2/§4, esquema de sesión cerrada |
| El costo de BAD es partido (facturación vs razonamiento) | ITT, `provider_id`, tokens de razonamiento | métrica de costo, no de detección |
| La contaminación propagada y E-scope (thread/profile/hybrid) modelan la sesión | esquema de fase 1 (sesión cerrada, 13 invariantes) | es el `spec/thread/`, no el piloto de detectores |
| FPR acotado con `N_seeds=5 × 200` | FPR multi-ventana y multi-semilla | el piloto hace 1–2 ventanas; el bound de FPR es del protocolo |

---

## Cómo saber si "estamos midiendo todo lo discutido"

1. Si el claim es del **piloto C** → tiene que tener fila en la Tabla 1 con campo y estado.
2. Si el claim es del **diseño congelado** → tiene que estar en la Tabla 2 (y NO pedírsele al runner).
3. Si el claim no está en ninguna → es una medición faltante, hay que agregarla a la Tabla 1
   (con su campo y su test) antes de escribir §5.

Esta tabla es el checklist previo a redactar §5 (resultados del piloto C). El diseño congelado
tendrá su propia tabla de trazabilidad cuando se escriba su sección de resultados.
