# Estrategia de verificación: determinismo vs Lean vs ML

**Estado:** nota de estrategia — decide qué herramienta formal/empírica corresponde a cada
garantía de HCMA, con mediciones ejecutadas y papers recientes.
**Fecha:** 2026-12-05

## TL;DR

HCMA usa **tres** herramientas, cada una en su capa:

- **Determinismo** (léxico/TF-IDF/reglas) → decisiones **discretas** verificables por inspección.
- **Lean** (verificación deductiva) → propiedades de la **estructura/invariantes**, demostradas.
- **ML** (embeddings/forecast/anomaly) → **señal incierta**, garantizada **estadísticamente**
  (PAC/conformal/calibración), no deductivamente.

**Frontera clave (honesta):** Lean **no** reemplaza al ML para forecasting/anomaly detection
(son problemas estadísticos). Lean prueba la **estructura** que envuelve al ML.

## 1. Medición actual (ejecutado)

| Qué | Valor | Verificado |
|---|---|---|
| Teoremas Lean (`spec/lean/HCMA.lean`) | **103** | `grep -c '^theorem '` |
| `sorry` | **0** | grep |
| Axiomas | **1** (`hashFn_injective`, hipótesis criptográfica) | grep |
| Opaques | **1** (`hashFn`) | grep |
| Type-check | **OK** | `lean HCMA.lean` (v4.36.0, core puro, sin Mathlib) |
| Conformance | **36 PASS / 0 FAIL** | `python3 architecture/scripts/test_refinement_lean.py` |

## 2. Cobertura I1–I13 (Lean / código / conformance / test)

| Invariante | Lean | Código | Conformance | Test adversarial |
|---|---|---|---|---|
| I1 autoridad | ✅ (5) | `sqlite_memory.py:369,372` | ✅ | `test_authority_invariant` |
| I2 versión | ✅ (3) | `:802` | ~implícito | `test_claims_dedup` |
| I3 hash-chain | ✅ (3) | `:554,568` | ✅ | `faults.py` |
| I4 append-only | ✅ (5) | — | ✅ | `faults.py` |
| I5 nonce | ✅ (3) | `:386` | ✅ | `test_ablation` |
| I6 nonce↔cadena | ✅ (3) | `:726` | ⚠️ 1/2 direcciones | `test_ablation`, `faults.py` |
| I7 fact↔log | ✅ **(4, nuevo)** | `verify :2230` | ✅ **(nuevo)** | `test_verify_integrity`, `faults.py` |
| I8 época | ✅ (3) | `action_governance:270` | ⚠️ solo `epoch.py` | `test_epoch_binding` |
| I9 scope/privado | ✅ **(3, nuevo)** | `_scope_sql :286` | ✅ **(nuevo)** | `test_alcance_privado`, `test_privacidad_fable12` |
| I10 identidad claim | ✅ **(2, nuevo)** | `write chat:*` | ✅ **(nuevo)** | `test_claims_dedup` |
| I11 source gating | ✅ (2) | triggers `:450–486` | ✅ | `test_ingesta_mcp`, `test_codigo_no_calculadora` |
| I12 sentinela | ✅ **(4, nuevo)** | `:95` | ✅ **(nuevo)** | `test_authority_invariant` |
| I13 denylist | ✅ **(4, nuevo)** | `:1469` | ✅ **(nuevo)** | `test_similarity_denylist` |
| T6 gate | ✅ **(3, nuevo)** | `hcma_recall` | ✅ **(nuevo)** | `test_retrieval_entities` |

**Cobertura completa:** los 14 (I1–I13 + T6) ya tienen teorema Lean + conformance.

## 3. Matriz problema → herramienta

| Caso | Determinismo | Lean | ML (advisory) | HCMA hoy |
|---|---|---|---|---|
| Fact recall (¿existe el hecho?) | ✅ | ❌ | ❌ (rompe memory-first) | `hcma_recall.py` |
| Skill selection | ✅ (TF-IDF) | ❌ | ✅ embeddings (advisory+abstención) | `router_skills.py` |
| Forecasting / drift | ✅ (EWMA) | ❌ | ✅ TimesFM (advisory) | `forecast.py` |
| Evasión / sandbagging | parcial | ❌ | ✅ heurísticas + probe | `detector_evasion.py` |
| Invariantes I1–I13 | ❌ | ✅ | ❌ | `HCMA.lean` |
| Refinement spec↔código | — | ✅ | ❌ | `test_refinement_lean.py` |
| Enforcement de políticas | ❌ | ✅ (Tether-style, **completo**) | ❌ | código (allowlist/namespaces/quorum) + teoremas Lean |
| Kernels (px-motor/motor-go) | ❌ | ✅ (TensorLean, pendiente) | ❌ | — |

## 4. Tether: qué refuerza y qué no

`Tether` (arXiv `2611.25599`) es un DSL en Lean para **políticas sobre las acciones del agente**
(IFC, access control, network), no sobre los **datos** del store. Por eso **no** refuerza
directamente I1–I13 (que son de datos), pero sí solapa con la capa de política:

| Capa | ¿Tether aplica? | Estado |
|---|---|---|
| I9 scope/privado (fuga `u:dueño:` → otro) | ✅ sí (es IFC) | ahora con teorema Lean + conformance |
| allowlist por canal (AGENT vs GOVERNANCE) | ✅ sí (access control) | ahora con teorema Lean + conformance |
| namespaces reservados (`RESERVADOS_AGENTE`) | ✅ sí (access control) | ahora con teorema Lean + conformance (mirror 1:1) |
| quorum (N validadores distintos, v≠k) | ✅ sí (access control) | ahora con teorema Lean + conformance |
| I11 source gating | ya cubierto | en Lean |
| I1–I8, I10, I12, I13 (datos) | ❌ no (son datos) | todos con teorema Lean |

## 5. Plan de refuerzo (dos frentes)

1. **Extender Lean a los invariantes de datos faltantes** (I7 reconciliación fact↔log, I10 claim
   identity, I12 sentinela, I13 denylist, T6 gate) — teoremas espejo como ya hay para I1/I3/I5/I6/I8.
2. **Tether-style para la capa de política**: una mini-DSL en Lean que formalice (a) IFC/scope
   (I9, ✅), (b) "el canal agente solo puede AGENT_OPS" (✅ `policy_agent_*`), (c) "el agente no
   escribe namespaces reservados" (✅ `policy_agent_cannot_write_*`, mirror 1:1 de
   `RESERVADOS_AGENTE`), (d) "el quorum exige N validadores distintos y excluye al proponente"
   (✅ `quorum_*`). Es *acceso/flow*, no *datos*.

## 6. Papers recientes (por fetch a arXiv)

1. **Tether** (`2611.25599`) — *Verified Stateful Policy Engine for System-Level Monitoring of
   Agents*. DSL en Lean 4 (IFC/access-control/network) sobre side-effects del agente. Bloquea 100%
   de ataques in-scope, <5% FP. ← el más relevante para el enforcement de políticas.
2. **TensorLean** (`2612.05654`) — verificación formal de kernels GPU de producción
   (FlashAttention/DeepGEMM/Liger) en Lean 4. Relevante para `motor-go`/px-motor.
3. **QiMeng-TheoremV** (`2611.36857`) — theorem proving agéntico para RTL, Lean 4.
4. **LongTails** (`2611.13872`) — investigación automatizada en optimización con Lean 4.
5. **Bridging Gaps with Tensor Networks** (`2611.11049`) — formalizar proofs generadas por LLM en
   Lean 4 (patrón "el LLM propone, Lean verifica").
6. **FuzzTLA** (`2612.06013`) — testing hardened de las tools TLA+ (TLC/Apalache).
7. **PAC-Based OOD Detection** (`2304.01592`) — garantías PAC/conformal para OOD/anomalías
   (el contrapunto: *estadístico, no Lean*).
