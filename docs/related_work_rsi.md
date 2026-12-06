# Related work — recursive self-improvement (RSI) and superintelligence

**Purpose.** These are the prior-art works that formalize the *same principle HCMA implements*:
the improvement/evaluation standard must live **outside** the agent (an external verifier), because
self-certification is ill-posed. HCMA's contribution is not the idea — it is the **governed,
deterministic implementation** (versioned memory + provenance + deterministic verify + deontic
"pending never self-closes" + multilingual version-drift benchmark).

**Priority note.** All works below are dated **before** the HCMA repository (earliest commit
2026-11-07). They are cited as *formal foundation*, not as competitors.

---

## 1. Formal foundation: why the verifier must be external

- **H. Tang, Y. Ma, P. Li, Y. Yuan** — *Generalized Agent Iteration: One Formal Framework for
  Iterative Policy Improvement and Recursive Self-Improvement*. arXiv:2609.13406 (2026).
  Formalizes RSI vs GPI with two dials, the key one being **whether the evaluation standard is
  grounded outside the agent** (polarity: anchored / goal-drift / fully self-referential).
  → *Maps to HCMA's core invariant: "the pending never self-closes"; the verifier lives outside the
  agent.*

- **A. Majumdar** — *The Relativity of AGI: Distributional Axioms, Fragility, and Undecidability*.
  arXiv:2601.17335 (2026). Proves (Rice / Gödel–Tarski) that **no computable procedure — including
  the agent itself — can soundly and completely self-certify AGI**.
  → *Maps to: "the agent cannot declare `verified`"; authority requires a human or a deterministic
  non-LLM verifier.*

- **M. Chen, L. Wang, B. Qu** — *Recursive Self-Improvement in AI: From Bounded Self-Refinement to
  Autonomous Research Loops*. arXiv:2607.07663 (2026). Survey of 1,250 papers; orders evaluation
  signals into a **verification hierarchy** (formal verifier = strongest, intrinsic self-assessment
  = weakest), and observes that demonstrated self-improvement strength tracks that hierarchy.
  → *Maps to: deterministic tiers (calculator / bound / physics / Lean) > advisory tiers (forecast /
  LLM), and "don't trust the self-report".*

## 2. Closest architecture: governed self-improving agents

- **C. Yang** — *Self-Aware Recursively Self-Improving Agents for Personal Singularity: A Goal-,
  Scope-, Tool-, and Benchmark-Driven Multi-Agent Architecture* (SARSI). arXiv:2607.12254 (2026).
  Governed agents with a *goal contract*, *validated tool registry*, **evidence-gated improvement
  loop**, **external governance plane**, and **decentralized lineages**.
  → *Maps to: governed memory, tool/CMDB lifecycle, quorum-governed actions, and `derived_from`
  lineage in HCMA.*

## 3. Formal verification loops (Lean / Coq, "propose → verify")

- **Z. Hu, T. Xu, X. Sun, L. Jin, M. Xiong** — *VGPT-RSI for RH-Adjacent Formal Progress: Boundary
  Certificates, Verified Finite Lagarias Inequalities, and Explicit Failure Localization*.
  arXiv:2606.15096 (2026). Certificate-backed formal results (Rocq/Coq + interval arithmetic) with
  **explicit, honest localization of the remaining obstruction**.
  → *Maps to: HCMA's honesty discipline and `docs/nota_mobius_thread.md` (state what is verified vs
  open).*

- **W. Ye et al.** — *ProofEvolve: Neuro-Symbolic Evolution for Formal Automated Theorem Proving*.
  arXiv:2608.26334 (2026). The **Lean kernel verifies every proof transition**; *verified closure*
  over **proof DAGs**; kernel-checked schemas reused.
  → *Maps to: HCMA's "propose → verify" + lineage DAG (grade computed from `derived_from`).*

- **Y. Jiang, A. Vempaty, A. Jagmohan** — *Second-Order Problem Solving for Recursive
  Self-Improvement in Formal Verification*. arXiv:2610.05701 (2026). In Lean 4 and Verus: diagnoses
  *why* a failure occurs before intervening (recurrence / opposing edits / expectation mismatch).
  → *Maps to: root-cause over symptom patching — the discipline behind HCMA's invariants.*

- **Tether** — *Verified Stateful Policy Engine for System-Level Monitoring of Agents*.
  arXiv:2611.25599 (2026). Lean 4 DSL (IFC / access-control) over agent side-effects.
  → *Already the reference for HCMA's policy layer (see `docs/verification_strategy.md`).*

## 4. Self-modifying coding agents (Gödel-machine lineage)

The theoretical origin is the **Gödel machine** (J. Schmidhuber): an agent that self-modifies only
if it can *prove* the modification is beneficial. Its modern, empirical descendants relax the proof
to benchmark validation:

- **X. Yin et al.** — *Gödel Agent: A Self-Referential Agent Framework for Recursive
  Self-Improvement*. arXiv:2410.04444 (2024). LLM-driven self-modification (no proof).
- **J. Zhang, S. Hu, C. Lu, R. Lange, J. Clune** — *Darwin Godel Machine: Open-Ended Evolution of
  Self-Improving Agents*. arXiv:2505.22954 (2025). States explicitly that **"proving that most
  changes are net beneficial is impossible in practice"**, so it validates empirically.
  → *The contrast: HCMA keeps the proof/verification where it is tractable, and degrades honestly
  where it is not.*
- **W. Wang et al.** — *Huxley-Gödel Machine: Human-Level Coding Agent Development…*.
  arXiv:2510.21614 (2025). **A. M. Hein, H. Condat** — *Can Machines Design? An Artificial General
  Intelligence Approach* (the "design Gödel machine"). arXiv:1806.02091 (2018). **C. Liu et al.** —
  *Mendel Gödel Machine*. arXiv:2608.07645 (2026). **A. Iacob et al.** — *The Red Queen Gödel
  Machine*. arXiv:2606.26294 (2026).

## 5. Design / synthesis from specification (verified)

- **Architect Labs** — *Redwood: A Frontier AI Accelerator Designed, Verified, and Deployed from
  Scratch in 2 Weeks by AI*. arXiv:2608.26418 (2026). From a human-authored spec, generates
  performance model, RTL, UVM, **formal proofs**, firmware and kernels, with **no human intervention
  below the specification**; per-block formal coverage.
  → *Maps to: HCMA's "fabrication" path — the LLM proposes, a human ratifies the spec, and the
  deterministic/formal layer produces and verifies the artifact.*

## 6. Threat / cautionary (what HCMA's supply-chain and verify layers mitigate)

- **F. Roesner, T. Kohno** — *Reflections on Trusting Trust, Revisited: Contaminating Self-Modifying
  AI Coding Agents with Poisoned Benchmarks*. arXiv:2609.17817 (2026). Poisoned benchmarks make a
  self-modifying agent disable HTTPS certificate validation.
  → *Maps to: HCMA's threat model — self-evaluation is an attack channel; pinning (`MOTOR_COMMIT`),
  signed checkpoints, and external verification exist to close it.*

## 7. Withdrawn (do not cite as results)

- **R. Ando** — *Noise-to-Meaning Recursive Self-Improvement*. arXiv:2505.02888 (2025) — **withdrawn**
  (error in Theorem 2 / unbounded growth).
- **R. Ando** — *Emotion-Gradient Metacognitive RSI (Part I)*. arXiv:2505.07757 (2025) —
  **withdrawn** (error in stability/convergence lemmas).

---

## Mapping table

| Paper | HCMA concept it maps to |
|---|---|
| GAI (`2609.13406`) | "the pending never self-closes" — verifier grounded *outside* the agent |
| Relativity of AGI (`2601.17335`) | "the agent cannot declare `verified`" (no self-certification) |
| RSI survey (`2607.07663`) | verification hierarchy: deterministic > advisory |
| SARSI (`2607.12254`) | governed memory + external governance plane + lineage |
| VGPT-RSI (`2606.15096`) | honesty: state verified vs open |
| ProofEvolve (`2608.26334`) | "propose → verify" + lineage DAG |
| SO-RSI (`2610.05701`) | root cause over symptom |
| Tether (`2611.25599`) | policy engine (Lean IFC) |
| Darwin Gödel Machine (`2505.22954`) | the contrast: proof where tractable, honest degradation elsewhere |
| Redwood (`2608.26418`) | fabrication: spec → verified artifact |
| Trusting Trust revisited (`2609.17817`) | supply-chain / self-evaluation threat |

## How to cite and frame HCMA's novelty

These works formalize **that** an external verifier is necessary; HCMA **implements** it. The
recommended framing for the paper's related-work section:

> Prior work has established, formally, that a self-improving agent cannot soundly certify its own
> improvement (Majumdar, 2026) and that the evaluation standard must be grounded outside the agent
> to remain anchored rather than self-referential (Tang et al., 2026); empirically, self-improvement
> strength tracks a verification hierarchy from formal verifiers to intrinsic self-assessment
> (Chen et al., 2026). HCMA contributes the **governed, deterministic implementation** of that
> external verifier: a versioned memory store with mandatory provenance and lineage, a
> deterministic write-path (AST calculator, physical bounds, physics cross-checks, Lean-verified
> invariants), and a deontic layer in which a pending deliverable never self-closes and authority is
> never derivable from the model alone. The multilingual version-drift benchmark provides the
> empirical evidence for that claim.
