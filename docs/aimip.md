# AIMIP — exact optimization & attribution (experimental)

> Status: **standalone verified tool, not integrated** into the write-path.
> `sqlite_memory.py` / `monitor_facade.py` do **not** import it; the connection to governed memory
> is conceptual (the same `derived_from` DAG), not a shipped pipeline.

## Exact discrete optimization + attribution

- `architecture/scripts/aimip_rp.py` — verified core: exact energy minimization over a **DAG of
  labeled nodes** (states `k`, unary costs `D`, transition costs `c`, edge weights `w`,
  admissibility, closure). Dual implementation: `enumerate_exact` (solver) vs
  `enumerate_exact_reference` (independent verifier, over plain data).
- `architecture/scripts/aimip_cli.py` — CLI with four commands:
  - `solve` — verified exact optimum.
  - `necessity` — classifies *load-bearing* transitions (removing one raises the optimum), with
    infeasibility certificates.
  - `mobius` — Möbius/Harsanyi attribution `g(S) = C(∅) − C(S)` over a lattice.
  - `mincut` — submodular binary energy (graph cut).
- `architecture/scripts/test_aimip_cli.py` — regression test.

## Möbius / Dilworth (attribution & poset structure)

- `architecture/scripts/aimip_rp.py::mobius_decompose` + `verify_mobius` — the Möbius (Harsanyi)
  transform `Δ_S = Σ_{T⊆S} (−1)^{|S|−|T|} g(T)` and its exact reconstruction `g(S) = Σ_{T⊆S} Δ_T`.
- `docs/nota_mobius_thread.md` — the mathematical thread: Möbius inversion over three posets
  (divisibility/primes, the AIMIP DAG, the exact enumerator). Honest status: **tool demonstrated,
  discovery open**.
- `architecture/scripts/experiment_mobius_candidate2.py` — candidate (2) of that note, tested and
  **negative** (no natural arithmetic cost reproduces `μ(n)`).
- `resultados/dilworth/` — Dilworth's theorem (chains/antichains) over the same poset structure.

## How AIMIP connects to governed memory

`aimip_rp` solves: given nodes with labeled states and pairwise transition costs, find the
**minimum-cost assignment** subject to admissibility/closure — and, crucially, prove it *twice*
(solver + independent reference layer) so the result is a verified computation, not a self-report.

It is the same *object* the memory store already tracks: the `derived_from` DAG (lineage).
`lineage.py` reads that DAG to grade a fact; AIMIP/Möbius/necessity would optimize and *attribute*
over it — answering "which node/transition is load-bearing?" and "how much does each feature
contribute?" with exact rationals.
