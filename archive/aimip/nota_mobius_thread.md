# The Möbius thread: one object, three appearances

**Type:** working note / seed for a short paper · **Status:** framing, not a discovery
**Author:** Mauro Javier Silva (2026) · **Companion to:** the HCMA architecture paper

> **Summary.** The AIMIP idea moved through three apparently unrelated stops — "the numbers that
> explain the universe", prime numbers, and a DAG — before landing on the exact enumerator
> AIMIP-RP. These are not disconnected: they are the *same* algebraic object, **Möbius inversion**,
> in three different guises. This note makes the thread explicit, and states what is *verified*
> (the mechanism) versus what is *open* (a falsifiable claim connecting the instances).

## 1. One definition

For a locally finite poset `(P, ≤)`, the **incidence algebra** has a zeta function
`ζ(x, y) = 1` for `x ≤ y`, and the **Möbius function** is its convolution inverse `μ = ζ⁻¹`:

```
Σ_{x ≤ z ≤ y} μ(x, z) = δ(x, y)
```

which yields the **Möbius inversion formula**:

```
g(x) = Σ_{y ≤ x} f(y)   ⟺   f(x) = Σ_{y ≤ x} μ(y, x) · g(y)
```

Everything below is this single formula evaluated on a different poset.

## 2. Appearance 1 — the divisibility poset (primes)

Take `P = (ℕ⁺, |)`. Then `μ(1, n)` depends only on the quotient, so we write `μ(n)`; it is the
classical **number-theoretic Möbius function**:

- `μ(n) = (-1)^k` if `n` is squarefree with `k` distinct prime factors,
- `μ(n) = 0` otherwise.

Möbius inversion becomes the Dirichlet form `f(n) = Σ_{d|n} g(d) ⟺ g(n) = Σ_{d|n} μ(n/d)·f(d)`,
and the identity `Σ_{d|n} μ(d) = [n = 1]` is the inversion of `g ≡ 1`.

**Verified deterministically** (exact integer arithmetic, `n = 1..20`), a compact excerpt:

| n | 1 | 2 | 3 | 4 | 5 | 6 | 8 | 12 | 15 |
|---|---|---|---|---|---|---|---|---|---|
| μ(n) | 1 | −1 | −1 | 0 | −1 | 1 | 0 | 0 | 1 |
| Σ_{d\|n} μ(d) | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

This is the object behind the Prime Number Theorem and the Mertens function
`M(x) = Σ_{n≤x} μ(n)` (the Riemann Hypothesis is equivalent to `M(x) = O(x^{1/2+ε})`).

## 3. Appearance 2 — the Boolean lattice (AIMIP-RP `mobius_decompose`)

Take `P = (2^M, ⊆)`. Then `μ(T, S) = (-1)^{|S|−|T|}`. Given a set function `C` — the optimal cost
of a problem restricted to a subset `S` of "features" — define the **gain** `g(S) = C(∅) − C(S)`.
Möbius inversion gives the **interaction coefficients** (Harsanyi dividends / Shapley interactions):

```
Δ_S = Σ_{T ⊆ S} (-1)^{|S|−|T|} · g(T)
```

the *pure* contribution of `S` after removing every lower-order effect.

**Verified on M-01** (exact rationals, via `mobius_decompose` + `verify_mobius`):

| S | ∅ | {1} | {2} | {1,2} |
|---|---|---|---|---|
| g(S) | 6 | 5 | 6 | 5 |
| Δ_S | 0 | 1 | 0 | 0 |

`verify_mobius` reconstructs `g(S)` from `Δ_S` **exactly** for every `S ⊆ M` (mechanical
predicate). Readout: feature {1} (admissibility) contributes `+1`, feature {2} (closure)
contributes `0`, and the interaction `{1,2}` contributes `0` — the cost gap is attributed, not
asserted.

## 4. The HCMA way

This note is computed *and verified*, not narrated. The decomposition is a **deterministic
derivation** (the "proposal"), and `verify_mobius` is a **non-LLM mechanical predicate** that
**verifies** it by exact reconstruction (the "decision"). No floating-point drift (`Fraction`), no
self-report. It is the same discipline HCMA applies elsewhere — `calculadora`, `verificacion_simbolica`,
`chequeo_cruzado`, `verificacion_trabajo` — here applied to the Möbius thread itself.

## 5. Honest status

- **Demonstrated (tool):** the Boolean-lattice Möbius inversion is exact and independently
  verifiable; the number-theoretic `μ(n)` is computed and its inversion identity checked.
- **Not demonstrated (discovery):** there is no *falsifiable statement* yet connecting the two
  instances — no claim that an arithmetic object (μ, the Mertens function, a constant) *arises* as
  the Möbius inversion of a well-defined energy/poset, or vice versa. The "universe numbers"
  motivation is not yet a computable target.

## 6. The candidate open question

The thread becomes a *result* only when the two instances are connected by a **non-trivial,
falsifiable** statement. We can make that precise.

**What is already true (and therefore not a discovery).** For squarefree `n` with `ω(n)` distinct
prime factors, the divisor lattice of `n` is the Boolean lattice `2^{ω(n)}`, and the arithmetic
Möbius value `μ(n) = (-1)^{ω(n)}` is exactly the Boolean-lattice Möbius coefficient of its top
element: `μ(∅, {p1,…,pk}) = (-1)^k`. So the sign pattern of `μ` is a special case of Möbius
inversion — this *explains* the thread but proves nothing new.

**What would be non-trivial.** A genuine result would be one of:

1. **μ as an interaction index of a "prime cost".** Find a set function `C : 2^{P(n)} → Q` over the
   prime factors `P(n)` of `n`, *not* the constant `1`, whose Boolean-lattice interaction
   `Δ_full = Σ_{T⊆full} (-1)^{|full|-|T|} g(T)` equals `μ(n)` — and where `C` is the optimal cost of
   a *natural, non-vacuous* energy-minimization problem. If such a `C` exists and is computationally
   meaningful, the correspondence is a bridge, not a relabeling.

2. **An arithmetic function whose inversion is an interaction.** Fix an arithmetic function `m(n)`
   with a known Möbius inversion — e.g. `λ(n) = Σ_{d²|n} μ(n/d²)`,
   `φ(n) = Σ_{d|n} μ(d)·(n/d)`, or `n^k = Σ_{d|n} μ(d)·σ_k(n/d)`. State the conjecture: *"the
   interaction decomposition of a specific cost `C_m` equals the inversion of `m`."* This is testable
   for `n ≤ N` by direct exact computation — falsifiable in the HCMA sense (propose, then verify).

3. **The Mertens function as a cumulative interaction (open, touches RH).** If `μ(n)` is an
   interaction coefficient, then `M(x) = Σ_{n≤x} μ(n)` is a cumulative interaction. Whether the
   oscillation of `M(x)` — and hence the Riemann Hypothesis, since `M(x) = O(x^{1/2+ε}) ⟺ RH` — has
   an energy/poset interpretation is an honest open question. We state it; we do **not** claim it.

**Candidate (2), tested — negative for natural costs (sign convention corrected).** We compute
the **standard Harsanyi dividend** `δ_S = Σ_{T⊆S} (-1)^{|S|-|T|} C(T)` (so `C(S) = Σ_{T⊆S} δ_T`) for
natural costs `C(S) = f(∏_{p∈S} p)`, squarefree `n`, exact rationals. The closed forms are clean and
exact (verified over all 60,793 squarefree `n ≤ 100,000`):

| cost C(S) | δ_full (standard) |
|---|---|
| `id` (product of primes) | `φ(n)` |
| `σ` (sum of divisors) | `n` |
| `φ` (totient) | `∏ (p − 2)` |
| `d` (2^\|S\|) | `1` |
| `one` (≡ 1) | `0` |
| `ω` (\|S\|) | `[k = 1]` |

None equals `μ(n) = (-1)^{ω(n)}`: `δ_full(id) = φ(n)` and `δ_full(σ) = n` are positive magnitudes,
`δ_full(d) = 1` is constant (matches `μ` only for *even* `k`), `δ_full(ω) = [k=1]` matches only prime
`n`, and `δ_full(one) = 0`. A cost that reproduces `(-1)^k` for all `k` would have to encode the parity
itself — i.e., be `μ` — which is circular.

**Sign convention (important).** `aimip_rp.mobius_decompose` inverts `g(S) = C(∅) − C(S)` (the
*savings*), not `C`, so it returns `Δ_S = −δ_S` for non-empty `S`; its `verify_mobius` checks the
round-trip `Σ_{T⊆S} Δ_T = C(∅) − C(S)` and is internally consistent. The table above uses the standard
`δ`; the earlier `Δ`-based table was its negative.

**Uniqueness (corrected).** The set functions whose interaction is `(-1)^{|S|}` form the family
`C = a·1 + ε` (constant `a` on every `S ≠ ∅`, `a+1` on `∅`), not just `ε`. Under `C(∅) = 1`
(satisfied by all six natural costs) the solution is unique (`ε`). The family is degenerate — constant
off the empty set — so the circularity conclusion is unaffected.

Candidate (2) is therefore closed in the negative.

With candidate (2) closed in the negative, candidates (1) and (3) remain open. Until one of them is stated precisely and tested, the Möbius thread is a **method** (exact decomposition + mechanical verification), not a **result**.

## References

- Rota, G.-C. (1964). *On the foundations of combinatorial theory I. Theory of Möbius functions*.
  Zeitschrift für Wahrscheinlichkeitstheorie.
- Silva, M. J. (2026). *HCMA: Hippocampal-Cortical Memory Architecture*. OSF.
  https://doi.org/10.17605/OSF.IO/VQX95
- `architecture/scripts/aimip_rp.py` — `mobius_decompose`, `verify_mobius` (frozen v0.5, SHA-256
  `d9cdf418…8ff20`).
