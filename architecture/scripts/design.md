# Architecture: Orchestrator + HCMA + specialized AIs

**Status:** initial design (under discussion)
**Date:** 2026-11-02
**Series:** HCMA (potential direction for paper 6)

---

## 1. Diagram

```mermaid
flowchart TD
    U[User: engineer / programmer] -->|1. task + acceptance criteria| O[AI orchestrator]
    O -->|2. breaks down into procedures| P[Versioned plan]
    O -->|3. delegates each step| S[Specialized AIs via OpenRouter]
    S -->|4. STRUCTURED result (JSON/schema)| H[HCMA: governed memory]
    H -->|5. current consolidated state| O
    O -->|6. loop until complete| O
    O -->|7. final document (report, plans, budget)| U
    U -->|8. approves or corrects| O
    P -.->|the plan is also a versioned fact| H
```

---

## 2. Components

| Component | Role | Notes |
|-----------|------|-------|
| **User** | Provides the task and acceptance criteria; approves or corrects the final result | Engineer (bridge) or programmer (software) |
| **AI orchestrator** | Breaks the task into procedures, delegates each step to a specialist, controls the loop, and assembles the final document | Deliberative "system 2" |
| **HCMA** | Governed memory: the project's **versioned** single source of truth | Facts, decisions, and calculations with authority and version |
| **Specialized AIs** | Structural engineering, materials, environmental, regulatory/legal, and budgeting domains | Via OpenRouter for testing |

---

## 3. HCMA's role (what distinguishes it from shared context + RAG)

HCMA is not a message bus or shared chat. It represents **project state as versioned facts**:

- Each specialist result is written as **structured facts** with `fact_key`, `value`, `version`, and `authority`.
- **Deterministic governance** (discarding `authority=False` and using `max(version)`) ensures the orchestrator sees only the **latest valid version** of each datum.
- An engineer's correction creates a **new version that supersedes** the previous one (or uses `mark_invalid` and rollback), rather than deleting it.
- **Auditability:** tamper-evident log, correction DAG, and governable deletion (right to be forgotten where required).

Flat RAG does not provide a notion of the currently valid version; when a specialist corrects a fact, RAG can mix the old and new versions.

---

## 4. Key design decisions grounded in HCMA findings

### 4.1 The write path is semi-structured (the major difference from E9)

In E9 the bottleneck was **extracting metadata from conversational text** (57% versus 100% for the oracle). Here the situation differs:

- Every specialist must return **JSON/schema**, not prose: `{"beam": "W36x135", "span_m": 24.0, "load_kN": 1230, ...}`.
- The write path is **explicit by design** (as in Scion, where the diff is already structured), so extraction from prose is unnecessary.
- Governance (the oracle) should operate at approximately 100% **without** the E9 bottleneck.

**Central hypothesis:** the E9 extraction problem disappears if every agent's output contract enforces a structured write path.

### 4.2 The plan is also a versioned fact

The orchestrator's procedure list is stored in HCMA as facts (`procedimiento N`, status `pendiente/en_curso/hecho`, `dueño = especialista X`). The loop therefore has **persistent, auditable state**, not just the latest conversation context.

### 4.3 Approval is authority

When the engineer approves a datum, it is marked `authority=True` and frozen. A correction creates a new `authority=True` version and sets the old one to `authority=False`. This is the measured version collapse (100% oracle).

---

## 5. Risks to test

1. **Error propagation:** a specialist hallucinates a value, contaminating state and later iterations. Mitigate with `authority`, cross-checks, and conformal abstention (paper 4) on low-confidence outputs.
2. **Decomposition quality:** a poor procedure list causes the entire loop to fail. Mitigate by making the plan a reviewable and correctable versioned fact.
3. **Consistency across the loop:** N iterations may cause state drift. Mitigate with version collapse and a frozen snapshot per iteration.
4. **Token cost:** N specialists × M iterations. Send each agent only consolidated state, not the full history.
5. **Loop deadlock:** the orchestrator may not terminate. Use an explicit stop criterion: all procedures `hecho` and user approval.

---

### 4.5 Procurement: what to buy and where (Argentina) — real temporal drift

Once the materials specialist returns the list, **procurement** begins:

- Many websites have prices; the system must decide **what to buy** (exact specification: IPN 200 S235JR beam) and **where** (Argentine suppliers such as Acindar/Ternium/Siderar, Sodimac/Easy, and wholesale hardware stores).
- Prices exhibit **real temporal drift**, changing over time and across suppliers. Each price is a versioned fact (`precio_viga_ipn200` → `{proveedor, precio, fecha, authority}`), and version collapse selects the **latest valid price**.
- Procurement is **location-dependent** (Argentina): the specialist must know local suppliers and issue a decision `{qué, dónde, precio, fuente}`.
- Price discovery needs a real search API (Tavily/SerpAPI) or supplier-site scraping. The prototype simulates this, but its contract is ready for an API.

Do not start with a complete bridge. First test a **smaller but real task** with the same ingredients: decomposition, specialists, correction, and versioning.

**Candidate 1 — structural mini-project:** "design a simply supported beam":
- Structural specialist (moment, shear, and section calculations).
- Materials specialist (steel versus concrete, costs).
- Regulatory specialist (applicable code).
- The engineer corrects the section; a new version is created and the orchestrator reassembles the result.

**Candidate 2 — mini-program:** "a function that parses X with tests," using design, implementation, testing, and review specialists.

**Candidate 3 — materials estimate:** an item list with changing, versioned prices and engineer approval.

---

## 7. Falsifiable experiment

Compare two arms on the **same** multi-step task with corrections:

| Arm | Memory |
|-----|--------|
| `A_shared_context` | Flat shared context, as used by an agent with RAG/messages |
| `B_hcma` | Governed memory (version collapse and authority) |

**Primary metric:** stale-value use after a correction, now in a multi-agent workflow.

**Falsifiable hypothesis:** `B_hcma` has 0% stale use and the final document uses the approved version; `A_shared_context` mixes old versions back in and produces a stale value.

If `B_hcma` does not win, the architecture adds nothing over shared context; that is also an honest result.

---

## 8. Outstanding decisions

- [ ] Consult Opus (the script `consult_opus_arquitectura.py` is ready).
- [ ] Define the exact JSON schema each specialist must return.
- [ ] Choose the MVP task (candidate 1, 2, or 3).
- [ ] Decide whether to pursue paper 6 or an internal prototype first.
