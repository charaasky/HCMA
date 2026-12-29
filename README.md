# HCMA — Governed Memory for LLM Agents

**HCMA** (Hippocampal-Cortical Memory Architecture) is a **governed, versioned memory** layer for LLM agents. The model *proposes* what to
remember; a **single-writer monitor** *decides* what is actually written, recording every fact with
**provenance**, a **monotonic version** and an **integrity hash-chain** — so the agent can remember
without inventing.

**What HCMA is not:** it does **not** extend the context window; it does **not** govern what the
model *says* (only what it can *store* as fact); and it does **not** replace a RAG / vector store —
the deterministic recall *gate* is lexical, not semantic (an **optional, off-by-default** semantic
retriever closes part of the `NO_HIT` gap without touching the gate; see
[Semantic retrieval for NO_HIT](#semantic-retrieval-for-nohit-optional)).

**Who needs it:** a deployment where the agent's memory is security-sensitive and the agent itself
is the main adversarial input — for example, an assistant that "learns" facts, where a
prompt-injection attack tries to plant a fake fact the model would later recall as true.

```python
from hcma import GovernedMemory, Operator

op  = Operator("store.db", name="ingeniero")        # trusted plane (host): canonical + governance
mem = GovernedMemory("store.db", mode="research")   # agent view: writes claims only (0/0)
op.write("color_perro", "gris", source="usuario", verified=True)   # trusted → canonical
mem.write("color_perro", "negro")                  # agent → stays a claim (0/0)
mem.current("color_perro")["value"]                # → "gris" (canon unchanged)
mem.recall("de qué color es mi perro")             # deterministic, no LLM
mem.verify()                                       # hash-chain + invariants
```

A trusted source (`usuario`) produces a **canonical** fact through the **Operator** (the host's
trusted plane). The agent's `GovernedMemory` write stores the same key as a **claim** (`verified=0`)
and does **not** override the canonical fact — and it cannot even *declare* `source`/`verified`
(that is an escalation and raises `PermissionError`). That is the whole idea: **authority is derived
by the monitor (the trusted plane), never declared by the writer.**

## Auditing this system? Start here

If you're auditing HCMA (security, integrity, or papers↔code fidelity), start with the **30-minute
human auditor guide** and the **live AST TCB inspector** (stdlib-only, zero dependencies, enforces
`<= 1,000 LOC` per module and resolves exact current `file:Lstart-Lend` line numbers):

- **[`docs/AUDITOR_GUIDE.md`](docs/AUDITOR_GUIDE.md)** + **`python3 tools/audit_tcb.py --check`** —
  explicit **TCB vs. non-TCB perimeter** (23 modular TCB files, ~6,150 code SLOC), 30-minute guided
  reading order, physical channel isolation check (`AGENT_OPS` vs `GOVERNANCE_OPS`), and the 5
  independent verification commands. **← start here.**
- **[`docs/refinement.md`](docs/refinement.md)** — *invariante → código → test* (I1–I13 + the
  deterministic gate, and transitions T-Write / T-Consume / T-Promote / T-Delete / T-BatchPromote /
  T-Epoch), including the honest **gaps** and the exact commands to re-verify.
- [`docs/threat_model.md`](docs/threat_model.md) — the threat model (untrusted agent in the microVM,
  trusted human operator).
- [`docs/safe_mode.md`](docs/safe_mode.md) — controlled degradation on detection (NORMAL → DEGRADED/FROZEN).
- [`docs/containment_modes.md`](docs/containment_modes.md) — the "agent proposes / trusted plane
  executes" contract and the three containment modes (A/B/C), with the tool-execution topology.
- [`docs/context_vs_recall.md`](docs/context_vs_recall.md) — HCMA does **not** extend context: it is
  deterministic recall; comparison vs RAG / MemGPT / native long-context.
- [`docs/verification_strategy.md`](docs/verification_strategy.md) — determinism vs Lean vs ML,
  I1–I13 coverage, and the Tether-style reinforcement plan.
- [`docs/formal_spec.md`](docs/formal_spec.md) — the formal invariants (I1–I13) and transitions.
- [`docs/explicar_lean.md`](docs/explicar_lean.md) — the Lean spec is **auditable**, not just
  compilable: human ratification of each theorem's natural-language intent ↔ formal statement
  (`explicar_lean`, arXiv:2610.08144).
- [`spec/lean/`](spec/lean/) and [`spec/tla/`](spec/tla/) — Lean 4 + TLA+ models mirroring the spec.
- [`docs/benchmark_battery.md`](docs/benchmark_battery.md) + [`architecture/benchmark/README.md`](architecture/benchmark/README.md) — reproducible benchmark (B0–B3) and red team.

The **Features** section below is the *what*; the refinement matrix is the *where and how* each
claim is enforced and tested.

**Independent read-only auditor** (issue #84): `python3 architecture/scripts/hcma_audit.py <store.db>`
re-verifies the hash-chain + data invariants (I1/I3/I4/I5/I6/I7/I9/I10) from a copy of the store,
without importing the monitor code — the "who watches the watcher" check. Copy the `.db` (plus
`-wal`/`-shm` if WAL is not checkpointed) and run it offline.

**Content-addressed attestation** (issue #88): `python3 hcma_attest.py --check` verifies that the
product code + formal specs match the committed `MANIFEST.sha256` (SHA-256 of every
`.py`/`.sh`/`.lean`/`.tla` under `architecture/` + `hcma/` + `spec/`). Regenerate it in the same
commit as any code change: `python3 hcma_attest.py --generate`.

**Signed attestation** (tamper vs. drift): the manifest alone detects only *drift*; a coherent
attacker with write access can change code AND regenerate the manifest. `python3 hcma_attest.py --sign`
signs the manifest `{schema, commit, files}` with an **ML-DSA** key (`mldsa44`, FIPS 204 — or
Ed25519 via `HCMA_SIGNATURE_SCHEME=ed25519`) whose **private half lives outside the repo**
(`~/.config/hcma/attest_mldsa44.key`, or `HCMA_ATTEST_KEY`), under the `attestacion` domain.
`--check` verifies the signature against the public key recorded in `MANIFEST.sha256.sig`, and
prints its fingerprint. The **trust anchor is that fingerprint, compared out-of-band** (signed tag /
release note), not read from the repo. Current key fingerprint:
`f857722431eb440b449a0d3ceedcc96d27727af51ee05131c3ec36760be9b2d9`. This is **file-integrity**
attestation, **not runtime/measured boot** — see `docs/safe_mode.md` and the honest-scope note in
`hcma_attest.py`.

**The verifier must not trust the tree's own crypto** (self-attestation rule): `hcma_attest.py` and
`hcma/_core/asymmetric_signature.py` are both pinned in `MANIFEST.sha256`, and `--check
--require-signature` imports the crypto layer from the tree under verification. A coherent attacker
with write access could patch `asymmetric_signature.py` so signature verification always passes. For
v0.1.0 (no previous tag to source a trusted copy from), the authoritative check is: (1) the auditor
reviews `hcma_attest.py` + `hcma/_core/asymmetric_signature.py` + `signature_scheme.py` to confirm
they use the real `cryptography` library (not stubs), then (2) runs `python3 hcma_attest.py --check
--require-signature --pin f857…` in-place, comparing the printed fingerprint to the release note
(out-of-band). This is weaker than a true out-of-tree verifier; a self-contained check (inline/pinned
ML-DSA + a `--root` override) is a v0.2.0 follow-up, together with the CI step that verifies with
`hcma_attest.py` from the previous tag.

**Path to runtime attestation** (declared, not yet built): the pieces already in place — the signed
checkpoint (`checkpoint.sig` against a root-owned `/etc/hcma/checkpoint.pub`), the per-write external
anchor, and the deploy-time pin of the `px-motor` eBPF policy (`MOTOR_COMMIT` + `go mod verify`) —
bind **data at rest** to secrets outside the agent's reach. What is missing for *runtime*
attestation is a verifier that is **not the subject itself**: the monitor can self-report its
commit + file hash, but a self-report is forgeable on a compromised host. The next step is a
host-side verifier (outside the microVM's scope) that holds the pinned fingerprint and re-checks the
running image, then TPM/`ima`/`dm-verity` measured boot so the kernel/loader attests rather than the
process. Until then, "attestation" means **file-integrity at rest, verified out-of-band**, not a
proof of what is executing.

## Features

A quick index of everything HCMA does, grouped by area. Details live in the sections below.

### Memory & privacy
- **Versioned, governed memory** — provenance + monotonic version + lineage + hash-chain.
- **Public/private scope (tilde)** — private by default; a human marks a fact public with the
  tilde. See [Memory model](#memory-model-and-deterministic-recall).
- **Multi-word aliases + entity blocks** — "caballo de san martin" never collides with
  "caballo de delaware".
- **Bitemporal `state_as_of(seq)`** — reconstruct the canonical state at any transaction point
  (append-only log replay). The hash chain catches accidental corruption and non-coherent edits; a
  deliberate *coherent* rewrite + recompute (attacker with write access to the store) is only
  detected by the external (signed) anchor — see
  [Guarantees & limitations](#guarantees--limitations-honesty).

### Deletion & governance (how things are deleted)
- **Quorum / multisignature deletion** — a governed fact is deleted only after N distinct human
  validators (a per-validator signature — ML-DSA `mldsa44` by default, Ed25519 via
  `HCMA_SIGNATURE_SCHEME`) propose → vote → reach quorum → execute. The tombstone
  (`revocado:<key>`) is a denylist that blocks re-appearance.
- **Revocation denylist: deny-by-(key,value) + `intent`** — revoking a fact blocks re-writing the
  *same (key, value)*, not the whole key. A re-write with a *different* value is ambiguous, so the
  dashboard **asks**: `supersede` (new value) or `relearn` (same content re-said). The answer is
  **memoized per key** (`intento:<key>`), so the system learns and stops asking. Only the human
  (governance channel) can declare `intent`; the agent cannot.
- **Direct single-user deletion** — with a single active user (no co-validator for quorum), a
  human deletes directly (`eliminar_hecho`), audited in the hash chain.
- **Restore** — a human can restore a revoked fact.
- **Deletion by lineage / document tree** — ingested documents (PDF/text/web) become `doc:*` roots;
  deleting a tree removes the whole lineage cascade without touching unrelated knowledge.
- **Admin search (locate content for legal removal)** — full-text search (FTS5) over *all* facts —
  authoritative, stale and claims — by key/value/unit, to locate content for legal removal.
- **Governed actions (quorum)** — security-degrading actions (rehabilitate an incident, approve a
  tool, …) require a quorum of signed votes.

### Skills & computation
- **Skills** — learned knowledge written once and reused. A candidate skill is created by the model
  (`author=modelo, unverified`), ratifiable by a human, then executable. Deletion is governed and
  versioned (hidden after acceptance, tombstoned).
- **Deterministic calculator** — arithmetic via a bwrap-sandboxed AST interpreter in a subprocess
  with CPU/memory RLIMIT; rejects inf/nan/complex and code escape; fail-closed without bwrap.
- **Content classification** — code is stored byte-exact and **never executed**; documents are
  chunked; formulas go to the calculator.

### Runtime & isolation
- **VM resize** — the microVM's vCPU/memory can be resized at runtime with
  `hcma-ctl vm-set <vcpu> <mem> <smt>` (or the dashboard → VM tab). Bounds are enforced (vCPU ≤
  min(32, host cores); memory a multiple of 64 within host limits) and the systemd limits drop-in
  is regenerated automatically.
- **Local LLM inside the VM** — run the model inside the hardware boundary, reached over **vsock**
  (the VM has no network): a host forwarder bridges loopback → vsock → a guest shim →
  `llama-server`. See [`architecture/firecracker/LLM_LOCAL.md`](architecture/firecracker/LLM_LOCAL.md).
- **Research mode / core library (no hardware)** — `from hcma import GovernedMemory, Operator`
  (pip installable, stdlib-only core): `GovernedMemory` is the agent's view (writes claims only),
  `Operator` the trusted plane (canonical + governance). `hcma-install.sh --research` runs the same
  governed memory + invariants (I1–I13) without Firecracker/eBPF/nft, clearly marked "NO HARDWARE
  ISOLATION".

### LLM gateway, egress & MCP
- **OpenAI-compatible gateway** (`/v1`) with a revocable gateway key.
- **Optional semantic retrieval for `NO_HIT`** — `sparse` (FTS5 BM25, free), `char` (Unicode
  character n-grams, free — typo/dyslexia and non-Latin robust) or `hybrid` (BM25 + multilingual
  MiniLM embeddings via a separate dense service). Closes part of the paraphrase/cross-lingual gap
  **without touching the deterministic gate**. Off by default (see
  [Semantic retrieval for NO_HIT](#semantic-retrieval-for-nohit-optional)).
- **API keys encrypted at rest** (AES-256-GCM), never re-shown; anti-leak (a key only travels to
  its own origin).
- **Default-deny egress** — nft per UID, public-unicast only, TLS, no redirects.
- **Governed MCP** — a catalog of MCP servers/tools (discover/pin/revoke) + a separate MCP egress
  daemon. MCP ingestion enters as `unverified` and can be promoted to verified.

### Observability & detection
- **Incident lifecycle** — detect → block → quarantine → review → patch → rehabilitate.
- **Memory SOC (contamination detector)** — deterministic structural scan of the whole store
  (prompt-injection directives, exfiltration, secrets/PEM/API keys, invisible Unicode, PII,
  encoded blobs, and suspicious provenance "untrusted source asking for authority"), surfaced in
  the dashboard as a ranked review queue.
- **Evasion / sandbagging detection** — black-box surface heuristics + white-box sandbagging probe
  + a dashboard evasion chart (see [Security features](#7-evasion--sandbagging-detection)).
- **Forecast (advisory)** — TimesFM (or EWMA baseline) drift forecast, stored as observed
  (never promotable).
- **Safe mode (controlled degradation)** — NORMAL → DEGRADED (read-only) → FROZEN (sealed) on
  detection of tamper / escape / contamination; monotonic, human-governed rehabilitation
  (`safe_mode.py`, [`docs/safe_mode.md`](docs/safe_mode.md)).

### Benchmark, red team & formal spec
- Reproducible benchmark (B0–B3 baselines), adversarial red team, threat model and formal spec
  (TLA+/Lean) under `docs/` and `architecture/benchmark/`.
- **Lean proofs (R2) + conformance (R3)** — the data invariants **I1 (authority)**, **I3 (hash
  chain)**, **I5/I6 (nonce anti-replay)**, **I7 (fact↔log reconciliation)**, **I8 (epoch binding)**, **I9 (scope/IFC)**, **I12 (sentinel)**, **I13 (denylist)**, **I10 (claim identity)** and **T6 (deterministic gate)** (plus
  I2/I4/I11) are proven in Lean 4 core (`spec/lean/HCMA.lean`), type-checked with no `sorry` —
  **about a small abstract model**, not the deployed Python (conformance to the code is *tested*,
  not proven; see "Guarantees & limitations" below). Axiom
  audit (see `spec/lean/README.md`): the data invariants use only the kernel's standard axioms
  (`propext`/`Classical.choice`/`Quot.sound`); only tamper-evidence assumes `hashFn_injective` —
  an injectivity idealization over canonical payloads, stronger than SHA-256's real
  collision resistance. The Tether policy *instance* theorems (`policy_agent_*`) and the
  deterministic-gate instances (`T6_*`, over `gateDecision`) are all proven by `decide` (kernel
  reduction, via the reducible `asciiLower`/`asciiPrefix` helpers) with no trust axiom — no
  `native_decide` remains in any theorem (#262).
  Execution conformance is asserted in `architecture/scripts/test_refinement_lean.py` (each Lean
  theorem mapped to the real `sqlite_memory.py` + `epoch.py`). A Tether-style policy layer is also
  started in Lean (`policy_agent_*`): the agent's allowlist rejects the sampled governance ops as
  *concrete instances*, plus a **general set-disjointness theorem** `policy_agent_gov_disjoint`
  (`agentAllows op = true → governanceOp op = false`, by case analysis over the 12 finite literals
  of `agentAllows`), `reservedNamespace` lists the same prefixes as
  `monitor_facade.RESERVADOS_AGENTE` (verified **bidirectionally** — `test_lean_differential.py`
  mechanically parses the `.lean` and asserts `reservedNamespace == AGENT_RESERVED_NAMESPACES`), and
  quorum requires N distinct validators (`countDistinct`/`quorumSatisfied`, proposer excluded). See
  `docs/verification_strategy.md` for the full determinism vs Lean vs ML strategy.
- **Tamper-evidence hardening (verify + auditor)** — `verify()` and the independent read-only
  auditor (`hcma_audit.py`) detect the full surface: hash-chain, fact↔log (including immutable
  fields `fuente`/`verified`/`meta`), nonces, claims (`claim_duplicado`), scope
  (`scope_clave_invalida`) and canonical authority (`canonico_sin_autoridad`). Both now report the
  guarantee level (`garantia`: `consistencia_interna` / `ancla_sin_firma` / `ancla_firmada`) and
  `tamper_evident`, so an unanchored store is never presented as tamper-evident. The adversarial
  fault suite (`faults.py`, 9 faults) publishes the attack→detector mapping with `FalseAcceptance=0`.

## Memory model and deterministic recall

HCMA memory is **structured, scoped and content-addressed**, and retrieval is **deterministic
(memory-first)**: the LLM proposes and injects, but it never decides whether a fact exists.

```mermaid
flowchart TD
    IN["user content (chat / document)"] --> CLS{"classify (deterministic)"}
    CLS -->|"code"| RAW["chunk:<sha>:raw — byte-exact, never executed"]
    CLS -->|"formula"| CALC["calculator — AST + RLIMIT subprocess"]
    CLS -->|"document"| CORTEX["chunk:* — cortex, search by portion"]
    CLS -->|"fact"| CLAIM["claim — chat:usuario (key:value)"]
    IN --> GATE["recall gate — memory-first, deterministic"]
    GATE --> SCOPED["scope: public + own private (u:<dueño>:)"]
    GATE -->|"RECALL_PURO"| PURE["answer without LLM"]
    GATE -->|"HIT_CONTEXTUAL"| CTX["inject + advisory LLM"]
    GATE -->|"NO_HIT"| FALL["LLM / cortex / skill"]
    GATE --> ALIAS["alias:<surface>"] --> BLOCK["closed-world entity block"]
```

### Facts and scope

- Every fact carries **provenance** (who/what wrote it), a **monotonic version**, **lineage**
  (`derived_from`) and a **hash-chain** entry. `verified`/`authority` are **derived by the monitor**,
  never declared by the agent.
- **Private/public scope (tilde "información pública")**: a fact is private (`u:<dueño>:<key>`,
  visible only to its owner) or public (attributed "según <autor>"). The tilde is a **human**
  decision, default **private** (fail-closed). The scope filter runs **inside** the SQL query
  (public + own private), never as a post-filter.
- **Claim identity = (key, author)**: dedup and staleness are per author, so two users keep distinct
  claims on the same key, and re-extraction is idempotent.

### Deterministic recall (memory-first)

- A deterministic **coverage gate** (`hcma_recall.py`, FTS + shared stem) returns `RECALL_PURO`
  (answer without the LLM), `HIT_CONTEXTUAL` (inject + advisory LLM) or `NO_HIT`. Claims are always
  attributed ("me dijiste" / "según <autor>"), never presented as canon.

The gate is **lexical, not semantic**: it lowercases, strips accents, stems and drops stopwords,
then measures how much the **key** covers the query (`cob_key`) and what is left over (`residuo`).
The **key** qualifies the answer; the **value** only reduces the residue.

| Query (with fact `color_perro = gris`) | Gate | Why |
|---|---|---|
| "de qué color es mi perro" | `RECALL_PURO` | key covered, nothing left → template answer, no LLM |
| "de qué color es mi perro y cuánto pesa" | `HIT_CONTEXTUAL` | key covered, "pesa" left over → inject fact + LLM |
| "qué opinás del color de mi perro" | `HIT_CONTEXTUAL` | "opinas" left over (opinion) → inject fact + LLM |
| "el animal de mi casa de qué color es" | `NO_HIT` | no token overlap with the key (no synonyms) |
| "cuál es la tonalidad del can" | `NO_HIT` | synonym ("tonalidad"/"can") not understood |

**No semantic understanding**: the gate has no synonyms, paraphrases, entailment or cross-lingual
matching ("perro" ≠ "dog"). A query that is not a near-lexical lookup of a stored key falls to
`HIT_CONTEXTUAL` (fact offered as context) or `NO_HIT` (pipeline continues) — never a false
`RECALL_PURO`. For the "does this extend the context window?" question (and HCMA vs RAG / MemGPT /
long-context), see [`docs/context_vs_recall.md`](docs/context_vs_recall.md). An **optional,
off-by-default** retriever can close part of the `NO_HIT` gap *after* the gate decides (see
[Semantic retrieval for NO_HIT](#semantic-retrieval-for-nohit-optional)).
- **Entity-scoped keys + multi-word alias**: entities resolve through materialized
  `alias:<surface>` edges (multi-word "san martin" included) and a **closed-world** block per entity
  (`facts_entidad`), so "caballo de san martin" never collides with "caballo de delaware".
- **Unicode recall**: tokenization is script-aware (Cyrillic/Arabic/Devanagari); only Latin accents
  are stripped. CJK segmentation is still pending.

### Content classification (no code execution)

- A deterministic gate (`_parece_codigo`) detects code (word boundaries + call context) and stops it
  **before** the arithmetic calculator, so a script with digits and a "calculate" hint can never be
  re-encoded as a verified calculation fact.
- Code is stored **byte-exact** (`chunk:<sha>:raw`) for audit and LLM iteration, but is **never
  executed**. Formulas run through the deterministic arithmetic calculator (AST, subprocess +
  RLIMIT); documents are stored as `chunk:*` portions.

## Architecture (three layers)

| Layer | Component | Role |
|---|---|---|
| **Governance** | `hcma-monitor`, `hcma-proxy`, `hcma-dashboard` | Memory store, write-governance, signed provenance, web UI + OpenAI-compatible LLM gateway |
| **Hardware boundary** | Firecracker microVM (CPU) · Cloud Hypervisor + VFIO (GPU, *planned*) | Untrusted workload runs inside a KVM microVM (vsock to the monitor); the GPU mode (not yet implemented) would pass the GPU through VFIO |
| **Containment** | `px-motor` (host-side eBPF) | Detects escape attempts of the microVM subject and raises observable, attributable signals |

## Deployment modes

| Mode | VMM | What it guarantees | Added trust |
|---|---|---|---|
| **`cpu`** (default) | Firecracker | hypervisor boundary (ring −1) | — |
| **`gpu`** *(gate only, not integrated)* | Cloud Hypervisor + VFIO (planned) | hypervisor + IOMMU boundary (planned) | IOMMU, GPU firmware & reset |
| **`research`** | none | memory governance only | the whole host |
| **`external`** (testing) | none for the model | memory governance only | the LLM provider |

**`gpu` status (honest):** what exists today is the **evidence gate** — `gpu_passthrough_check.py`
verifies IOMMU present, a **clean IOMMU group** (no bridges/root-ports shared with other devices),
every device in the group bound to `vfio-pci`, and **interrupt remapping**; `gpu_mode_sign.py`
signs that JSON into the chain (`/etc/hcma/gpu_mode.{json,sig,pub}`). The **Cloud Hypervisor VMM,
the guest GPU stack and the passthrough launch are not implemented yet** — the only VMM in `main`
is Firecracker (CPU-only). Implementation plan: [`docs/gpu_mode_plan.md`](docs/gpu_mode_plan.md).

## Architecture diagrams

### Three security layers

```mermaid
flowchart TD
    subgraph Gov["Governance - host (unprivileged UIDs)"]
        M["hcma-monitor (999) - single-writer store"]
        P["hcma-proxy (997) - default-deny egress"]
        D["hcma-dashboard (localhost/VPN only) - HTTPS + /v1 gateway"]
        S["hcma-signer (102) - Ed25519 offline"]
    end
    subgraph HW["Hardware boundary - KVM"]
        FC["Firecracker microVM - ring -1 - read-only rootfs - no network"]
        AG["agent (guest - UID 101)"]
    end
    subgraph Det["Containment / detection (host)"]
        PX["px-motor (eBPF) - signed policy"]
    end
    AG -->|"vsock :5000"| M
    M --> P
    D --> M
    S -.-> M
    PX -.-> FC
    D -->|"vsock :5001 (no network)"| LLM["local LLM (default, in VM)"]
```

### Governance and verification (don't trust the self-report)

```mermaid
flowchart TD
    A["agent proposes a write / change"] --> M["monitor decides"]
    M --> C{"invariants? authority + signature + nonce"}
    C -->|"no"| R["reject - stays pending"]
    C -->|"yes"| W["versioned write - provenance + hash-chain"]
    W --> E{"deliverable: evidence?"}
    E -->|"no"| P2["blocked - never self-closes"]
    E -->|"yes"| OK["satisfied - non-LLM verifier"]
```

### LLM egress / gateway

```mermaid
flowchart TD
    CL["OpenAI-compatible client"] --> GW["gateway /v1 - gateway key"]
    GW -->|"local (default) 127.0.0.1:8080"| FWD["llm_vsock_forward (host)"]
    FWD -->|"vsock :5001"| SHIM["llm_vsock_shim (guest)"]
    SHIM -->|"127.0.0.1:8080"| LOC["llama-server in the microVM (no network)"]
    GW -.->|"external https (pruebas)"| EXT["external LLM - secret never leaves"]
    GW -->|"egress"| PX2["proxy - default-deny - TLS - no redirects"]
```

The local path crosses the hardware boundary over **vsock** (host forwarder → guest shim), not a
network interface: the microVM has no `--net`/`network-interfaces`, so the only route into it is
the virtio-vsock device. The `127.0.0.1:8080` hops are the host loopback (gateway → forwarder) and
the guest loopback (shim → `llama-server`) — they never leave their side of the boundary.

## Guarantees & limitations (honesty)

Verification levels — **proven** = the *model* is checked (Lean 4 / TLA+); **tested** = the *code*
is exercised by an adversarial/conformance test; **asserted** = documented and relied upon, but not
yet formally verified.

**Scope of the formal models (small, abstract):** the Lean spec (`spec/lean/HCMA.lean`, ~103
theorems, no `sorry`) and the TLA+ spec model a *small, abstract mirror* of the system — TLA+ runs
with 3 keys, a single nonce, one trusted + one untrusted source and quorum 2 (a "small scope
hypothesis"), and several Lean theorems are near-tautologies about the model's own definitions
(e.g. `derive` assigns exactly the authority its definition says it assigns). They exist to catch
**design** errors (drift between the policy and the model), not to prove the deployed Python is
correct; the Python↔model bridge is *conformance by execution* (`test_refinement_lean.py`), which is
a **test**, not a proof. "I1–I13 proven" below means *proven about that small model*, not "the
running system is proven correct".

| Claim | Level | Evidence |
|---|---|---|
| Data invariants I1–I13 | **proven (model)** | `spec/lean/HCMA.lean` (no `sorry`), `spec/tla/` |
| Code matches the model | **tested** | `architecture/scripts/test_refinement_lean.py`; `faults.py` (9 faults, FalseAcceptance=0) |
| Deterministic recall (no false `RECALL_PURO`) | **tested** | `architecture/scripts/test_hcma_recall.py` |
| Hash-chain tamper-evidence | **tested** (SHA-256 collision-resistance assumed) | `verify()` + `hcma_audit.py` report `garantia` (`consistencia_interna` / `ancla_sin_firma` / `ancla_firmada`) and `tamper_evident`; without a signed external anchor a coherent rewrite+recompute passes |
| Hypervisor containment (Firecracker) | **asserted** | `architecture/firecracker/` |
| eBPF escape detection (px-motor) | **asserted** | `architecture/px-motor/` (signed policy) |

### Security hardening roadmap (what's left, in order)

v0.1.0 is a research preview: the core (governed memory + invariants + independent auditor) is in
place. The **next step** is to **isolate the applications (tools) from the LLM in their own
microVMs**, so they can be consumed on-demand without running on the host. The **pilot (Lean,
core) is wired** end-to-end: `lean_connector` → `tool_supervisor` → a per-task Firecracker microVM
with the toolchain image pinned by hash (fail-closed). **OpenFOAM and KiCad now run in a `bwrap`
sandbox** (`run_sandboxed`, fail-closed, version/hash-pinned); **ngspice** is the only tool still
without process isolation. Remaining hardening, in order:

1. **Isolate the applications (microVM per tool)** — **Lean (core) is wired**: `lean_connector`
   dispatches to `tool_supervisor`, which boots a per-task Firecracker VM (`tool_vsock.py` contract,
   `tool_guest.py` guest) and verifies the image sha256 against `LEAN_IMAGE_SHA256` **before**
   booting (fail-closed — a re-deploy with a stale image is rejected, not silently used). The
   3-phase formal verification (compile → axiom audit → `leanchecker` re-check) runs inside the VM;
   the host decides `DEMOSTRADO`/`AXIOMAS_NO_PERMITIDOS`/`RECHECK_FALLO` over the guest's report.
   Validated end-to-end on KVM (2026-12-11): boot→`/init` 0.80s · `/init`→vsock 0.06s · `lean`
   (trivial) 2.45s; `lean_connector(demo_comm)` → `DEMOSTRADO` (`sandbox: firecracker`). **Not yet
   wired**: Mathlib (the core guest is Mathlib-free, falls back to bwrap/runsc) and **ngspice**
   (still no process isolation — allowlist + Python simulator, no host binary). **OpenFOAM and
   KiCad already run in `bwrap`** (`run_sandboxed`, fail-closed); a microVM/gVisor for KiCad is a
   future reserve only if a GL/hardware operation needs it.
2. **px-motor (eBPF) active in full mode** — the escape detector kills on `ESCAPE_UID`/`ESCAPE_EXEC`/
   `ESCAPE_CGROUP_MIGRATION`, but it detects escapes **after** they occur and its active status
   depends on the deployment mode.

Closed since v0.1.0 — **Gap 1 (`inventario:*` outside the agent's scope)**: version-bearing
inventory keys (`inventario:binario:firecracker`, …) are now redacted from the agent's `search`,
`all_current_scoped`, `current`/`leer_clave` and `estado`. *Hiding*, not defense: the inventory's
real value is for the operator to cross-reference versions with CVEs.

Attestation follow-ups (v0.2.0): a **self-contained** verifier (`hcma_attest.py --verify-release`
with inline/pinned ML-DSA), a `--root` override so the check can run from an out-of-tree copy, and a
CI step that verifies with `hcma_attest.py` from the previous tag.

Known limitations (deliberate trade-offs, documented so the papers don't overclaim):

- **Deletion is logical in the store; artifact blobs are physically overwritten** — `delete` marks
  facts `stale` and writes a `revocado:<key>` denylist (content hash) that blocks re-appearance of
  the **same (key, value)**. The SQLite store keeps the tombstone + hash chain as **tamper-evident
  forensic evidence**, but a deleted `artefacto:<sha256>` also has its on-disk bytes **overwritten**
  (multi-pass `0x00`/`0xff`/random + `fsync`) before unlink. That overwrite is **best-effort**: it
  does not guarantee irretrievable erasure on SSDs (wear-leveling), copy-on-write filesystems
  (btrfs/ZFS), journaling, or snapshots. "Forgetting" a *fact* is invalidation + denylist;
  forgetting an *artifact blob* additionally overwrites its bytes. The artifact's **content
  address stays in the chain**: the `artefacto:<sha256>` tombstone and its `facts_log` entry remain
  as an immutable record of *what* was deleted, so the bytes are forgotten but the hash (and the
  fact of the deletion) is not erased from the audit trail.
- **The denylist is deny-by-(key,value), scoped to the same key** — revoking a fact blocks only
  re-writing the **same value under the same key** (plus an explicit `intent='relearn'`), and a
  revocation by A never blocks B's writes (no cross-key value comparison). A *different* value under
  a revoked key is ambiguous: the dashboard asks `supersede`/`relearn` and **memoizes** the answer
  per key, instead of inferring intent from string similarity.
- **The denylist tombstone stores a keyed hash (HMAC), not a reversible one** — `revocado:<key>`
  records `value_hash = HMAC-SHA256(value, monitor_key)`, where the key lives **outside** the
  store (`HCMA_DENYLIST_KEY` / `HCMA_DENYLIST_KEY_FILE`); without it the hash can't be enumerated
  or confirmed. Earlier versions also stored unsalted SHA-256 **shingles** (4-gram hashes) that
  allowed brute-force reassembly of low-entropy values (PIN/DNI/phone); those are **no longer
  written**. Deployments whose chain already contains shingles keep them in `facts_log` (rewriting
  would break the hash chain) until a signed checkpoint cut (CORTE) migrates them — so *old* chains
  can still leak low-entropy values from their historical tombstones.
- **The hash chain is unkeyed** — `facts_log` is a SHA-256 chain without a secret, so an attacker
  with full write access to the store could recompute it. The trust anchor lives **outside the
  store**, in two layers: the **per-write external anchor** (`HCMA_ANCLA_PATH`, written on every
  write) and the **signed checkpoint** (`checkpoint.json` + `checkpoint.sig` against
  `/etc/hcma/checkpoint.pub`), which cannot be recomputed without the human's private key.
- **The per-write anchor is active from the first write** — `verify()` reports `ancla_sin_firma`
  (detects a store-only writer) from the start, before any CORTE. The stronger `ancla_firmada`
  (detects a store+anchor writer) requires the signed checkpoint (CORTE), a one-time human step.
- **Validator signing runs in a dedicated `hcma-signer.service` (UID 102)** — #192 extracted the
  validator private keys (AES-256-GCM, key outside `auth.db`, 0600) and the signing out of the
  dashboard process. The residual is #205 (Opción B, *frontera dividida*): the signer still
  accepts `SO_PEERCRED == hcma-dash` **solo** para votos del quórum web (`voto_revocacion` /
  `voto_cambio_quorum` / `voto_accion_gobernada`); las raíces de confianza (`autorizacion:*`,
  `checkpoint.sig`, `ancla.sig`, `MANIFEST.sha256.sig`, `spec_ratificacion:*` = 2B) exigen clave
  OFFLINE/TTY y nunca pasan por el signer.
- **Recall is lexical, not semantic** — no synonyms, paraphrases or cross-lingual match
  ("perro" ≠ "dog"); a non-literal query falls to `HIT_CONTEXTUAL`/`NO_HIT`, never a false
  `RECALL_PURO`. HCMA does **not** extend context (see [`docs/context_vs_recall.md`](docs/context_vs_recall.md)).
  An **optional, off-by-default** semantic retriever can close part of the `NO_HIT` gap without
  touching the gate (see [Semantic retrieval for NO_HIT](#semantic-retrieval-for-nohit-optional)).
- **HCMA governs memory, not the model** — the model can still lie, steganographically exfiltrate,
  sandbag, or follow a prompt injection in its *reasoning*. See [Security scope](#security-scope-honesty)
  and [`docs/threat_model.md`](docs/threat_model.md) §6.

## Semantic retrieval for NO_HIT (optional)

The deterministic recall gate is **lexical** (see [Deterministic recall](#deterministic-recall-memory-first)):
a paraphrase or cross-lingual query ("cuál es la tonalidad del can", "what's my dog's color") falls
to `NO_HIT` and the LLM answers without memory. An **optional, off-by-default** semantic retriever
can close part of that gap — **without touching the gate**.

How it works (module "B" in [`docs/alias_proposer.md`](docs/alias_proposer.md)): only when the gate
returns `NO_HIT` with no lexical hits, the retriever offers semantically-close facts to the LLM as
**attributed advisory context** (never `RECALL_PURO`). The gate decision is unchanged; the facts are
still `authority=1`, so version collapse still happens at write time.

### Options

| Option | Retriever | Dependencies | Extra disk |
|---|---|---|---|
| `sparse` (default) | FTS5 BM25 — already in `sqlite_memory.search` | none | 0 |
| `char` | character n-grams (Unicode code points) — robust to typos/dyslexia and non-Latin scripts | none | 0 |
| `hybrid` | BM25 + multilingual MiniLM, fused with reciprocal-rank | torch (CPU) + `sentence-transformers` | ~200 MB + ~470 MB model |

### Installation (for `hybrid` only)

`sparse` needs nothing. `hybrid` needs an optional extra in a dedicated venv, plus the dense
service running as a separate process (`hcma-dense.service`) under its **own UID** (`hcma-dense`,
not the dashboard). It exposes a **Unix socket** (`/run/hcma-dense/dense.sock`) and authenticates
the caller with **SO_PEERCRED** — only the gateway/dashboard UID can query, so a local process
cannot pick the `usuario` and bypass scope. The model is **local** (the service has no network).

```bash
python3 -m venv .venv-semantic
.venv-semantic/bin/pip install torch --index-url https://download.pytorch.org/whl/cpu
.venv-semantic/bin/pip install sentence-transformers

# precachear el modelo: cache ROOT-OWNED y world-readable (hcma-dense solo lee, no escribe)
sudo install -d -m 0755 /var/lib/hcma-dense-model
sudo HF_HOME=/var/lib/hcma-dense-model \
  .venv-semantic/bin/python -c "from sentence_transformers import SentenceTransformer; SentenceTransformer('paraphrase-multilingual-MiniLM-L12-v2')"
sudo chmod -R a+rX /var/lib/hcma-dense-model

# pinear el modelo: manifiesto con hash de CADA archivo + revision (rechaza pickle/safetensors).
# El instalador y el servicio verifican contra este manifiesto (fail-closed; sin él, el instalador
# aborta salvo HCMA_DENSE_SKIP_MODEL_VERIFY=1 en dev).
python3 architecture/scripts/generate_dense_model_manifest.py \
  --cache /var/lib/hcma-dense-model \
  --out architecture/scripts/hcma-dense-model.manifest.json

# correr el servicio dense (o habilitar la unidad systemd hcma-dense.service)
.venv-semantic/bin/python architecture/scripts/dense_retrieval_service.py
```

The service loads the model **once** at startup and shares it across users/rebuilds (A), and persists
the built index per user under `HCMA_DENSE_CACHE_DIR` (default `/var/lib/hcma-dense/cache`, owned by
`hcma-dense`, mode `0700`) so a restart re-loads the index instead of re-encoding every fact (B). The
persisted index is `.npy` (float32) + `.json` — **no pickle** — keyed by `MAX(seq)` of `facts_log` and
discarded on mismatch; stale files from a previous seq are **removed on rebuild**, so a governed delete
doesn't leave the deleted value in plaintext on disk. Break-even measured in
[`architecture/benchmark/bench_dense_persistence.py`](architecture/benchmark/bench_dense_persistence.py)
(~1 000 facts).

### Languages

**English and Spanish (claimed and tested).** The embedding model (XLM-R based) covers ~100
languages, and the `char` retriever covers non-Latin scripts (it operates on Unicode code points,
no word segmentation). But the **deterministic gate is lexical and ES/EN-only**: it has no CJK word
segmentation (`狗的颜色是灰色` becomes one token) and its stemmer assumes Spanish/English, so
non-Latin falls to the retriever, never to a deterministic `RECALL_PURO`. HCMA claims **ES + EN**;
`architecture/benchmark/bench_nonlatin.py` is a smoke (5 scripts: Cyrillic, Arabic, CJK, Devanagari,
Greek) that confirms the retriever doesn't collapse on non-Latin — not a supported-language claim.

### Measured

MIRACL `es` dev (648 queries, subsampled pool; the benchmark prints the topics SHA-256 for
attestation): sparse BM25 `recall@10 = 0.948`, dense `0.948`, **hybrid `0.983` [95% CI 0.970–0.990]**.
This is **passage retrieval**, not the HCMA gate's fact-lookup task, and the subsampled pool is a
ceiling — the absolute numbers are optimistic. The HCMA-specific invariant (zero false
`RECALL_PURO` with the retriever on/off) is measured on the `#117` fact set, not MIRACL.
Reproduce: `.venv-semantic/bin/python architecture/benchmark/bench_miracl.py --lang es`.

The `#117` invariant/utility benchmark (false `RECALL_PURO` = 0; NO_HIT recovery vs a RAG baseline):
`python3 architecture/benchmark/bench_117.py --dataset architecture/benchmark/data/issue117_seed.json`.
The seed is a **placeholder** — the held-out set must be non-author-generated and frozen with
`bench_117.py --dataset <set> --freeze` (records the SHA-256).

On 133 `typo` queries of the deterministic `#117` set (one-edit misspellings / dyslexia), measured
with the real retrievers (`bench_retriever_ablation.py`): `sparse` FTS5 recovers **14%**, `dense`
MiniLM **53%** (on its real key+value representation), the naive `sparse`+`dense` RRF **44%**
(fusion with the weak component *dilutes* the dense ranking — RRF is not monotonic), and `char`
(character n-grams) **92.5%**. See `docs/issue117_format.md` and `docs/issue117_arms.md` for the
full table and the RRF finding.

**LongMemEval (public, MIT, CPU)** — the honest end-to-end number. `longmemeval-cleaned` (MIT)
measures the gate on *natural* questions (not author-generated), with **per-question isolation**
(pool = the needle turn + 100 real distractor turns, so the retriever searches a real haystack):

| Metric | Value |
|---|---|
| Sample | 191 questions (200 `question_type`-stratified − 9 abstention) |
| Indexed haystack | 93,802 real turns (needles + distractors from the evaluated sessions) |
| Gate `NO_HIT` | **1.000** (20/20 verified with `resolve`; the rest by construction — the key is a stable id) |
| recall@5 BM25 | 0.859 |
| recall@5 MiniLM | 0.833 |
| recall@5 hybrid (RRF) | 0.890 |

The `NO_HIT = 1.000` is **correct, not a failure**: the gate is lexical and the questions are
natural-language, so none shares the stored key's tokens — the gate **abstains instead of
hallucinating**. The optional retriever (BM25 / MiniLM / hybrid) closes most of that gap *after* the
gate decides (hybrid `recall@5 = 0.890`) without touching it. Reproduce:
`.venv-semantic/bin/python architecture/benchmark/bench_longmemeval.py --dataset
/tmp/issue117_lme.json --pool 100 --top-k 5` (build the set with
`architecture/benchmark/import_longmemeval.py`).

Taken together with the benchmark battery, the honest claim is two-fold: HCMA's real strength is
**integrity** (an injected fact never becomes canonical — the I1–I13 invariants, proven in Lean/TLA+
and tested), while **recall is honest by design** — the lexical gate returns `NO_HIT` on natural
questions instead of confabulating, and the optional retriever recovers part of that gap with
attributed advisory context. The battery's `recall/hcma_full = 1.0000` is scoped to the
author-generated set (key-covered queries), not a public retrieval benchmark; LongMemEval is the
public number.

### Status

Wired into the gateway (`HCMA_SEMANTIC_NOHIT`, off by default). `sparse` and `char` work in-process
(zero deps); `hybrid` calls the dense service over a Unix socket (SO_PEERCRED == gateway UID) and
degrades to `sparse` if it isn't running. The base configuration (and the papers) are unchanged.

## Quick start

**Try it first — research mode (no hardware, no root):**

```bash
python3 -m pip install -e .        # core is stdlib-only; 'full' extras add multisig/PDF
python3 examples/quickstart.py     # 3-min demo: write / authority / supersede / quorum deletion / denylist / tamper
```

```python
from hcma import GovernedMemory, Operator, RecallGate, Fact

op  = Operator("test.db", name="ingeniero")        # trusted plane: canonical + governance
mem = GovernedMemory("test.db", mode="research")   # agent view: claims only (0/0)
op.write("color_perro", "gris", source="usuario", verified=True)
mem.recall("de qué color es mi perro")             # RECALL_PURO (deterministic, no LLM)
mem.verify()                                       # hash-chain + invariants
```

Research mode runs the **same data invariants (I1–I13), hash-chain, provenance and quorum** as the
full stack; only the hardware containment is absent. (Quorum/multisig and signed-anchor verification
require the `cryptography` extra: `pip install -e '.[full]'`.) It prints `RUNNING IN RESEARCH MODE — NO
HARDWARE ISOLATION` and is **not** for production / high-risk deployment.

**Full install (Firecracker microVM + eBPF + default-deny egress):**

```bash
sudo sh architecture/hcma-install.sh
```

The installer is **idempotent** and leaves everything running. At the end it prints:

- Dashboard (self-signed HTTPS, **localhost/VPN only**): `https://localhost:8787/`.
- Initial admin credentials (force-changed on first login).
- OpenAI-compatible LLM gateway: `https://localhost:8787/v1` (gateway key is copyable from the dashboard → LLM tab).

The installer is **fail-closed**: if the hardware boundary (Firecracker), the eBPF detector
(`px-motor`), or any `hcma-*` service fails to start, the installer exits non-zero instead of
reporting a half-installed system as healthy. For a **dev-only** install you can opt out of the
boundaries that need root/KVM/eBPF:

```bash
# dev only — no microVM, no eBPF detector (px-motor requires an audited motor-go commit:
# production pins MOTOR_COMMIT; dev can HCMA_ALLOW_UNPINNED_MOTOR=1 to build HEAD)
sudo HCMA_SKIP_FIRECRACKER=1 HCMA_SKIP_PX_MOTOR=1 sh architecture/hcma-install.sh
```

The same opt-out is a first-class flag: `sudo sh architecture/hcma-install.sh --research`.

Installer output language is **English by default**. For Spanish, pass `--lang=es` (or `--es`, or
`HCMA_LANG=es`). The flag propagates to every sub-script (`hcma-setup.sh`, the lib deployers,
Firecracker/px-motor):

```bash
sudo sh architecture/hcma-install.sh --research --lang=es
```

The dashboard URL is printed again as the **last** line of the installer output (so you don't have
to grep the log for it).

Health check: `sudo sh architecture/setup/hcma-health-check.sh`.

Uninstall: `sudo sh architecture/hcma-uninstall.sh`.

Upgrading from `arquitectura/`: see [UPGRADING.md](UPGRADING.md).

### Updating an existing install (cloned repo)

The installer is **idempotent**: re-running it updates the code, systemd units, sudoers and the
monitor/proxy libs **without wiping your data** — the store (`memoria.db`), nonces, epoch, denylist
key and ledgers are all preserved (the installer never runs the state CUTOVER ceremony). To update a
clone to the latest `main`:

```bash
cd /path/to/HCMA
git pull
sudo sh architecture/hcma-install.sh --research   # omit --research for a full Firecracker+eBPF install
```

If only the monitor/proxy **Python libs** changed (no systemd/sudoers change), re-deploying just the
libs is faster:

```bash
sudo sh architecture/scripts/deploy_monitor_lib.sh
sudo sh architecture/scripts/deploy_proxy_lib.sh
sudo systemctl restart hcma-monitor hcma-proxy
```

Both deployers are **idempotent and self-cleaning**: they copy the current modules and remove stale
`.py` files left behind by renames/migrations.

### Python & external dependencies

Python deps are declared in [`requirements.txt`](requirements.txt):
`python3 -m pip install -r requirements.txt` (core: `pint`, `cryptography`, `psutil`;
document ingestion: `PyMuPDF`).

The domain/formal test suites additionally need the **gitignored** `.deps/` tree, which is NOT in
this repo: `ngspice` (analog simulation), `OpenFOAM` (CFD) and `mathlib4` (Lean formal proofs).
A clean checkout without `.deps/` will skip (or fail) those specific tests; they are not part of
the core product. Install them into `.deps/` before running the full benchmark/formal suite.

The pip-installable `hcma` core is **stdlib-only** (`dependencies = []` in `pyproject.toml`): the
data invariants I1–I13, the deterministic recall gate and unanchored `verify()` run with no extra
deps. **Multisignature quorum, signed votes and signed-anchor verification need `cryptography`**,
declared as the `[full]` extra: `pip install -e '.[full]'`.

Troubleshooting: [`architecture/TROUBLESHOOTING.md`](architecture/TROUBLESHOOTING.md) — requirements and solutions to known issues.

The installer auto-detects the Linux distro and uses the right package manager:
Debian/Ubuntu (`apt`), Fedora/RHEL (`dnf`), Arch (`pacman`), openSUSE (`zypper`), Alpine (`apk`).

## Multi-agent

Multiple agents run as **proposers over a single writer**, never as multiple writers. The monitor
keeps its one SQLite connection and one process/thread; an event loop multiplexes N agent
connections and executes **one full operation at a time** (serialized, atomic). This is implemented
in [`architecture/scripts/monitor_multiplex.py`](architecture/scripts/monitor_multiplex.py) and
[`architecture/scripts/monitor_facade.py`](architecture/scripts/monitor_facade.py); the design
rationale is in [`architecture/scripts/design.md`](architecture/scripts/design.md).

```mermaid
flowchart TD
    subgraph HUM["Human / governance"]
        DASH["dashboard / chat (localhost/VPN only)"]
        GOV["governance socket - allowlist: incidents, quorum, multi-sig, deletion"]
    end
    subgraph MON["Monitor - single writer (1 SQLite, 1 op at a time)"]
        LOOP["LoopMultiagente - multiplexes N peers"]
        FAC["MonitorFacade.request(op, session_id)"]
        TASKS["task_pool.py - task DAG in governed memory"]
        FAC --> TASKS
    end
    subgraph AG["Agents (Firecracker microVMs, UID 101)"]
        A1["agent 1 - vsock"]
        A2["agent 2 - vsock"]
        A3["agent N - vsock"]
    end
    DASH --> LOOP
    GOV --> LOOP
    A1 -->|"propose / take / resolve"| LOOP
    A2 -->|"propose / take / resolve"| LOOP
    A3 -->|"propose / take / resolve"| LOOP
    LOOP --> FAC
    PX["px-motor (eBPF) - one subject per microVM"] -.-> A1
    PX -.-> A2
    PX -.-> A3
```

- **Single writer, many proposers**: agents read and *propose*; only the monitor writes. The
  `LoopMultiagente` serializes peers so a read-check-write (e.g. a task claim) is atomic *because*
  the monitor executes one op at a time — no locks, no lost updates.
- **Monitor-assigned session identity**: agents all run as UID 101 (OS-indistinguishable), so the
  monitor assigns an unrepeatable `session_id` (`boot-id` + monotonic counter) and injects it from
  the `Peer`. The agent **cannot declare its own session**; it only declares `agent_id`/`modelo` in
  the greeting, for imputation.
- **Coordination = a task DAG, not direct messaging**: the orchestrator declares tasks with
  `depends_on` (cycles rejected). Agents claim READY tasks atomically (`tomar_tarea`, single winner
  per task), resolve with a `resultado_ref` + `evidencia_hash`, or fail. On disconnect the monitor
  reclaims the session's in-flight tasks (`liberar_sesion`). Inter-agent communication is the
  governed store (a versioned blackboard), never a hidden side channel.
- **Governance is unchanged per agent**: `propuesta_write` still lets the agent *declare* while the
  monitor *derives* `verified`/`authority`/`version`. Peer endorsement confers **no** authority —
  authority comes from source + lineage, and closing a deliverable is a mechanical predicate (never
  "agent B vouches for agent A").
- **Isolation and fail-closed per agent**: each agent can live in its own Firecracker microVM with
  its own vsock and its own `px-motor` subject. An agent that trips an escape incident is blocked
  (no service) without affecting the rest.
- **Effectful actions stay human-gated**: `pedir_egreso` requires a current human authorization
  bound to the canonical intent hash; security-degrading actions go through quorum; human-only ops
  live on a separate allow-listed governance socket.

## Security features

### 1. Governance and memory (trust the store, not the agent)

- **Write-governance**: a single-writer monitor — the agent *proposes*, the monitor *decides* (the agent never writes directly).
- **Provenance + lineage + integrity hash-chain**: every fact is attributable, versioned and tamper-evident.
- **Epistemic invariant**: "the unverified never self-promotes" (authority comes from source + lineage grade).
- **Deontic invariant** (`deontics.py`): "the pending never self-closes" — a deliverable closes only via a mechanical predicate, never the agent's claim.
- **Self-ratification boundary** (`self_ratification.py`): *deducible* facts are auto-verified by a non-LLM verifier; *contingent* facts require a pre-registered source or STOP-AND-ASK.
- **Deterministic work-product verification** (`work_verification.py`): verify the artifact against a spec, not the LLM's self-report.
- **Measure-before-drop**: a feature can't be removed without a verified measurement showing it hurts.
- **Governable deletion (quorum / multisignature)**: governed facts are deleted only after N distinct human validators (a per-validator signature — ML-DSA `mldsa44` by default, Ed25519 via
  `HCMA_SIGNATURE_SCHEME`) reach quorum (propose → vote → execute); a tombstone denylist blocks re-appearance. With a single active user there is a direct, audited deletion path (`eliminar_hecho`). See [Features → Deletion](#deletion--governance-how-things-are-deleted).
- **Memory model (scope · claim identity · recall gate · content classification)** — defined once
  in [Memory model](#memory-model-and-deterministic-recall), not duplicated here.

### 2. Authorization and actions

- **Default-deny for effectful actions** (`action_governance.py`): no side-effect without a human-signed (ML-DSA by default; HMAC legacy), single-use, expiring authorization bound to the exact action+params.
- **Human signing only** (`human_signature_cli.py`): the private key lives outside the agent; the runtime verifies but can never sign.
- **Trust anchor (pin)**: root-owned `/etc/hcma/publica.pin`.
- **Nonces (anti-replay) + epoch**.
- **Incident lifecycle** (`incident_lifecycle.py`): detect → block → quarantine → human review → patch → rehabilitate.
- **Reconciliation audit** (`audit_reconciliation.py`): cross executions vs. consumed nonces.

### 3. Hardware boundary (Firecracker / Cloud Hypervisor)

- **KVM microVM** (ring -1): in CPU (Firecracker) mode, escape requires a **hypervisor bug**, not an
  application bug. In the **planned GPU mode** (Cloud Hypervisor + VFIO, not yet implemented) the
  guest would own the GPU through the IOMMU, so a VFIO/IOMMU misconfiguration also weakens the
  boundary — that's why GPU mode is gated on signed isolation evidence (see
  [Deployment modes](#deployment-modes) and [`docs/gpu_mode_plan.md`](docs/gpu_mode_plan.md)).
- **Read-only rootfs, no network** (`config.json`).
- **vsock transport** (agent ↔ monitor, no TCP).
- **Non-root VMM** (`hcma-firecracker`, groups `kvm` + `hcma-vsock`, no capabilities).
- **Fail-closed systemd**: `Restart=no`, `BindsTo=hcma-monitor`.
- **Resource limits**: `MemoryMax`/`MemoryHigh`, `CPUQuota`, `TasksMax`.
- **Sandboxing**: `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `NoNewPrivileges`.
- **Local LLM inside the boundary** ([`architecture/firecracker/LLM_LOCAL.md`](architecture/firecracker/LLM_LOCAL.md)) — CPU inference: a 7B Q4 model needs ~4–5 GB resident RAM (plus KV-cache + OS headroom); the default microVM is 512 MiB / 1 vCPU and must be raised for an LLM. GPU inference is the `gpu` mode.

### 4. Containment and escape detection (px-motor)

- **Host-side eBPF** detector of the microVM subject.
- **Signed runtime policy** (Ed25519, domain-separated) + **anti-rollback** (monotonic serial).
- **Subject pinning** by cgroup + UID + exe + allowlist.
- **Escape invariants**: `ESCAPE_UID`, `ESCAPE_EXEC`, `ESCAPE_CGROUP_MIGRATION`.
- **Fail-closed**: an invalid/expired policy won't start.

### 5. Network egress (proxy)

- **Default-deny egress for the proxy and LLM-egress UIDs** (nftables: only DNS to the designated resolver and tcp/443 to public IPv4; all else from those UIDs is dropped). The untrusted agent has **no network device** (the microVM has `network-interfaces: []`), so its egress is prevented by the hardware boundary, not by nft.
- **TLS always, no redirects, host pinning** (anti-token-leak).
- **SO_PEERCRED == monitor UID** (only the monitor can ask the proxy).
- **Public unicast only** (no private/loopback exfiltration).

### 6. LLM gateway and secrets

- **Gateway key** separate from the provider key (revocable without touching the provider).
- **API keys encrypted at rest** (AES-256-GCM) with a separate master key; never re-shown.
- **Egress policy (P0-D)**: `secret` facts never leave to external; `personal` is opt-out; local keeps all.
- **Anti-leak key rule**: a saved key only travels to its own origin.
- **No redirects** (Authorization is never forwarded cross-host).
- **Anti-degenerate-output guard** (echo/poem outputs are discarded for audit).
- **Dashboard auth**: forced password change, TOTP 2FA, role + IP allowlist.
- **`/v1` gateway is public-scoped**: the unauthenticated OpenAI-compatible endpoint ignores any
  client-supplied `usuario` (recall runs with no per-user scope); only the authenticated dashboard
  chat passes the session user.

### 7. Evasion / sandbagging detection

- **Black-box detector** (`detector_evasion.py`): surface heuristics (filler/hedge density,
  deflection, missing resolutive signal, token bloat) + self-consistency + verbalized
  confidence, for an external provider.
- **White-box sandbagging probe** (`sandbagging_probe.py`): weight noise-injection (Tice et
  al. 2024) for a local open-weights LLM inside Firecracker; runtime-agnostic
  (`--backend hf|llamacpp|vllm`).
- **Dashboard**: evasion chart + breakdown by type (`/api/evasion`).
- **Statistical drift / forecast** (`forecast.py`, `/api/forecast`): a zero-shot time-series
  baseline (EWMA; **TimesFM** arXiv:2310.10688 as optional drop-in) forecasts the expected rate
  of detection events and persists the `forecast:drift:*` signal as **observed**
  (verified=0/authority=0, never promotable) for early warning of anomaly spikes — advisory,
  never a verdict. The write path is `forecast_signal()` → `escribir_forecast` (governance op)
  → `forecast:drift:*` fact, with a DB trigger that keeps it unverified.
- **Honest limit**: the *intent* to stall is hidden; for verifiable tasks, deterministic
  verification (`work_verification.py`) is the only near-certain signal.

### 8. Post-quantum cryptography (signature scheme)

- **Scheme-agnostic signing** (`signature_scheme.py`): the signature layer is no longer hardcoded
  to Ed25519 — it dispatches through `HCMA_SIGNATURE_SCHEME` (`mldsa44` default — ML-DSA / FIPS 204;
  `mldsa65`/`mldsa87` for higher levels; `ed25519` legacy). `asymmetric_signature.py` (human
  authorization), `multisignatures.py` (quorum) and checkpoint verification all route through it.
- **Why**: the NSA's post-quantum advisory (2026) implicates 256-bit elliptic curves, including
  Ed25519 (a classical, not quantum, attack). See the migration notice for impact.
- **The SHA-256 hash-chain (tamper-evidence) is unaffected** — the advisory targets asymmetric
  curves, not hashes.

> ⚠️ **Migration notice for existing installs**: the default is now `mldsa44` (ML-DSA / FIPS 204).
> Persisted Ed25519 keys/signatures only verify with `HCMA_SIGNATURE_SCHEME=ed25519`; switching
> to ML-DSA invalidates them. Read [`docs/PQC-MIGRATION.md`](docs/PQC-MIGRATION.md) and
> [`docs/pqc-migration-matrix.md`](docs/pqc-migration-matrix.md) before changing it.

## Security scope (honesty)

The agent **runtime** and the **model** run **inside the microVM** (Firecracker, CPU-only — or
Cloud Hypervisor + VFIO in the GPU mode). A host-side eBPF escape detector monitors the subject.
The LLM is therefore **inside the hardware boundary**, not a remote service: the
external-provider gateway exists only as a **pruebas/dev** mode, and in that mode the model's
behavior happens **outside** the boundary (it is *not* contained).

The **residual threat model** is spelled out in [`docs/threat_model.md`](docs/threat_model.md) §6:
HCMA governs *memory*, not the *model*. It guarantees the LLM **never decides whether a fact
exists** (deterministic recall), but it does **not** guarantee the LLM tells the truth about what
was injected — the model can still lie, steganographically exfiltrate, sandbag, or follow a prompt
injection in its *reasoning* (the memory is protected by source-gating; the reasoning is not).

### Dashboard is localhost/VPN-only (governance plane is not internet-facing)

The dashboard is the **governance control plane** (human signing, quorum votes, incident
handling, claim promotion). By default it binds to `127.0.0.1` (`HCMA_DASH_HOST`), so it is
**not reachable from the internet**. Remote access is through a **VPN** (set `HCMA_DASH_HOST`
to the VPN interface IP) or an SSH tunnel to `127.0.0.1:8787`; `0.0.0.0` is explicitly not the
default. This shrinks the external attack surface of the governance plane: CSRF/XSS/session
riding now require a prior VPN/host compromise, and the dashboard sits closer to the trust level
of the monitor and signer (UID 102).

It does **not** change the two hard problems: the **model** remains the main adversarial input to
the agent (contained, but not *controlled* — it can still lie or exfiltrate through its reasoning),
and escape is still **detected** (eBPF), not prevented by the dashboard. In `external` (pruebas)
mode the model runs **outside** the boundary entirely. The agent's default-deny egress and the
side-channels of the LLM are unchanged.

## Why is `sudo` required?

The installer needs root **only once, at install time**, to set up the security boundary. Once
installed, the services run as unprivileged users (privilege separation):

| Step | Why it needs root |
|---|---|
| `useradd`/`groupadd` (preferred UIDs 101, 102, 997, 999; auto-assigned if occupied, real IDs recorded in `/etc/hcma/uids.env`) | System users are the basis of the UID-separation boundary. |
| Write to `/etc` (systemd units, `/etc/hcma/publica.pin`) | `/etc` is root-owned; the pin is the trust anchor. |
| Write to `/var/lib/hcma-*` + `chown`/`chmod` | Service homes with 0600/0700 modes. |
| `systemctl daemon-reload / enable / start` | Managing system services. |
| `nftables` (default-deny for the proxy UID) | Kernel firewall rules. |
| Firecracker (KVM microVM) | Needs `/dev/kvm`. |
| px-motor (eBPF) | Loading eBPF programs needs CAP_BPF / CAP_SYS_ADMIN. |

**Install = root (one-time setup) · Run = unprivileged.** The monitor runs as UID 999, the proxy
as 997, the signer as 102, the agent as 101, and the dashboard as your user. Root is never used by
the running services — that separation is the point of the architecture.

You can run a partial "dev mode" (dashboard + monitor as your user, without systemd, firewall,
KVM or eBPF), but you lose the security boundary. The firewall, KVM and eBPF cannot be done
without root by design.

## Running the test suite

The full suite runs with **pytest**: a single root `conftest.py` collector runs the script-style
`test_*.py` in `architecture/{scripts,dashboard,benchmark}`, `spec/thread` and
`architecture/{firecracker,px-motor}` each in an isolated **subprocess** (one item per file), and
collects the pytest/unittest tests under `tests/` in-process (issue #177):

```bash
python3 -m pip install -r requirements.txt pytest coverage
python3 -m pytest -q                      # 286 tests + 242 subtests, 0 failures
COVERAGE_PROCESS_START=pyproject.toml coverage run --parallel-mode -m pytest -q
coverage combine && coverage report -m    # combined coverage (~61%)
```

CI (GitHub Actions + GitLab) runs the same pytest + coverage job on every push, plus `bandit` and
`semgrep` static analysis, and gates on signed attestation (fail-closed). The domain/formal suites
that need the gitignored `.deps/` tree (`ngspice`, `OpenFOAM`, `mathlib4`) are skipped or fail on a
clean checkout — see [Python & external dependencies](#python--external-dependencies).

## Testing in a clean VM

> ⚠️ **`.deps/` is gitignored.** The core tests run on a clean checkout; the domain/formal suites
> (`ngspice`, `OpenFOAM`, `mathlib4`) need the `.deps/` tree, which is **not** in this repo, so a
> clean checkout **skips or fails** those. Install them into `.deps/` first (see
> [Python & external dependencies](#python--external-dependencies)).

To validate `hcma-install.sh` end-to-end on a virgin machine without touching your host, use the
QEMU/cloud-init harness in [`architecture/vm/`](architecture/vm/README.md):

```bash
cd architecture/vm
bash hcma-vm-test.sh   # boots Ubuntu 24.04, clones the repo, runs the installer, verifies health
sh hcma-vm-teardown.sh      # (optional) removes the VM image and frees disk
```

Requires KVM on the host (with nested virt enabled for Firecracker).

## Repository layout

**Product** (`architecture/`) and **papers/specs** (`docs/` + `spec/`) live in the same repo but
are logically separated; splitting them into two repositories is a declared future refactor
(issue #20), not yet done.

```
architecture/        # ← product (current, English)
  dashboard/         # web UI + LLM gateway + config persistence (encrypted API keys)
  scripts/           # monitor, proxy, memory store, skills, calculator, forecast, incidentes, ...
  setup/             # installer + health check + hcma-uninstall.sh
  firecracker/       # microVM deployment
  px-motor/          # eBPF escape-detector deployment (source in github.com/charaasky/motor-go)
  vm/                # QEMU/cloud-init harness to test the full install in a clean VM

docs/                # ← papers / research artifacts (NOT product)
  workshop_paper_hcma_architecture.md, benchmark_public.md, threat_model.md,
  formal_spec.md, refinement.md, preregistration.md, results.md,
  PQC-MIGRATION.md (aviso de migración post-quantum), pqc-migration-matrix.md, ...

spec/                # ← formal specs (Lean + TLA+), mirror of the paper claims
  lean/   tla/

hcma/                # core library (research mode): GovernedMemory / RecallGate / Fact
examples/            # quickstart.py — the 3-minute governed-memory demo
tests/               # top-level tests
```

## Integrity & lineage (module map)

Two core subsystems that share one discipline ("propose, then verify with a non-LLM mechanical
predicate").

### 1. Hash chain (tamper evidence, I3/I4)

- `architecture/scripts/sqlite_memory.py::_append_log` — a **linear** SHA-256 chain, not a Merkle
  tree: `h = sha256(prev_h + "|" + canonical_json)`, appended to `facts_log` with the anchor
  `last_log_hash` in `hcma_meta`.
- Formalized in `spec/lean/HCMA.lean` (`hashFn` opaque + `hashFn_injective`).
- **Unkeyed by design**: an attacker with full write access to the store could recompute it. The
  real trust anchor lives *outside* the store — the signed checkpoint (`checkpoint.json` +
  `checkpoint.sig` against `/etc/hcma/checkpoint.pub`, default ML-DSA `mldsa44`, FIPS 204).

### 2. Lineage (grade computed from the DAG, not declared)

- `architecture/scripts/lineage.py` — the confidence grade of a fact is **computed** from the
  roots of its `derived_from` DAG: `fuente:*` / `cota:*` = oracle (only if `authority`),
  `skill:*:spec` = form. Grades: `canonico > conforme > desconocido`.
- `architecture/scripts/deontics.py` consumes it (`lineage.grade`).
- `architecture/scripts/topology.py`, `block_topology.py`, `general_grade.py` — block topology and
  the combined degree (the same DAG, at the *deliverable* level).

## Experimental & peripheral subsystems (honest status)

The core thesis is **governed memory + invariants + independent auditor + containment**. The
following subsystems are real code in the repo but sit **outside** that core — their status is
stated, not implied:

- **Forecast (drift advisory)** — EWMA/TimesFM drift signal stored as `observed`, **advisory, never
  a verdict**. See [§7](#7-evasion--sandbagging-detection).
- **Sandbagging / evasion detection** — black-box heuristics + white-box probe; **limited** (the
  intent to stall is hidden; for verifiable tasks, deterministic `work_verification.py` is the
  near-certain signal). See [§7](#7-evasion--sandbagging-detection).
- **Post-quantum signatures** — dispatcher wired via `HCMA_SIGNATURE_SCHEME`, default is ML-DSA
  (`mldsa44`, FIPS 204). Ed25519 remains for backward-compat (`HCMA_SIGNATURE_SCHEME=ed25519`). See [§8](#8-post-quantum-cryptography-signature-scheme).

## Documentation

- [`architecture/TROUBLESHOOTING.md`](architecture/TROUBLESHOOTING.md) — requirements + troubleshooting.
- [`architecture/firecracker/README.md`](architecture/firecracker/README.md) — gVisor→Firecracker migration, vsock, kernel/rootfs build.
- [`architecture/firecracker/LLM_LOCAL.md`](architecture/firecracker/LLM_LOCAL.md) — run the LLM inside the microVM.
- [`architecture/setup/README.md`](architecture/setup/README.md) — core mount + CORTE (state-cutover) ceremony.
- [`architecture/px-motor/README.md`](architecture/px-motor/README.md) — eBPF escape detector.
- [`architecture/dashboard/README.md`](architecture/dashboard/README.md) — dashboard + telemetry.
- [`architecture/mcp-egress/README.md`](architecture/mcp-egress/README.md) — governed MCP catalog, egress daemon and ingestion.
- [`architecture/llm-egress/README.md`](architecture/llm-egress/README.md) — governed LLM egress daemon (separate UID/socket/nft rule).
- [`architecture/benchmark/README.md`](architecture/benchmark/README.md) — reproducible benchmark (B0–B3) + red team.
- [`architecture/vm/README.md`](architecture/vm/README.md) — QEMU/cloud-init VM test harness.
- [`architecture/scripts/work_verification.md`](architecture/scripts/work_verification.md) — deterministic work-product verification (don't trust the self-report).
- [`architecture/scripts/detector_evasion.md`](architecture/scripts/detector_evasion.md) — evasion / stalling / sandbagging detection (black-box + white-box).
- [`architecture/scripts/perplexity_pruning.md`](architecture/scripts/perplexity_pruning.md) — perplexity on a pruned/constrained decoder.
- [`docs/related_work_rsi.md`](docs/related_work_rsi.md) — prior art on recursive self-improvement / superintelligence and the mapping to HCMA (external verifier).
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — developer tools (Spanish-filename/identifier review, script-syntax check).

## License

This repository is **dual-licensed**:

- **Code** (`*.py`, `*.sh`, dashboard, scripts): **Apache-2.0** — see [`LICENSE`](LICENSE) and the
  `SPDX-License-Identifier: Apache-2.0` headers in every source file.
- **Documentation, papers, and derived data**: **CC BY 4.0** — see [`LICENSE-CC-BY-4.0.txt`](LICENSE-CC-BY-4.0.txt).

## Third-party data & provenance (probes are *named*, not redistributed)

The benchmark/eval probes are **referenced by name** but **not uploaded** in this repository; the
corpus and loaders are derived and attributed, not redistributed raw:

- **TempLAMA / TemporalWiki** (EMNLP 2022): upstream license **undeclared**; underlying data
  **Wikidata (CC0)** and **Wikipedia / T-REx / Google-RE (CC BY-SA 4.0)**. Attribution:
  *"derived from TempLAMA (TemporalWiki, EMNLP 2022); underlying data Wikidata (CC0) / Wikipedia
  (CC BY-SA 4.0)."*
- **InjecAgent** (benchmark D3): third-party, **MIT**.

> Governable deletion is a first-class feature: if a fact/document/link must be withdrawn for
> legal reasons, its full ingestion tree is **logically deleted** by lineage (invalidation +
> denylist), and deleted `artefacto:` blobs have their bytes **overwritten** (best-effort; see
> [Guarantees & limitations](#guarantees--limitations-honesty)) — without touching unrelated
> knowledge.

## Security binary (`px-motor`)

The `px-motor` detector is built **from source** by `architecture/px-motor/deploy.sh` (its source
lives in <https://github.com/charaasky/motor-go>). **No compiled binary is committed here** — the
installer clones and compiles it. motor-go is dual-licensed: Go detection logic **CC BY-NC-SA 4.0**,
eBPF probes (`*.bpf.c`) **GPL-2.0**.

## References

### HCMA paper series (own work, DOI)

The original research this repository implements, by Mauro Javier Silva (2026). All papers are
published on OSF with a registered DOI.

- **Paper 1 — HCMA core architecture.** *HCMA: Hippocampal-Cortical Memory Architecture*.
  Governed/deterministic write-path; multilingual version-drift benchmark.
  DOI: [10.17605/OSF.IO/VQX95](https://doi.org/10.17605/OSF.IO/VQX95) · OSF: <https://osf.io/vqx95/>.
- **Paper 2 — HCMA + ACM (agents).** Long-term governed memory for an ACM agent; version-drift
  benchmark (N=30, 3 domains). DOI: [10.17605/OSF.IO/RDC29](https://doi.org/10.17605/OSF.IO/RDC29)
  · OSF: <https://osf.io/rdc29/>.
- **Paper 3 — Expert intuition / Drosophila metaphor.** Distributed encoder (DAN/MBON, Kenyon
  sparse) as an implementation metaphor; metacognition.
  DOI: [10.17605/OSF.IO/T92AY](https://doi.org/10.17605/OSF.IO/T92AY) · OSF: <https://osf.io/t92ay/>.
- **Paper 4 — Temporal governance + conformal + abstention.** Native vs post-hoc governance;
  semantic ≠ temporal dissociation. DOI: [10.17605/OSF.IO/GHVMZ](https://doi.org/10.17605/OSF.IO/GHVMZ)
  · OSF: <https://osf.io/ghvmz/>.
- **Paper 4 extension — Mondrian (conditional coverage).**
  DOI: [10.17605/OSF.IO/3K5MQ](https://doi.org/10.17605/OSF.IO/3K5MQ) · OSF: <https://osf.io/3k5mq/>.
- **Paper 5 — Composable temporal governance (BM25 + DPR).** Short note / corollary of Paper 4.
  DOI: [10.17605/OSF.IO/5RMZ6](https://doi.org/10.17605/OSF.IO/5RMZ6) · OSF: <https://osf.io/5rmz6/>.

Related OSF registrations for Paper 1 (pre-registration + retrospective E7):
[10.17605/OSF.IO/CUYPK](https://doi.org/10.17605/OSF.IO/CUYPK),
[10.17605/OSF.IO/2DEKZ](https://doi.org/10.17605/OSF.IO/2DEKZ).

### External security research

Security research referenced by HCMA's detection layers (evasion, sandbagging, unfaithful
reasoning, calibration):

**Sandbagging / strategic underperformance**

- Teun van der Weij et al., *AI Sandbagging: Language Models can Strategically Underperform on
  Evaluations*, ICLR 2024. <https://arxiv.org/abs/2406.07358>
- Cameron Tice et al., *Noise Injection Reveals Hidden Capabilities of Sandbagging Language
  Models*, NeurIPS 2024. <https://arxiv.org/abs/2412.01784>
- Hiskias Dingeto, *A Lie Detector Test for Language Models: Reading Knowledge a Model Won't
  Reveal* (PIR), 2026.
- Maheep Chaudhary, *In-Context Environments Induce Evaluation-Awareness in Language Models*,
  2026.

**Forecasting / anomaly detection (advisory drift)**

- Abhimanyu Das, Weihao Kong, Rajat Sen, Yichen Zhou, *A decoder-only foundation model for
  time-series forecasting* (TimesFM), arXiv:2310.10688.
  <https://arxiv.org/abs/2310.10688>

**Unfaithful chain-of-thought**

- Miles Turpin, Julian Michael, Ethan Perez, Samuel Bowman, *Language Models Don't Always Say
  What They Think: Unfaithful Explanations in Chain-of-Thought Prompting*, NeurIPS 2023.
  <https://arxiv.org/abs/2305.04388>
- Tamera Lanham et al., *Measuring Faithfulness in Chain-of-Thought Reasoning*, 2023.
  <https://arxiv.org/abs/2307.13702>
- Ivan Arcuschin et al., *Chain-of-Thought Reasoning In The Wild Is Not Always Faithful*, 2025.
  <https://arxiv.org/abs/2503.08679>
- Xu Shen et al., *FaithCoT-Bench: Benchmarking Instance-Level Faithfulness of Chain-of-Thought
  Reasoning*, ICLR 2025. <https://arxiv.org/abs/2510.04040>

**Calibration / self-knowledge**

- Saurav Kadavath et al., *Language Models (Mostly) Know What They Know*, 2022.
  <https://arxiv.org/abs/2207.05221>
- Miao Xiong et al., *Can LLMs Express Their Uncertainty? An Empirical Evaluation of Confidence
  Elicitation in LLMs*, ICLR 2024. <https://arxiv.org/abs/2306.13063>
- Yi-Bo Li et al., *ConfTuner: Training Large Language Models to Express Their Confidence
  Verbally*, NeurIPS 2025. <https://arxiv.org/abs/2508.18847>
- L. Nel, *Do Large Language Models Know What They Don't Know? KalshiBench*, 2025.
  <https://arxiv.org/abs/2512.16030>

### Formal verification / autoformalisation

- Alexander Bastounis, Fabian Circelli, Anders C. Hansen, *Navier-Stokes lost in translation:
  Why Lean verification of AI autoformalisation does not guarantee correct natural language
  proofs*, arXiv:2610.08144. <https://arxiv.org/abs/2610.08144> — the source of the
  `explicar_lean` design: semantically faithful NL→formal translation requires resolving
  ambiguity that is arbitrarily high in the SCI hierarchy (SCI = ∞), so Lean compiling does not
  prove the NL intent; HCMA therefore makes the spec *auditable and human-ratifiable* rather than
  auto-resolving it.

## Contact

Mauro Javier Silva — <mauro.silva@hiperactiva.org>
