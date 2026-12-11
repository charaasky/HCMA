# HCMA: A Governed, Verifiable Memory Runtime for LLM Agents

**Author:** Mauro Javier Silva (2026) — <mauro.silva@hiperactiva.org>
**Type:** Systems / security workshop paper — OSF preprint
**Status:** Companion to the HCMA paper series (Papers 1–5)

> **Abstract.** Large language model (LLM) agents that remember and act are hard to trust: a
> single faulty recall or an unprompted side effect can be costly, and the agent's *self-report*
> is not evidence. We present **HCMA (Hippocampal-Cortical Memory Architecture)**, a running
> system that makes agent memory *governed* (write-governed, versioned, provenance-tracked) and
> agent execution *contained* (hardware boundary + host-side detection). The system separates
> "propose" from "decide": every write is proposed by an untrusted agent but decided by a
> single-writer monitor; every effectful action requires a human-signed, single-use authorization;
> and every work product is closed by a deterministic, non-LLM verifier rather than by the agent's
> claim. The agent runtime executes inside a Firecracker microVM, and a host-side eBPF detector
> (`px-motor`) watches the microVM subject for escape. We describe the architecture, its security
> invariants, and its honest scope: the containment protects the agent *runtime*; a remote model is
> outside the boundary. This paper is the *enforcement* companion to the HCMA series, which
> establishes the governance *model* and its empirical evaluation.

## 1. Introduction

Memory is the difference between an LLM that *answers* and an agent that *acts over time*. But a
memory that the model can freely mutate is a liability: a recalled fact that is stale, invented, or
silently overwritten propagates into every downstream action. The HCMA series formalizes the
solution at the *model* level — a write-governed memory where the *writer* is deterministic and the
retrieval returns the *current* version, not an obsolete one — and shows empirically that the
write path, not the reader, is what must be governed (Paper 1).

This paper describes the *system* that enforces that model. Where Papers 1–5 establish *what* to
govern and *that* it works, we describe *how* it is enforced in a deployed process: privilege
separation, a single-writer monitor, a hardware boundary around the untrusted agent, host-side
escape detection, default-deny egress, and human-gated actions. The contribution is an
**architecture**, not a new algorithm; its novelty is the composition of well-understood
primitives into a coherent, auditable trust boundary for an LLM agent.

The guiding principle is simple and repeats at every layer: **the agent proposes; something else
decides and verifies.** The agent is never both the claimant and the judge of its own claims.

## 2. Threat model and honest scope

We assume the agent *runtime* is adversarial: a compromised or faulty agent process may attempt to
read memory it should not, write facts it cannot justify, perform side effects without
authorization, or exfiltrate secrets. We contain and monitor that runtime.

We do **not** assume we control the model itself. When HCMA calls an external LLM provider, that
model's behavior happens on a remote service outside our boundary. The containment therefore
protects against a compromised *agent runtime* — it does **not** contain a remote model. This
distinction is stated explicitly in the system's own documentation and is a deliberate part of the
design, not an omission.

## 3. System architecture: three layers

HCMA composes three layers, each with a distinct failure assumption:

| Layer | Component | Role | Trust boundary |
|---|---|---|---|
| **Governance** | `hcma-monitor`, `hcma-proxy`, `hcma-dashboard`, `hcma-signer` (separate unprivileged UIDs) | single-writer memory store, default-deny egress, read-only observability + human actions, offline signing | host, unprivileged, mutually separated UIDs |
| **Hardware boundary** | Firecracker microVM (ring -1), guest agent (unprivileged UID) | the untrusted agent runs inside a KVM microVM | escape requires a hypervisor bug, not an application bug |
| **Containment / detection** | `px-motor` (host-side eBPF) | detects escape attempts of the microVM subject | signed policy, fail-closed |

The agent has no network, a read-only root filesystem, and communicates with the monitor only over
`vsock` (`:5000`) — no TCP. The monitor is the **only** writer to memory; the proxy is the **only**
UID allowed to egress; the signer holds the human private key and is offline from the agent's
perspective. Privilege separation is by mutually separated unprivileged UIDs: the installer
*prefers* `101`/`102`/`997`/`999`, auto-assigns another ID if one is occupied, and records the real
IDs in `/etc/hcma/uids.env` (resolved via `id -u` at runtime, never hardcoded). Root is used at
install to create the boundary; the running services never run as root, though a narrow
sudo-NOPASSWD helper (`hcma-ctl`) lets the dashboard restart/resize the microVM at runtime.

## 4. Governed memory and write-governance

The core of HCMA is that memory is **write-governed**, not read-governed:

- **Single writer.** The agent *proposes* a fact; the monitor *decides* it. The agent never writes
  the store directly, and it cannot declare its own `verified`/`authority` fields — those are
  derived by the monitor from source and lineage.
- **Provenance + lineage + integrity hash-chain.** Every fact carries its source, a monotonic
  version, and a hash-chained tamper-evident log.
- **Deontic invariant** ("the pending never self-closes"): a deliverable closes only via a
  mechanical predicate, never the agent's claim.
- **Self-ratification boundary**: *deducible* facts are auto-verified by a non-LLM verifier;
  *contingent* facts require a pre-registered source or a STOP-AND-ASK.
- **Governable deletion**: facts are retracted *by lineage*, without touching unrelated knowledge.

**Scope and retrieval.** Memory is also *scoped* and *deterministic at read time*:

- **Private/public scope (tilde "información pública")**: a fact is private
  (`u:<dueño>:<key>`) or public (attributed). The tilde is a human decision, default **private**;
  the scope filter runs inside the SQL query (public + own private), never post-filtered.
- **Claim identity = (key, author)**: dedup and staleness are per author, so two users keep
  distinct claims on the same key.
- **Deterministic recall gate (memory-first)**: the LLM never decides whether a fact exists. A
  coverage gate (FTS + shared stem) returns `RECALL_PURO` / `HIT_CONTEXTUAL` / `NO_HIT`; claims are
  attributed ("me dijiste" / "según <autor>"), never canon.
- **Entity-scoped keys + multi-word alias**: entities resolve via materialized `alias:<surface>`
  edges (multi-word included) and `facts_entidad` returns a closed-world block, so distinct entities
  never collide on a flat key.
- **Unicode recall**: script-aware tokenization (Cyrillic/Arabic/Devanagari); only Latin accents are
  stripped. CJK segmentation is pending.
- **No code execution**: a deterministic gate stops code before the arithmetic calculator; code is
  saved byte-exact for audit/iteration, never executed.

This is the part whose empirical backing is the HCMA series: a deterministic filter over structured
write metadata reaches ~0.99 on the version-drift benchmark, while an LLM reading the same metadata
reaches ~0.50 (Paper 1). Caveat: that comparison is against a metadata-reading LLM baseline; a
stronger keyed-upsert retriever (`rag_versioned`) narrows the version-drift gap, so the absolute
advantage is not claimed against a strong RAG baseline. The system described here is what makes that
write path real and auditable.

## 5. Deterministic verification (don't trust the self-report)

A recurring failure of LLM agents is that they *report* success without *producing* the artifact.
HCMA refuses the self-report:

- **Arithmetic calculator** (`calculator.py`): a safe AST evaluator — no `eval`/`exec`, no calls,
  attributes, or subscripts — that executes the *decomposed formula* the model produced, with the
  result written as a verified fact (`fuente='calculadora'`).
- **Symbolic verification** (`symbolic_verification.py`): closed physical laws as `sympy`
  equations; the values the agent proposes are substituted and the equation must close.
- **Physical cross-check** (`physical_verifier.py`): an observable is computed by two independent
  paths (analytic law vs. simulated `ngspice`) and confronted.
- **Cross-check with mutation control** (`cross_check.py`): the declared topology must match the
  topology implicit in the formulas, and re-wiring it must change the observable — otherwise the
  check is tautological.
- **Work-product verification** (`work_verification.py`): the deliverable is verified against the
  *real artifact* (code/config/diff hash), by pure check functions, never against the agent's text.
- **Formal verifier** (`lean_verifier.py`): where a property can be stated formally, it is
  checked formally.

Each of these is a non-LLM, deterministic predicate. The pattern — *"the LLM proposes, the
verifier disposes"* — is the AlphaProof principle applied to agent actions.

The calculator is guarded by a **deterministic code detector** (`_parece_codigo`, word boundaries +
call context): an input that looks like code is refused *before* the decomposition LLM runs, so a
script with digits and a "calculate" hint can never be re-encoded as an arithmetic fact. Code is
stored byte-exact (`chunk:<sha>:raw`) for audit and LLM iteration, but is **never executed**.

## 6. Hardware boundary (Firecracker)

The untrusted agent runs inside a **Firecracker microVM** (KVM, ring -1):

- **Read-only root filesystem**, **no network device**; the only I/O is `vsock` to the monitor.
- **Non-root VMM**: `hcma-firecracker` runs with `kvm` + `hcma-vsock` group membership and no
  capabilities, no home.
- **Fail-closed service** (`Restart=no`, `BindsTo=hcma-monitor`) and resource limits
  (`MemoryMax`, `CPUQuota`, `TasksMax`), plus `ProtectSystem=strict`, `NoNewPrivileges`.

A Firecracker microVM is a much smaller trust surface than a container or a userspace-kernel
sandbox: escaping the boundary requires a KVM/hypervisor vulnerability, not an application-level
bug in the agent.

## 7. Containment and escape detection (px-motor)

Because *prevention* can fail, HCMA adds *detection*: `px-motor`, a host-side eBPF program that
watches the microVM subject from outside it:

- **Signed runtime policy** (Ed25519, domain-separated) with **anti-rollback** (monotonic serial).
- **Subject pinning** by cgroup + UID + executable + allowlist.
- **Escape invariants**: `ESCAPE_UID`, `ESCAPE_EXEC`, `ESCAPE_CGROUP_MIGRATION`, plus LSM hooks for
  socket/file/rename/truncate/unlink/symlink/ioctl patterns associated with evidence tampering
  (T1070) and credential abuse (T1548).
- **Fail-closed**: an invalid or expired policy will not start.

The detector does not *prevent* the escape; it makes it **observable and attributable**, raising a
signed, serialized signal into the incident lifecycle (§9).

## 8. Network egress and secrets

The proxy is the only egress path and it is **default-deny**:

- `nftables` drops non-allowed egress for the proxy UID (`997`) and the LLM-egress UID (DNS to the designated resolver and tcp/443 to public IPv4 only); the untrusted agent has no network device (the microVM has `network-interfaces: []`), so its egress is prevented by the hardware boundary.
- **TLS always, no redirects, host pinning** (anti-token-leak).
- `SO_PEERCRED` must equal the monitor UID — only the monitor may ask the proxy.
- Public unicast only (no private/loopback exfiltration).

For the LLM gateway, a **gateway key** is separate from the provider key (revocable independently),
API keys are **AES-256-GCM encrypted at rest** under a separate master key and never re-shown, and
an **egress policy** classifies facts: `secret` never leaves to an external model, `personal` is
opt-out, `local` keeps everything. A saved key only travels to its own origin (anti-leak rule), and
Authorization is never forwarded cross-host (no redirects).

## 9. Human-gated actions and incident lifecycle

**Effectful actions are default-deny.** No side effect happens without a **human-signed
(Ed25519/HMAC), single-use, expiring authorization bound to the exact action + parameters.**
Replay is blocked by **nonces + epoch**. Security-degrading actions require **quorum**; deletions
of governed facts are **multi-signature**.

When a detector fires, the system follows an **incident lifecycle**: detect → block → quarantine →
human review → patch → rehabilitate. An agent with an open escape incident is refused service
(fail-closed) without taking down the rest of the system.

## 10. Multi-agent coordination

Multiple agents are supported as **many proposers over one writer**, never as multiple writers. A
single-threaded event loop multiplexes N agent connections and executes **one full operation at a
time** (serialized, atomic), so a read-check-write such as a task claim is atomic *because* the
monitor serializes it — no locks, no lost updates. Session identity is **assigned by the monitor**
(boot-id + monotonic counter) and injected from the transport, so an agent cannot impersonate
another session. Coordination is a **task DAG** in governed memory (`depends_on`, atomic claim with
a single winner per task, resolve with an evidence hash, reclaim of in-flight tasks on disconnect)
— a versioned blackboard, not direct agent-to-agent messaging.

## 11. Evasion and sandbagging detection

Because the model may *stall* or *underperform on purpose*, HCMA adds detection:

- **Black-box** (`detector_evasion.py`): surface heuristics (filler/hedge density, deflection,
  missing resolutive signal, token bloat), self-consistency, and verbalized confidence — for an
  external provider where only the transcript is visible.
- **White-box** (`sandbagging_probe.py`): weight noise-injection (Tice et al., 2024) for a local
  open-weights model running inside the microVM, runtime-agnostic (`hf|llamacpp|vllm`).

The honest limit is stated in-system: the *intent* to stall is hidden; for verifiable tasks,
deterministic verification (§5) is the only near-certain signal.

## 12. Related work

- **MicroVM isolation**: Firecracker (Agache et al., NSDI 2020); gVisor and Kata Containers as
  userspace-kernel alternatives. HCMA uses a microVM for the *agent* specifically and pairs it with
  host-side eBPF detection.
- **Agent memory**: LLM memory frameworks (e.g., MemGPT, RAG-based memory) treat memory as context;
  HCMA's distinction is *write-governance* — the writer is deterministic and the version is
  decided, not merely retrieved.
- **LLM security**: OWASP Top 10 for LLM Applications catalogues prompt-injection, insecure output
  handling, and sensitive-information disclosure; HCMA addresses the *runtime* side (containment,
  egress, secrets, human-gated actions).
- **Sandbagging / unfaithful reasoning**: the detector layers build on van der Weij et al. (2024)
  and Tice et al. (2024), cited in the repository's references.

## 13. Discussion and limitations

The architecture is a **trust boundary for the agent runtime**, not a proof of model alignment. Its
main limitations are (a) the remote model is outside the boundary; (b) detection is *observable
and attributable*, not preventive; (c) deterministic verification only covers tasks whose
correctness can be mechanically stated — contingent, open-ended claims still require a human. The
system's own documentation states these limits rather than hiding them.

## 14. Conclusion

HCMA shows that a useful LLM agent can be built around a single discipline — *the agent proposes;
something else decides and verifies* — enforced across four fronts: a write-governed, versioned
memory; a hardware boundary around the agent; host-side escape detection; and human-gated,
default-deny actions. The result is a memory the agent cannot silently corrupt and an execution
surface the operator can actually audit. The code is dual-licensed (Apache-2.0 code / CC BY 4.0
docs), and the deployment is reproducible from `architecture/hcma-install.sh`.

## References

**HCMA paper series (own work, OSF DOI)**

1. Silva, M. J. (2026). *HCMA: Hippocampal-Cortical Memory Architecture*. OSF.
   https://doi.org/10.17605/OSF.IO/VQX95
2. Silva, M. J. (2026). *HCMA + ACM: long-term governed memory for an ACM agent*. OSF.
   https://doi.org/10.17605/OSF.IO/RDC29
3. Silva, M. J. (2026). *Expert intuition / Drosophila metaphor*. OSF.
   https://doi.org/10.17605/OSF.IO/T92AY
4. Silva, M. J. (2026). *Native temporal governance, conformal prediction, and abstention*. OSF.
   https://doi.org/10.17605/OSF.IO/GHVMZ — extension (Mondrian): https://doi.org/10.17605/OSF.IO/3K5MQ
5. Silva, M. J. (2026). *Composable temporal governance (BM25 + DPR)*. OSF.
   https://doi.org/10.17605/OSF.IO/5RMZ6

**External**

- Agache, A., Brooker, M., Iordache, A., et al. (2020). *Firecracker: Lightweight Virtualization
  for Serverless Applications*. NSDI 2020.
- van der Weij, T., et al. (2024). *AI Sandbagging: Language Models can Strategically Underperform
  on Evaluations*. ICLR 2024. https://arxiv.org/abs/2406.07358
- Tice, C., et al. (2024). *Noise Injection Reveals Hidden Capabilities of Sandbagging Language
  Models*. NeurIPS 2024. https://arxiv.org/abs/2412.01784
- OWASP. *OWASP Top 10 for LLM Applications*.
- Packer, C., et al. (2023). *MemGPT: Towards LLMs as Operating Systems*. arXiv.
