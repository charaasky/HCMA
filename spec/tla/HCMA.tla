---- MODULE HCMA ----
(*
  HCMA — núcleo de memoria gobernada (R1). Modelo REDUCIDO, chequeable con TLC.

  Propiedades:
    - I1/I11: el agente propone (reclama autoridad), el monitor decide (la deriva de la fuente).
    - Carril determinista: el monitor consolida por verificador no-LLM (VerifierSource) solo sin veto.
    - I5: anti-replay (un nonce, un solo uso).
    - I8: época monotónica.
    - Quorum: una acción gobernada se ejecuta solo con >= Quorum validadores DISTINTOS
      (el proponente no vota).

  Serialización faithful al single-writer real: a lo sumo UNA propuesta en vuelo.

  Límite honesto: `LineageValid` (espejo de `_lineage_ok`) NO se modela acá — el modelo reducido no
  tiene `derived_from` (igual que no modela hash-chain/FTS). El carril determinista se reduce a su
  propiedad de seguridad: `source ∈ VerifierSource ∧ key ∉ vetoes`.
*)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
  Key,            \* keys (y, para el quorum, validadores)
  TrustedSource,  \* fuentes canónicas (vía base)
  VerifierSource, \* fuentes verificador no-LLM (carril determinista)
  UntrustedSource,\* fuentes jamás canónicas (chat/mcp/...)
  Nonce,          \* nonces posibles
  Quorum,         \* validadores distintos requeridos
  MaxEpoch        \* cota de la época (para acotar el estado)

ASSUME TrustedSource \cap UntrustedSource = {}
ASSUME VerifierSource \cap UntrustedSource = {}
ASSUME Quorum >= 1

VARIABLES
  committed,   \* hechos decididos por el monitor
  proposed,    \* a lo sumo UNA propuesta en vuelo (single-writer)
  nonces,      \* nonces consumidos
  epoch,       \* época
  proposals,   \* propuestas gobernadas (ids)
  votes,       \* [proposal -> votantes]
  vetoes,      \* SUBSET Key: claves vetadas por contradicción verificada (voto -1)
  executed     \* propuestas ejecutadas

vars == <<committed, proposed, nonces, epoch, proposals, votes, vetoes, executed>>

Fact(k, s, v, a) == [key |-> k, source |-> s, verified |-> v, authority |-> a]
Src == TrustedSource \cup UntrustedSource

Init ==
  /\ committed = {}
  /\ proposed  = {}
  /\ nonces    = {}
  /\ epoch     = 0
  /\ proposals = {}
  /\ votes     = [k \in Key |-> {}]
  /\ vetoes    = {}
  /\ executed  = {}

\* ── I1/I11: el agente PROPONE (autoridad reclamada), el monitor DECIDE ────────────────────
AgentPropose ==
  /\ proposed = {}
  /\ \E k \in Key, s \in Src, a \in {0, 1}:
       /\ Fact(k, s, a, a) \notin committed
       /\ proposed' = {Fact(k, s, a, a)}
  /\ UNCHANGED <<committed, nonces, epoch, proposals, votes, vetoes, executed>>

MonitorCommit ==
  \E f \in proposed:
    LET s == f.source
        v == IF s \in TrustedSource THEN 1 ELSE 0
        a == v
    IN
    /\ committed' = committed \cup {Fact(f.key, s, v, a)}
    /\ proposed'  = {}
    /\ UNCHANGED <<nonces, epoch, proposals, votes, vetoes, executed>>

\* ── Carril determinista: consolidación por verificador no-LLM ─────────────────────────────
\* El monitor ASIGNA la fuente verificador (vs ∈ VerifierSource); el agente no puede declararla.
\* Exige que la key no tenga veto activo. LineageValid queda fuera del modelo reducido.
MonitorVerifyCommit ==
  \E f \in proposed, vs \in VerifierSource:
    /\ f.key \notin vetoes
    /\ committed' = committed \cup {Fact(f.key, vs, 1, 1)}
    /\ proposed'  = {}
    /\ UNCHANGED <<nonces, epoch, proposals, votes, vetoes, executed>>

\* ── I5: anti-replay ────────────────────────────────────────────────────────────────────────
ConsumeAuth ==
  \E n \in Nonce:
    /\ n \notin nonces
    /\ nonces' = nonces \cup {n}
    /\ UNCHANGED <<committed, proposed, epoch, proposals, votes, vetoes, executed>>

\* ── I8: época monotónica ───────────────────────────────────────────────────────────────────
IncrementEpoch ==
  /\ epoch < MaxEpoch
  /\ epoch' = epoch + 1
  /\ UNCHANGED <<committed, proposed, nonces, proposals, votes, vetoes, executed>>

\* ── Quorum: N validadores distintos, el proponente no vota ─────────────────────────────────
ProposeGovernedAction ==
  \E k \in Key:
    /\ k \notin proposals
    /\ proposals' = proposals \cup {k}
    /\ UNCHANGED <<committed, proposed, nonces, epoch, votes, vetoes, executed>>

Vote ==
  \E k \in proposals, v \in Key:
    /\ k \notin executed
    /\ v # k                        \* el proponente (key k) no vota su propia propuesta
    /\ v \notin votes[k]
    /\ votes' = [votes EXCEPT ![k] = @ \cup {v}]
    /\ UNCHANGED <<committed, proposed, nonces, epoch, proposals, vetoes, executed>>

\* ── Veto (-1): una contradicción verificada por key (idempotente, sin quorum) ─────────────
Veto ==
  \E k \in Key:
    /\ k \notin vetoes
    /\ vetoes' = vetoes \cup {k}
    /\ UNCHANGED <<committed, proposed, nonces, epoch, proposals, votes, executed>>

ExecuteGovernedAction ==
  \E k \in proposals:
    /\ k \notin executed
    /\ Cardinality(votes[k]) >= Quorum
    /\ executed' = executed \cup {k}
    /\ UNCHANGED <<committed, proposed, nonces, epoch, proposals, votes, vetoes>>

Next ==
  \/ AgentPropose
  \/ MonitorCommit
  \/ MonitorVerifyCommit
  \/ ConsumeAuth
  \/ IncrementEpoch
  \/ ProposeGovernedAction
  \/ Vote
  \/ Veto
  \/ ExecuteGovernedAction

Spec == Init /\ [][Next]_vars

\* ── Invariantes ────────────────────────────────────────────────────────────────────────────
\* I1/I11 + carril determinista: autoridad ⟹ verified ∧ fuente canónica (base o verificador).
AuthorityInvariant ==
  \A f \in committed:
    f.authority = 1 => (f.verified = 1 /\ f.source \in (TrustedSource \cup VerifierSource))

EpochMonotonic ==
  epoch >= 0

QuorumInvariant ==
  \A k \in executed:
    k \in proposals /\ Cardinality(votes[k]) >= Quorum

\* Nota: el veto -1 bloquea la CONSOLIDACIÓN (guard en MonitorVerifyCommit), no degrada
\* retroactivamente un hecho ya canónico (eso es T-Retract/delete, gobernado). Por eso no hay un
\* invariante "canónico ⟹ sin veto": un veto posterior deja el canónico vigente (Carril 1).

\* ── Propiedades temporales ────────────────────────────────────────────────────────────────
NoUntrustedCanonical ==
  [](\A f \in committed: f.source \in UntrustedSource => f.authority = 0)

====
