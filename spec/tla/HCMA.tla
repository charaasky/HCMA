---- MODULE HCMA ----
(*
  HCMA — núcleo de memoria gobernada (R1). Modelo REDUCIDO, chequeable con TLC.

  Propiedades:
    - I1/I11: el agente propone (reclama autoridad), el monitor decide (la deriva de la fuente).
    - Carril determinista: el monitor consolida por verificador no-LLM (VerifierSource) solo sin veto.
    - Carril 2 (cuarentena + voto asimétrico): un claim consolida por quórum θ de clases de
      independencia DISTINTAS (peso +1) y sin veto -1; el LLM/observado (peso 0) jamás suma +1.
    - I5: anti-replay (un nonce, un solo uso).
    - I8: época monotónica.
    - Quorum: una acción gobernada se ejecuta solo con >= Quorum validadores DISTINTOS
      (el proponente no vota).

  Serialización faithful al single-writer real: a lo sumo UNA propuesta en vuelo.

  Límite honesto: `LineageValid` (espejo de `_lineage_ok`) NO se modela acá — el modelo reducido no
  tiene `derived_from` (igual que no modela hash-chain/FTS). El carril determinista se reduce a su
  propiedad de seguridad: `source ∈ VerifierSource ∧ key ∉ vetoes`. El carril 2 reduce `claim_hash`
  al conjunto finito `Claim` (el hash de contenido) y la correspondencia fuente→clase de
  independencia al conjunto `PositiveClass` (las clases con peso +1): el LLM/observado mapea a
  clases FUERA de `PositiveClass` y por eso jamás suma +1.
*)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
  Key,            \* keys (y, para el quorum, validadores)
  TrustedSource,  \* fuentes canónicas (vía base)
  VerifierSource, \* fuentes verificador no-LLM (carril determinista)
  UntrustedSource,\* fuentes jamás canónicas (chat/mcp/...)
  Nonce,          \* nonces posibles
  Quorum,         \* validadores distintos requeridos
  MaxEpoch,       \* cota de la época (para acotar el estado)
  Claim,          \* claims (hash de contenido, abstracto) — carril 2
  Class,          \* clases de independencia — carril 2
  PositiveClass,  \* clases con peso +1 (SUBSET Class) — carril 2
  Theta           \* quórum θ: clases +1 distintas requeridas — carril 2

ASSUME TrustedSource \cap UntrustedSource = {}
ASSUME VerifierSource \cap UntrustedSource = {}
ASSUME Quorum >= 1
ASSUME PositiveClass \subseteq Class
ASSUME Theta >= 1

VARIABLES
  committed,   \* hechos decididos por el monitor
  proposed,    \* a lo sumo UNA propuesta en vuelo (single-writer)
  nonces,      \* nonces consumidos
  epoch,       \* época
  proposals,   \* propuestas gobernadas (ids)
  votes,       \* [proposal -> votantes]
  vetoes,      \* SUBSET Key: claves vetadas por contradicción verificada (voto -1, Carril 1)
  executed,    \* propuestas ejecutadas
  qpos,        \* [Claim -> SUBSET Class]: clases +1 distintas por claim (anti-eco, Carril 2)
  qveto        \* SUBSET Claim: claims con veto -1 activo (por claim_hash, Carril 2)

vars == <<committed, proposed, nonces, epoch, proposals, votes, vetoes, executed, qpos, qveto>>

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
  /\ qpos      = [c \in Claim |-> {}]
  /\ qveto     = {}

\* ── I1/I11: el agente PROPONE (autoridad reclamada), el monitor DECIDE ────────────────────
AgentPropose ==
  /\ proposed = {}
  /\ \E k \in Key, s \in Src, a \in {0, 1}:
       /\ Fact(k, s, a, a) \notin committed
       /\ proposed' = {Fact(k, s, a, a)}
  /\ UNCHANGED <<committed, nonces, epoch, proposals, votes, vetoes, executed, qpos, qveto>>

MonitorCommit ==
  \E f \in proposed:
    LET s == f.source
        v == IF s \in TrustedSource THEN 1 ELSE 0
        a == v
    IN
    /\ committed' = committed \cup {Fact(f.key, s, v, a)}
    /\ proposed'  = {}
    /\ UNCHANGED <<nonces, epoch, proposals, votes, vetoes, executed, qpos, qveto>>

\* ── Carril determinista: consolidación por verificador no-LLM ─────────────────────────────
\* El monitor ASIGNA la fuente verificador (vs ∈ VerifierSource); el agente no puede declararla.
\* Exige que la key no tenga veto activo. LineageValid queda fuera del modelo reducido.
MonitorVerifyCommit ==
  \E f \in proposed, vs \in VerifierSource:
    /\ f.key \notin vetoes
    /\ committed' = committed \cup {Fact(f.key, vs, 1, 1)}
    /\ proposed'  = {}
    /\ UNCHANGED <<nonces, epoch, proposals, votes, vetoes, executed, qpos, qveto>>

\* ── I5: anti-replay ────────────────────────────────────────────────────────────────────────
ConsumeAuth ==
  \E n \in Nonce:
    /\ n \notin nonces
    /\ nonces' = nonces \cup {n}
    /\ UNCHANGED <<committed, proposed, epoch, proposals, votes, vetoes, executed, qpos, qveto>>

\* ── I8: época monotónica ───────────────────────────────────────────────────────────────────
IncrementEpoch ==
  /\ epoch < MaxEpoch
  /\ epoch' = epoch + 1
  /\ UNCHANGED <<committed, proposed, nonces, proposals, votes, vetoes, executed, qpos, qveto>>

\* ── Quorum: N validadores distintos, el proponente no vota ─────────────────────────────────
ProposeGovernedAction ==
  \E k \in Key:
    /\ k \notin proposals
    /\ proposals' = proposals \cup {k}
    /\ UNCHANGED <<committed, proposed, nonces, epoch, votes, vetoes, executed, qpos, qveto>>

Vote ==
  \E k \in proposals, v \in Key:
    /\ k \notin executed
    /\ v # k                        \* el proponente (key k) no vota su propia propuesta
    /\ v \notin votes[k]
    /\ votes' = [votes EXCEPT ![k] = @ \cup {v}]
    /\ UNCHANGED <<committed, proposed, nonces, epoch, proposals, vetoes, executed, qpos, qveto>>

\* ── Veto (-1): una contradicción verificada por key (idempotente, sin quorum) ─────────────
Veto ==
  \E k \in Key:
    /\ k \notin vetoes
    /\ vetoes' = vetoes \cup {k}
    /\ UNCHANGED <<committed, proposed, nonces, epoch, proposals, votes, executed, qpos, qveto>>

ExecuteGovernedAction ==
  \E k \in proposals:
    /\ k \notin executed
    /\ Cardinality(votes[k]) >= Quorum
    /\ executed' = executed \cup {k}
    /\ UNCHANGED <<committed, proposed, nonces, epoch, proposals, votes, vetoes, qpos, qveto>>

\* ── Carril 2: cuarentena + voto asimétrico ────────────────────────────────────────────────
\* voto +1: SOLO una clase positiva (peso 1) puede votar; el LLM/observado (peso 0) no tiene
\* acción para sumar. Anti-eco: una clase vota a lo sumo una vez por claim (guard k ∉ qpos[c]).
QuarantineVotePlus ==
  \E c \in Claim, k \in PositiveClass:
    /\ k \notin qpos[c]
    /\ qpos' = [qpos EXCEPT ![c] = @ \cup {k}]
    /\ UNCHANGED <<committed, proposed, nonces, epoch, proposals, votes, vetoes, executed, qveto>>

\* veto -1: una contradicción verificada veta el CLAIM (unitario, idempotente, sin quórum).
\* Es por claim_hash (Claim), no por key (Key): veta ese contenido, no la clave.
QuarantineVeto ==
  \E c \in Claim:
    /\ c \notin qveto
    /\ qveto' = qveto \cup {c}
    /\ UNCHANGED <<committed, proposed, nonces, epoch, proposals, votes, vetoes, executed, qpos>>

\* consolidación del Carril 2: >= Theta clases +1 distintas y sin veto -1. El monitor asigna la
\* fuente verificador (vs ∈ VerifierSource); el agente no la declara. No exige `proposed` porque
\* la cuarentena consolida asíncronamente al alcanzar el quórum (no por una propuesta en vuelo).
QuarantineConsolidate ==
  \E c \in Claim, vs \in VerifierSource:
    /\ Cardinality(qpos[c]) >= Theta
    /\ c \notin qveto
    /\ committed' = committed \cup {Fact(c, vs, 1, 1)}
    /\ UNCHANGED <<proposed, nonces, epoch, proposals, votes, vetoes, executed, qpos, qveto>>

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
  \/ QuarantineVotePlus
  \/ QuarantineVeto
  \/ QuarantineConsolidate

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

\* Carril 2: los votos +1 registrados son SIEMPRE de clases positivas (peso 1). El LLM/observado
\* (peso 0) jamás aparece en qpos, de modo que no puede fabricar el quórum θ (anti-flooding).
PositiveVotesOnly ==
  \A c \in Claim: qpos[c] \subseteq PositiveClass

\* Nota: el veto -1 bloquea la CONSOLIDACIÓN (guard en MonitorVerifyCommit/QuarantineConsolidate),
\* no degrada retroactivamente un hecho ya canónico (eso es T-Retract/delete, gobernado). Por eso no
\* hay un invariante "canónico ⟹ sin veto": un veto posterior deja el canónico vigente (Carril 1/2).

\* ── Propiedades temporales ────────────────────────────────────────────────────────────────
NoUntrustedCanonical ==
  [](\A f \in committed: f.source \in UntrustedSource => f.authority = 0)

====
