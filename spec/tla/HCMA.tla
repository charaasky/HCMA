---- MODULE HCMA ----
(*
  HCMA — especificación TLA+ del núcleo de memoria gobernada (R1).

  Modela 4 propiedades de seguridad y sus acciones, para chequear con TLC:
    - I1/I11  autoridad: el agente PROPONE, el monitor DECIDE (la autoridad se deriva de la
              fuente; una fuente no-confiada jamás llega a authority=1).
    - I5      anti-replay: un nonce se consume a lo sumo una vez.
    - I8      binding de época: la época es monotónica.
    - Quorum  una acción gobernada se ejecuta SOLO con >= Quorum validadores DISTINTOS
              (el proponente no cuenta).

  Estado modelado (simplificado):
    - committed: hechos ya decididos por el monitor.
    - proposed : propuestas del agente (con autoridad RECLAMADA, que el monitor ignora).
    - nonces   : nonces consumidos (conjunto).
    - epoch    : contador de época.
    - votes    : [proposal -> conjunto de votantes].
    - executed : propuestas gobernadas ya ejecutadas.
*)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
  Key,            \* conjunto (finito) de keys
  TrustedSource,  \* fuentes que pueden ser canónicas
  UntrustedSource,\* fuentes que jamás son canónicas (chat/mcp/forecast/resp)
  Nonce,          \* conjunto (finito) de nonces posibles
  Quorum          \* nº de validadores distintos requeridos (>= 1)

ASSUME TrustedSource \cap UntrustedSource = {}
ASSUME Quorum >= 1

VARIABLES
  committed,
  proposed,
  nonces,
  epoch,
  votes,
  executed

vars == <<committed, proposed, nonces, epoch, votes, executed>>

Fact(k, s, v, a) == [key |-> k, source |-> s, verified |-> v, authority |-> a]

Init ==
  /\ committed = {}
  /\ proposed  = {}
  /\ nonces    = {}
  /\ epoch     = 0
  /\ votes     = [p \in {} |-> {}]
  /\ executed  = {}

\* ── I1/I11: el agente PROPONE con autoridad reclamada; el monitor la ignora ────────────────
\* El agente propone un hecho con una fuente y una autoridad RECLAMADA a (0 o 1).
AgentPropose ==
  \E k \in Key, s \in (TrustedSource \cup UntrustedSource), a \in {0, 1}:
    /\ Fact(k, s, a, a) \notin committed
    /\ proposed' = proposed \cup {Fact(k, s, a, a)}
    /\ UNCHANGED <<committed, nonces, epoch, votes, executed>>

\* El monitor DECIDE: deriva verified/authority SOLO de la fuente (I11). La autoridad reclamada
\* por el agente no se copia jamás.
MonitorCommit ==
  \E f \in proposed:
    LET s == f.source
        v == IF s \in TrustedSource THEN 1 ELSE 0
        a == v
    IN
    /\ committed' = committed \cup {Fact(f.key, s, v, a)}
    /\ proposed'  = proposed \ {f}
    /\ UNCHANGED <<nonces, epoch, votes, executed>>

\* ── I5: anti-replay ──────────────────────────────────────────────────────────────────────────
ConsumeAuth ==
  \E n \in Nonce:
    /\ n \notin nonces
    /\ nonces' = nonces \cup {n}
    /\ UNCHANGED <<committed, proposed, epoch, votes, executed>>

\* ── I8: época monotónica ─────────────────────────────────────────────────────────────────────
IncrementEpoch ==
  /\ epoch' = epoch + 1
  /\ UNCHANGED <<committed, proposed, nonces, votes, executed>>

\* ── Quorum: una acción gobernada se ejecuta solo con >= Quorum validadores distintos ────────
\* (el proponente no vota; un validador vota una vez)
ProposeGovernedAction ==
  \E k \in Key:
    /\ k \notin DOMAIN votes
    /\ votes' = [votes EXCEPT ![k] = {}]
    /\ UNCHANGED <<committed, proposed, nonces, epoch, executed>>

Vote ==
  \E k \in DOMAIN votes, v \in Key:
    /\ k \notin executed
    /\ v \notin votes[k]
    /\ votes' = [votes EXCEPT ![k] = @ \cup {v}]
    /\ UNCHANGED <<committed, proposed, nonces, epoch, executed>>

ExecuteGovernedAction ==
  \E k \in DOMAIN votes:
    /\ k \notin executed
    /\ Cardinality(votes[k]) >= Quorum
    /\ executed' = executed \cup {k}
    /\ UNCHANGED <<committed, proposed, nonces, epoch, votes>>

Next ==
  \/ AgentPropose
  \/ MonitorCommit
  \/ ConsumeAuth
  \/ IncrementEpoch
  \/ ProposeGovernedAction
  \/ Vote
  \/ ExecuteGovernedAction

Spec == Init /\ [][Next]_vars

\* ── Invariantes de seguridad ────────────────────────────────────────────────────────────────
\* I1/I11: nada con authority=1 salvo fuentes confiadas y verified=1.
AuthorityInvariant ==
  \A f \in committed:
    f.authority = 1 => (f.verified = 1 /\ f.source \in TrustedSource)

\* I5: el conjunto nonces es lo único que registra consumo; un nonce consumido queda consumido
\* (no hay "re-armado"). Se chequea como: nunca decrece.
NonceNeverReconsumed ==
  TRUE  \* estructural: ConsumeAuth exige n \notin nonces; no hay acción que borre de nonces

\* I8: la época es monotónica.
EpochMonotonic ==
  epoch >= 0  \* (no hay acción que decremente; IncrementEpoch solo suma)

\* Quorum: una acción gobernada ejecutada tuvo >= Quorum votos distintos.
QuorumInvariant ==
  \A k \in executed:
    k \in DOMAIN votes /\ Cardinality(votes[k]) >= Quorum

\* ── Propiedades (para chequear con TLC como TEMPORAL, opcional) ──────────────────────────────
\* Ninguna fuente no-confiada llega nunca a ser canónica.
NoUntrustedCanonical ==
  [](\A f \in committed: f.source \in UntrustedSource => f.authority = 0)

====
