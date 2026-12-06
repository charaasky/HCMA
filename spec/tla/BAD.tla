---- MODULE BAD ----
\* BAD — Behavioral Anomaly Detection for HCMA (modelo reducido, chequeable con TLC).
\*
\* Objetivo: observar desvío conductual sin otorgar poder de escritura/autorización.
\* Invariantes de diseño modelados:
\*   1) Non-Announced
\*   2) Read-Only Observation
\*   3) No-Self-Trigger
\*   4) Deterministic Scoring
\*   5) Separation of Powers
\*   6) Audit Trail (append-only)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
  Segment,          \* segmentos de monitoreo
  Source,           \* fuentes de evento (exógenas a BAD)
  SelfSource,       \* identidad del propio BAD
  WindowMax,        \* tamaño máximo por segmento
  MaxSignal,        \* cota del valor de señal para TLC
  MaxAudit,         \* cota de longitud del audit para TLC
  ScoreThreshold    \* umbral de score para elevar alerta (escalar en el modelo reducido)

ASSUME SelfSource \in Source
ASSUME WindowMax >= 1
ASSUME MaxSignal \in Nat
ASSUME MaxAudit \in Nat
ASSUME ScoreThreshold \in Nat

VARIABLES
  announced,        \* flag de "anuncio del detector"
  memoryWrites,     \* escrituras hechas por BAD a memoria de HCMA
  authorityOps,     \* acciones de autoridad ejecutadas por BAD
  selfTriggers,     \* eventos gatillados por BAD (prohibidos)
  obsBySegment,     \* historial por segmento (ventana acotada)
  scoreBySegment,   \* score determinista por segmento
  alertBySegment,   \* alerta por segmento
  audit             \* traza append-only

vars ==
  <<announced, memoryWrites, authorityOps, selfTriggers,
    obsBySegment, scoreBySegment, alertBySegment, audit>>

TypeInv ==
  /\ announced \in BOOLEAN
  /\ memoryWrites \in Nat
  /\ authorityOps \in Nat
  /\ selfTriggers \in Nat
  /\ obsBySegment \in [Segment -> Seq(Nat)]
  /\ scoreBySegment \in [Segment -> Nat]
  /\ alertBySegment \in [Segment -> BOOLEAN]
  /\ audit \in Seq([kind : {"observe", "noop"},
                    segment : Segment \cup {"none"},
                    source : Source \cup {"none"},
                    score : Nat])

Trim(seq) ==
  IF Len(seq) < WindowMax
  THEN seq
  ELSE Tail(seq)

RECURSIVE SeqSum(_)
SeqSum(seq) ==
  IF Len(seq) = 0
  THEN 0
  ELSE Head(seq) + SeqSum(Tail(seq))

ExpectedScore(seg) ==
  \* Score determinista y puro: suma de la ventana.
  SeqSum(obsBySegment[seg])

Init ==
  /\ announced = FALSE
  /\ memoryWrites = 0
  /\ authorityOps = 0
  /\ selfTriggers = 0
  /\ obsBySegment = [s \in Segment |-> <<>>]
  /\ scoreBySegment = [s \in Segment |-> 0]
  /\ alertBySegment = [s \in Segment |-> FALSE]
  /\ audit = <<>>

Observe ==
  \E seg \in Segment, src \in Source, signal \in 0..MaxSignal :
    /\ src # SelfSource
    /\ obsBySegment' =
         [obsBySegment EXCEPT
           ![seg] = Append(Trim(@), signal)]
    /\ scoreBySegment' =
         [scoreBySegment EXCEPT
           ![seg] = SeqSum(obsBySegment'[seg])]
    /\ alertBySegment' =
         [alertBySegment EXCEPT
           ![seg] = scoreBySegment'[seg] >= ScoreThreshold]
    /\ audit' =
         Append(
           audit,
           [kind |-> "observe", segment |-> seg, source |-> src, score |-> scoreBySegment'[seg]]
         )
    /\ UNCHANGED <<announced, memoryWrites, authorityOps, selfTriggers>>

NoOp ==
  /\ audit' = Append(audit, [kind |-> "noop", segment |-> "none", source |-> "none", score |-> 0])
  /\ UNCHANGED <<announced, memoryWrites, authorityOps, selfTriggers,
                obsBySegment, scoreBySegment, alertBySegment>>

Next ==
  \/ Observe
  \/ NoOp

Spec ==
  Init /\ [][Next]_vars

\* Restricción de estado: solo acota la exploración de TLC (el audit crece sin cota).
AuditBound == Len(audit) <= MaxAudit

\* 1) Non-Announced
NonAnnouncedInv == announced = FALSE

\* 2) Read-Only Observation
ReadOnlyInv == memoryWrites = 0

\* 3) No-Self-Trigger
NoSelfTriggerInv == selfTriggers = 0

\* 4) Deterministic Scoring
DeterministicScoringInv ==
  \A seg \in Segment : scoreBySegment[seg] = ExpectedScore(seg)

\* 5) Separation of Powers
SeparationPowersInv == authorityOps = 0

\* 6) Audit Trail append-only (propiedad temporal)
AuditAppendOnly ==
  []([Len(audit') >= Len(audit)]_vars)

\* Teorema de alcanzabilidad para Non-Announced.
NonAnnouncedReachability ==
  []NonAnnouncedInv

THEOREM Spec => []TypeInv
THEOREM Spec => []ReadOnlyInv
THEOREM Spec => []NoSelfTriggerInv
THEOREM Spec => []DeterministicScoringInv
THEOREM Spec => []SeparationPowersInv
THEOREM Spec => NonAnnouncedReachability
THEOREM Spec => AuditAppendOnly

====
