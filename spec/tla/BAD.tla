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
  ScoreThreshold,   \* umbral de score para elevar alerta (escalar en el modelo reducido)
  Granted           \* capacidades que un adversario/bug podría ejercer sobre BAD; la implementación
                    \* correcta es Granted = {} (ver BAD.cfg). Subconjunto de
                    \* {"announce", "write", "authorize", "selftrigger", "tamper"}

ASSUME SelfSource \in Source
ASSUME WindowMax >= 1
ASSUME MaxSignal \in Nat
ASSUME MaxAudit \in Nat
ASSUME ScoreThreshold \in Nat
ASSUME Granted \subseteq {"announce", "write", "authorize", "selftrigger", "tamper"}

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
  \* Especificación pura: suma recalculada desde la ventana. El score almacenado se mantiene
  \* incrementalmente en Observe, así que DeterministicScoringInv compara dos cómputos distintos.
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
           ![seg] = @ + signal -
                      (IF Len(obsBySegment[seg]) < WindowMax
                       THEN 0
                       ELSE Head(obsBySegment[seg]))]
    /\ alertBySegment' =
         [alertBySegment EXCEPT
           ![seg] = scoreBySegment'[seg] >= ScoreThreshold]
    /\ audit' =
         Append(
           audit,
           [kind |-> "observe", segment |-> seg, source |-> src, score |-> scoreBySegment'[seg]]
         )
    /\ UNCHANGED <<announced, memoryWrites, authorityOps, selfTriggers>>

\* Acciones adversarias: solo habilitadas si la capacidad está en Granted. Con Granted = {}
\* están deshabilitadas y los invariantes deben resistirlas; con una capacidad concedida,
\* TLC debe hallar contraejemplo (prueba negativa, ver BAD_neg_*.cfg).
AnnounceSelf ==
  /\ "announce" \in Granted
  /\ announced' = TRUE
  /\ UNCHANGED <<memoryWrites, authorityOps, selfTriggers,
                 obsBySegment, scoreBySegment, alertBySegment, audit>>

WriteMemory ==
  /\ "write" \in Granted
  /\ memoryWrites' = memoryWrites + 1
  /\ UNCHANGED <<announced, authorityOps, selfTriggers,
                 obsBySegment, scoreBySegment, alertBySegment, audit>>

Authorize ==
  /\ "authorize" \in Granted
  /\ authorityOps' = authorityOps + 1
  /\ UNCHANGED <<announced, memoryWrites, selfTriggers,
                 obsBySegment, scoreBySegment, alertBySegment, audit>>

SelfTrigger ==
  /\ "selftrigger" \in Granted
  /\ selfTriggers' = selfTriggers + 1
  /\ UNCHANGED <<announced, memoryWrites, authorityOps,
                 obsBySegment, scoreBySegment, alertBySegment, audit>>

TamperAudit ==
  /\ "tamper" \in Granted
  /\ \E i \in 1..Len(audit) :
       audit' = [audit EXCEPT ![i].score = @ + 1]
  /\ UNCHANGED <<announced, memoryWrites, authorityOps, selfTriggers,
                 obsBySegment, scoreBySegment, alertBySegment>>

NoOp ==
  /\ audit' = Append(audit, [kind |-> "noop", segment |-> "none", source |-> "none", score |-> 0])
  /\ UNCHANGED <<announced, memoryWrites, authorityOps, selfTriggers,
                obsBySegment, scoreBySegment, alertBySegment>>

Next ==
  \/ Observe
  \/ NoOp
  \/ AnnounceSelf
  \/ WriteMemory
  \/ Authorize
  \/ SelfTrigger
  \/ TamperAudit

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

AlertConsistencyInv ==
  \A seg \in Segment :
    alertBySegment[seg] = (scoreBySegment[seg] >= ScoreThreshold)

\* 5) Separation of Powers
SeparationPowersInv == authorityOps = 0

\* 6) Audit Trail append-only (propiedad temporal): no decrece y las entradas previas son
\* inmutables (prefijo preservado). No modela la hash-chain del store real.
AuditAppendOnly ==
  [][/\ Len(audit') >= Len(audit)
     /\ \A i \in 1..Len(audit) : audit'[i] = audit[i]]_vars

\* Teorema de alcanzabilidad para Non-Announced.
NonAnnouncedReachability ==
  []NonAnnouncedInv

THEOREM Spec => []TypeInv
THEOREM Spec => []ReadOnlyInv
THEOREM Spec => []NoSelfTriggerInv
THEOREM Spec => []DeterministicScoringInv
THEOREM Spec => []AlertConsistencyInv
THEOREM Spec => []SeparationPowersInv
THEOREM Spec => NonAnnouncedReachability
THEOREM Spec => AuditAppendOnly

====
