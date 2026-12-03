------------------------------ MODULE Rebuild ------------------------------
(***************************************************************************)
(* Doc 14 §4, §6: deterministic rebuilds from the committed log, accepted  *)
(* only when two distinct rebuilders agree (D-116); shreds as log events   *)
(* (D-182); mismatched write sets applied as no-ops (D-185, D-189);        *)
(* shred completion gated on rebuilds passing the shred (D-182).           *)
(*                                                                         *)
(* Checks:                                                                 *)
(*   AcceptedCorrect - every accepted tree equals the spec fold of its log *)
(*                     prefix, despite up to one faulty rebuilder.         *)
(*   ShredRespected  - no accepted tree after a shred contains the         *)
(*                     subject's earlier rows.                             *)
(*   NeverBlocked    - no rebuild ever needs a destroyed subject secret.   *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS Rows, Vals, Subj, Rebuilders, Faulty, MaxLog, None
\* Subj: function row -> subject; Faulty: subset of Rebuilders

ASSUME Faulty \subseteq Rebuilders /\ Cardinality(Faulty) <= 1
ASSUME None \notin Vals

Subjects == {Subj[r] : r \in Rows}

Entry == [kind: {"write"}, row: Rows, val: Vals, honest: BOOLEAN]
         \cup [kind: {"shred"}, subj: Subjects]

VARIABLES log,          \* committed partition log
          built,        \* built[r] = set of <<k, tree>> produced by rebuilder r
          accepted,     \* set of <<k, tree>> accepted by cross-check
          destroyed,    \* subjects whose secret has been destroyed
          blocked       \* TRUE if some rebuild needed a destroyed secret

vars == <<log, built, accepted, destroyed, blocked>>

EmptyTree == [r \in Rows |-> None]

\* Spec fold of one entry. Writes from a mismatched (dishonest) transaction
\* are no-ops; a shred removes all rows of its subject.
Step(t, e) ==
  IF e.kind = "write"
  THEN IF e.honest THEN [t EXCEPT ![e.row] = e.val] ELSE t
  ELSE [r \in Rows |-> IF Subj[r] = e.subj THEN None ELSE t[r]]

RECURSIVE FoldN(_, _)
FoldN(k, t) == IF k = 0 THEN t ELSE Step(FoldN(k - 1, t), log[k])
Fold(k) == FoldN(k, EmptyTree)

\* Position of the first shred of subject s in the log (0 if none).
ShredPos(s) ==
  IF \E i \in 1..Len(log) : log[i].kind = "shred" /\ log[i].subj = s
  THEN CHOOSE i \in 1..Len(log) :
         /\ log[i].kind = "shred" /\ log[i].subj = s
         /\ \A j \in 1..(i - 1) : ~(log[j].kind = "shred" /\ log[j].subj = s)
  ELSE 0

\* Subject key generations (D-192): a shred retires the subject's current key
\* generation, and writes after it use a fresh generation. A prefix of length
\* k therefore needs the retired (destroyed) generation of s only if it ends
\* before the shred and still holds a row of s.
NeedsSecret(k, s) ==
  /\ k < ShredPos(s)
  /\ \E r \in Rows : Subj[r] = s /\ Fold(k)[r] # None

Init == /\ log = <<>>
        /\ built = [r \in Rebuilders |-> {}]
        /\ accepted = {}
        /\ destroyed = {}
        /\ blocked = FALSE

AppendEntry ==
  /\ Len(log) < MaxLog
  /\ \E e \in Entry : log' = Append(log, e)
  /\ UNCHANGED <<built, accepted, destroyed, blocked>>

\* Honest rebuilder: folds the log prefix deterministically. If the fold
\* would need a destroyed secret, the rebuild is blocked (a liveness bug).
HonestRebuild(r) ==
  /\ r \notin Faulty
  /\ \E k \in 1..Len(log) :
     \* Rebuilders move forward: never a prefix shorter than earlier work.
     /\ \A b \in built[r] : k >= b[1]
     /\ IF \E s \in destroyed : NeedsSecret(k, s)
        THEN /\ blocked' = TRUE
             /\ UNCHANGED <<log, built, accepted, destroyed>>
        ELSE /\ built' = [built EXCEPT ![r] = @ \cup {<<k, Fold(k)>>}]
             /\ UNCHANGED <<log, accepted, destroyed, blocked>>

\* Faulty rebuilder: may produce any tree for any prefix.
FaultyRebuild(r) ==
  /\ r \in Faulty
  /\ \E k \in 1..Len(log), t \in [Rows -> Vals \cup {None}] :
       built' = [built EXCEPT ![r] = @ \cup {<<k, t>>}]
  /\ UNCHANGED <<log, accepted, destroyed, blocked>>

\* Cross-check (D-116): accept when two distinct rebuilders agree.
Accept ==
  /\ \E r1, r2 \in Rebuilders :
       /\ r1 # r2
       /\ \E b \in built[r1] \cap built[r2] : accepted' = accepted \cup {b}
  /\ UNCHANGED <<log, built, destroyed, blocked>>

\* Shred completion (D-182): the subject secret may be destroyed only once
\* accepted rebuilds have passed the shred and no honest rebuilder can
\* still need it, i.e. every honest rebuilder's latest work is past it.
\* Honest rebuilders only move forward (HonestRebuild), so once each has
\* built past the shred, none can need the retired generation again.
Complete(s) ==
  /\ s \notin destroyed
  /\ ShredPos(s) > 0
  /\ \E b \in accepted : b[1] >= ShredPos(s)
  /\ \A r \in Rebuilders \ Faulty : \E b \in built[r] : b[1] >= ShredPos(s)
  /\ destroyed' = destroyed \cup {s}
  /\ UNCHANGED <<log, built, accepted, blocked>>

Next == \/ AppendEntry
        \/ \E r \in Rebuilders : HonestRebuild(r) \/ FaultyRebuild(r)
        \/ Accept
        \/ \E s \in Subjects : Complete(s)

Spec == Init /\ [][Next]_vars

AcceptedCorrect == \A b \in accepted : b[2] = Fold(b[1])

ShredRespected ==
  \A b \in accepted : \A s \in Subjects :
    (ShredPos(s) > 0 /\ b[1] >= ShredPos(s)) =>
      \A r \in Rows : (Subj[r] = s /\ b[2][r] # None) =>
        \E i \in (ShredPos(s) + 1)..b[1] :
          log[i].kind = "write" /\ log[i].row = r /\ log[i].honest

NeverBlocked == ~blocked
=============================================================================
