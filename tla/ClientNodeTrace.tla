--------------------------- MODULE ClientNodeTrace ---------------------------
(***************************************************************************)
(* Trace validation for ClientNode: did real clients and a real witness    *)
(* keep to its rules, against a node that forks and rolls back at random?  *)
(* The trace has every log entry a client followed, and every request to   *)
(* the witness with the status it answered (crates/kontor-kv/tests/        *)
(* messages.rs). The model has to give the same answers.                   *)
(*                                                                         *)
(* SimTrace (generated) defines Trace, and how many entries there are.     *)
(***************************************************************************)
EXTENDS ClientNode, SimTrace, TLC

VARIABLE l  \* The next event.

Ev == Trace[l]

TraceInit == Init /\ l = 1

Step ==
  \/ Ev.e = "write" /\ Write(Ev.c)
  \/ Ev.e = "show" /\ Show(Ev.c, Ev.id)
  \/ Ev.e = "forget" /\ Forget(Ev.c)
  \/ Ev.e = "ask" /\ old[Ev.c] = Ev.old /\ Len(view[Ev.c]) = Ev.size /\ Ask(Ev.c)
  \/ Ev.e = "answer" /\ Ev.status = 200 /\ Confirm(Ev.c)
  \/ Ev.e = "answer" /\ Ev.status = 409 /\ Behind(Ev.c)
  \/ Ev.e = "answer" /\ Ev.status = 422 /\ Refuse(Ev.c)
  \* It reported a rollback instead of asking again.
  \/ Ev.e = "rollback" /\ old[Ev.c] > Len(view[Ev.c]) /\ UNCHANGED vars

TraceNext == /\ l <= Len(Trace)
             /\ Step
             /\ l' = l + 1
             /\ l' = Len(Trace) + 1 => PrintT("TRACE MATCHED")
             /\ l' > TLCGet(1) => TLCSet(1, l')

ASSUME TLCSet(1, 0)
PrintReached == PrintT(<<"events matched", TLCGet(1) - 1>>)
=============================================================================
