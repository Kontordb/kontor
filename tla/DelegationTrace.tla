---------------------------- MODULE DelegationTrace ----------------------------
(***************************************************************************)
(* Trace validation for Delegation: did a real admin client, a real node   *)
(* and a real delegate keep to its rules? The trace has each hour that     *)
(* passed, each epoch rotation, the delegation, each write and by whom,    *)
(* each write the delegate tried and was refused, the delegation's end     *)
(* (by end_delegation or revoke), and each read by the delegate of an      *)
(* entry and whether it could (crates/kontor-kv/tests/messages/            *)
(* delegates.rs). The model has to allow the same, and refuse the same.    *)
(*                                                                         *)
(* SimTrace (generated) defines Trace.                                     *)
(***************************************************************************)
EXTENDS Delegation, SimTrace, TLC

VARIABLE l  \* The next event.

Ev == Trace[l]

TraceInit == Init /\ l = 1

Step ==
  \/ Ev.e = "tick" /\ Tick
  \/ Ev.e = "rotate" /\ Rotate
  \/ /\ Ev.e = "delegate" /\ Delegate
     /\ first' = Ev.first /\ last' = Ev.last /\ mayWrite' = Ev.write
  \/ Ev.e = "write" /\ Write(Ev.who)
  \/ Ev.e = "refused" /\ ~ENABLED Write("delegate") /\ UNCHANGED vars
  \/ Ev.e = "end" /\ End
  \/ Ev.e = "read" /\ Readable(Ev.i) = Ev.ok /\ UNCHANGED vars

TraceNext == /\ l <= Len(Trace)
             /\ Step
             /\ l' = l + 1
             /\ l' = Len(Trace) + 1 => PrintT("TRACE MATCHED")
             /\ l' > TLCGet(1) => TLCSet(1, l')

ASSUME TLCSet(1, 0)
PrintReached == PrintT(<<"events matched", TLCGet(1) - 1>>)
===============================================================================
