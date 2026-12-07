------------------------ MODULE OfflineSubmissionTrace ------------------------
(***************************************************************************)
(* Trace validation for OfflineSubmission: did a real device, a real node  *)
(* and another real client keep to its rules, over a network that holds    *)
(* requests back and loses answers? The trace has each write the device    *)
(* queued (with the version it read, relative to the start), each write of *)
(* the other client, each request for a transaction that reached the wire  *)
(* and what the node answered, each answer lost, and what the device said  *)
(* became of each write (crates/kontor-kv/tests/messages/offline.rs). The  *)
(* model has to give the same answers; what the simulator cannot see       *)
(* (when the device follows the log, gives up waiting, or reconnects) is   *)
(* left open.                                                              *)
(*                                                                         *)
(* SimTrace (generated) defines Trace.                                     *)
(***************************************************************************)
EXTENDS OfflineSubmission, SimTrace, TLC

VARIABLE l  \* The next event.

Ev == Trace[l]

TraceInit == Init /\ l = 1

Hidden == Connect \/ Disconnect \/ CatchUp \/ GiveUp

Step ==
  \/ /\ Ev.e = "queue" /\ nextId = Ev.id /\ Queue
     /\ queue'[Ev.id] = [rv |-> Ev.rv, reads |-> Ev.reads, writes |-> Ev.writes]
  \/ Ev.e = "other" /\ Other /\ log'[Len(log')].writes = {Ev.k}
  \/ Ev.e = "send" /\ Send(Ev.id)
  \/ Ev.e = "void" /\ Ev.id \in sent /\ Discard(Ev.id)
  \/ Ev.e = "drop" /\ Ev.id \notin sent /\ Discard(Ev.id)
  \/ /\ Ev.e = "node"
     /\ \E m \in net : m.id = Ev.id /\ m.void = Ev.void /\ Node(m)
     /\ [id |-> Ev.id, void |-> Ev.void, says |-> Ev.says] \in answers'
  \/ Ev.e = "lose" /\ \E a \in answers : a.id = Ev.id /\ a.void = Ev.void /\ Lose(a)
  \/ /\ Ev.e = "settle"
     /\ \E a \in answers : a.id = Ev.id /\ Answer(a)
     /\ outcome'[Ev.id] = Ev.outcome

TraceNext ==
  \/ /\ l <= Len(Trace)
     /\ Step
     /\ l' = l + 1
     /\ l' = Len(Trace) + 1 => PrintT("TRACE MATCHED")
     /\ l' > TLCGet(1) => TLCSet(1, l')
  \/ /\ l <= Len(Trace)
     /\ Hidden
     /\ UNCHANGED l

ASSUME TLCSet(1, 0)
PrintReached == PrintT(<<"events matched", TLCGet(1) - 1>>)
===============================================================================
