------------------------ MODULE SingleNodeCommitTrace ------------------------
(***************************************************************************)
(* Trace validation (spec doc 06 §4, D-37): is a run of the real engine,   *)
(* recorded by the simulator (crates/kontor-kv/tests/sim.rs), a behavior   *)
(* of SingleNodeCommit?                                                    *)
(*                                                                         *)
(* The simulator records what the engine writes to its mirrors: each new   *)
(* frame (id, kind, slot count, and for a void marker the range it         *)
(* discards), each slot appended to each mirror, and each sync that        *)
(* succeeds on every mirror. It adds acknowledged commits, failures that   *)
(* poison the engine, crashes, and the heads each recovery reaches. Each   *)
(* event is one spec step that must reproduce it exactly: the frame id     *)
(* must be the spec's next id, the void marker's range must be the one the *)
(* spec's scan computes, the heads must be the spec's.                     *)
(*                                                                         *)
(* What the simulator cannot see is a hidden step, at most HiddenBound in  *)
(* a row: slots reaching disk before a crash (Settle), the start of an     *)
(* open (the scan), and an open failing on an I/O error.                   *)
(*                                                                         *)
(* SimTrace (generated) defines Trace. TLC prints TRACE MATCHED when some  *)
(* behavior matches the whole trace; the run passes if it does and no      *)
(* invariant fails. check-traces.sh runs this over a directory of traces.  *)
(***************************************************************************)
EXTENDS SingleNodeCommit, SimTrace, TLC

CONSTANT HiddenBound

VARIABLES l,  \* index of the next trace event
          h   \* hidden steps since the last event

TraceMirrorSeq == <<"m1", "m2">>

Ev == Trace[l]

Heads == [p \in Parts |-> IF p = "p" THEN Ev.hp ELSE Ev.hq]

TraceInit == Init /\ l = 1 /\ h = 0

Hidden(A) == /\ h < HiddenBound
             /\ A
             /\ l' = l
             /\ h' = h + 1

Event(A) == /\ A
            /\ l' = l + 1
            /\ h' = 0

HiddenStep ==
  \/ Ev.e = "crash" /\ Hidden(\E m \in Mirrors : \E x \in vol[m] : Settle(m, x))
  \/ Hidden(RecoverStart)
  \/ Hidden(IoError /\ status = "recovering")

\* A new frame. The spec numbers it; the engine must have used that id.
BeginEvent ==
  /\ next = Ev.id
  /\ \/ Ev.kind = "commit" /\ Begin(Commit(writes + 1, Ev.p, mem[Ev.p] + 1, Ev.parts))
     \/ Ev.kind = "other" /\ Begin(Other(writes + 1, Ev.parts))

\* The void marker the spec's recovery started: same id, same range.
VoidEvent ==
  /\ status = "recovering" /\ needVoid
  /\ inflight = Ev.id /\ pend.kind = "void"
  /\ pend.first = Ev.first /\ pend.last = Ev.last /\ pend.parts = Ev.parts
  /\ UNCHANGED vars

EventStep ==
  \/ Ev.e = "begin" /\ Ev.kind # "void" /\ Event(BeginEvent)
  \/ Ev.e = "begin" /\ Ev.kind = "void" /\ Event(VoidEvent)
  \/ Ev.e = "slot" /\ inflight = Ev.id
       /\ Event(AppendNext /\ vol'[Ev.m] = vol[Ev.m] \cup {Slot(inflight, Ev.s, pend)})
  \/ Ev.e = "sync" /\ Event(SyncOk)
  \/ Ev.e = "ack" /\ status = "up" /\ mem[Ev.p] = Ev.pos /\ Event(UNCHANGED vars)
  \/ Ev.e = "fail" /\ Event(IoError /\ status = "up")
  \/ Ev.e = "crash" /\ Event(Crash)
  \/ Ev.e = "recover" /\ Event(RecoverDone /\ mem = Heads)

TraceNext == /\ l <= Len(Trace)
             /\ EventStep \/ HiddenStep
             /\ l' = Len(Trace) + 1 => PrintT("TRACE MATCHED")
             \* The furthest event matched, for diagnosing a mismatch.
             /\ l' > TLCGet(1) => TLCSet(1, l')

\* Reports how far the trace was matched: l is the next event to match.
ASSUME TLCSet(1, 0)
Reached == TLCGet(1)
PrintReached == PrintT(<<"events matched", Reached - 1>>)

TraceSpec == TraceInit /\ [][TraceNext]_<<vars, l, h>>

\* States that differ only in h, in the fault count, or in the write
\* counter (which only keeps contents distinct; an open that fails before
\* appending anything still advances it) have the same futures.
TraceView == <<disk, vol, next, inflight, pend, status, needVoid, mem,
               applied, acked, dropped, lost, l>>

=============================================================================
