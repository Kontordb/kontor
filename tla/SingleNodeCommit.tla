-------------------------- MODULE SingleNodeCommit --------------------------
(***************************************************************************)
(* The single-node commit protocol of kontor-kv (crates/kontor-kv,         *)
(* ENGINE.md; spec doc 03 §3, doc 13 W7).                                  *)
(*                                                                         *)
(* Engine metadata is a sequence of numbered frames. A frame is split over *)
(* page-sized slots, each checksummed, and every slot is appended to every *)
(* mirror. A write is: append all slots, sync all mirrors, then apply in   *)
(* memory and acknowledge (event-sourced commit). Any I/O error poisons    *)
(* the engine (crash-only); it must be reopened.                           *)
(*                                                                         *)
(* A crash keeps any subset of the unsynced slots on each mirror, and may  *)
(* lose the log pages of the commit in flight, making its frame unusable   *)
(* even if every slot survives. Bit rot and misdirected writes damage a    *)
(* slot on one mirror while another mirror still holds it. Recovery scans  *)
(* every mirror, merges slots by frame id, applies frames in id order up   *)
(* to the first incomplete one, scrubs the frames it relies on back onto   *)
(* every mirror (synced), and, if any slot with a later id exists, writes  *)
(* a void marker (first, last) numbered past every id seen, so discarded   *)
(* ids are never reused and never come back.                               *)
(*                                                                         *)
(* Checks:                                                                 *)
(*   AckedApplied    - every acknowledged commit is applied after any      *)
(*                     number of crashes and recoveries.                   *)
(*   NoResurrection  - a write a recovery discarded is never applied later.*)
(*   NoGarble        - no applied frame mixes slots of two writes.         *)
(*   Contiguous      - each partition's applied commits are positions      *)
(*                     1..head, each exactly once.                         *)
(*                                                                         *)
(* VoidMarkers = FALSE models the rejected rule (number new frames from    *)
(* the end of the recovered sequence, reusing discarded ids); it fails     *)
(* NoGarble.                                                               *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, Sequences

CONSTANTS Mirrors,      \* the mirrored block stores
          MirrorSeq,    \* the mirrors in append order
          Parts,        \* partitions
          PartCounts,   \* how many slots a frame may span, e.g. {1, 2}
          MaxFrames,    \* bound on frame ids
          MaxFaults,    \* bound on crashes, I/O errors and rot together
          VoidMarkers,  \* TRUE: the implemented rule
          NoFrame       \* model value: no frame in flight

ASSUME Cardinality(Mirrors) >= 2 /\ PartCounts \subseteq Nat \ {0} /\ PartCounts # {}
ASSUME {MirrorSeq[i] : i \in 1..Len(MirrorSeq)} = Mirrors
ASSUME VoidMarkers \in BOOLEAN

\* Frame contents. `w` numbers writes, so two writes never share a content;
\* `parts` is the number of slots the frame spans.
Commit(w, p, pos, n) == [w |-> w, kind |-> "commit", p |-> p, pos |-> pos,
                         parts |-> n, first |-> 0, last |-> 0]
Other(w, n) == [w |-> w, kind |-> "other", p |-> "", pos |-> 0, parts |-> n,
                first |-> 0, last |-> 0]
\* A void marker's payload fits one slot.
Void(w, first, last) == [w |-> w, kind |-> "void", p |-> "", pos |-> 0,
                         parts |-> 1, first |-> first, last |-> last]
Garbled == [w |-> 0, kind |-> "garbled", p |-> "", pos |-> 0, parts |-> 0,
            first |-> 0, last |-> 0]
NoContent == [w |-> 0, kind |-> "none", p |-> "", pos |-> 0, parts |-> 0,
              first |-> 0, last |-> 0]

VARIABLES disk,      \* disk[m]: slots durable on mirror m
          vol,       \* vol[m]: slots appended to mirror m, not yet synced
          next,      \* id of the next frame
          inflight,  \* id of the frame being written, or NoFrame
          pend,      \* content of the frame being written
          status,    \* "up", "poisoned", "down" or "recovering"
          needVoid,  \* recovering: the void marker is not yet durable
          mem,       \* mem[p]: applied commits of p (the head)
          applied,   \* ghost: contents applied in memory
          acked,     \* ghost: commits acknowledged to the caller
          writes,    \* ghost: writes so far
          dropped,   \* ghost: contents a recovery discarded
          lost,      \* writes whose commit data no mirror kept
          faults     \* ghost: faults so far

vars == <<disk, vol, next, inflight, pend, status, needVoid, mem, applied,
          acked, writes, dropped, faults, lost>>

Slot(f, s, c) == [f |-> f, s |-> s, c |-> c]

\* What a scan reads: synced and unsynced slots alike.
Seen == UNION {disk[m] \cup vol[m] : m \in Mirrors}

Range(s) == {s[i] : i \in 1..Len(s)}
Max(S) == CHOOSE x \in S : \A y \in S : y <= x

\* The scan, computed once per recovery from the slots seen. Slots are
\* merged by frame id and index, whatever write they came from, so a
\* frame whose slots come from two writes is garbled.
ScanOf(seen) ==
  LET ids == {x.f : x \in seen}
      pairs == {<<x.f, x.c>> : x \in seen}
      \* Each frame's slots and contents, indexed once: the scan's sets
      \* below would otherwise each range over every slot seen.
      at == [f \in ids |-> {x \in seen : x.f = f}]
      cs == [f \in ids |-> {x.c : x \in at[f]}]
      complete == {f \in ids : /\ \E c \in cs[f] :
                                   \A s \in 1..c.parts : \E x \in at[f] : x.s = s
                               /\ \A c \in cs[f] : c.w \notin lost}
      mixed == {f \in ids : Cardinality(cs[f]) > 1}
      \* Void markers as <<first id discarded, marker id>>.
      voids == UNION {{<<c.first, f>> :
                        c \in {c \in cs[f] : /\ c.kind = "void"
                                            /\ c.first <= c.last
                                            /\ f > c.last}} :
                       f \in complete \ mixed}
  IN [ids |-> ids, pairs |-> pairs, cs |-> cs, complete |-> complete,
      mixed |-> mixed, voids |-> voids]

\* The id the scan expects next: a void marker discarding from e jumps past
\* its range; the latest marker wins.
Jump(sc, e) == LET hits == {v[2] : v \in {v \in sc.voids : v[1] = e}}
               IN IF hits = {} THEN e ELSE Max(hits)

\* The recovered sequence: <<frame ids applied in order, id after them>>.
RECURSIVE Walk(_, _, _)
Walk(sc, e, acc) == LET j == Jump(sc, e) IN
                    IF j \in sc.complete THEN Walk(sc, j + 1, Append(acc, j))
                    ELSE <<acc, j>>

\* The content applied for a recovered frame.
ValueOf(sc, f) == IF f \in sc.mixed THEN Garbled
                  ELSE CHOOSE c \in sc.cs[f] : TRUE

Init == /\ disk = [m \in Mirrors |-> {}]
        /\ vol = [m \in Mirrors |-> {}]
        /\ next = 0
        /\ inflight = NoFrame
        /\ pend = NoContent
        /\ status = "up"
        /\ needVoid = FALSE
        /\ mem = [p \in Parts |-> 0]
        /\ applied = {}
        /\ acked = {}
        /\ writes = 0
        /\ dropped = {}
        /\ lost = {}
        /\ faults = 0

\* Start writing a commit for p, or another frame (control, accept, key
\* tree). Recovery may write other frames once its void marker is durable.
Begin(c) == /\ \/ status = "up"
               \/ status = "recovering" /\ ~needVoid /\ c.kind = "other"
            /\ inflight = NoFrame
            /\ next < MaxFrames
            /\ inflight' = next
            /\ next' = next + 1
            /\ pend' = c
            /\ writes' = writes + 1
            /\ UNCHANGED <<disk, vol, status, needVoid, mem, applied, acked, dropped, faults, lost>>

BeginCommit(p) == \E n \in PartCounts : Begin(Commit(writes + 1, p, mem[p] + 1, n))
BeginOther == \E n \in PartCounts : Begin(Other(writes + 1, n))

\* Append the next slot of the frame in flight. The engine appends slot by
\* slot, each to every mirror in turn; MirrorSeq fixes that order.
Written(m, s) == Slot(inflight, s, pend) \in vol[m] \cup disk[m]
AppendNext == /\ status \in {"up", "recovering"}
              /\ inflight # NoFrame
              /\ \E s \in 1..pend.parts, i \in 1..Len(MirrorSeq) :
                   LET m == MirrorSeq[i] IN
                   /\ ~Written(m, s)
                   /\ \A s2 \in 1..(s - 1) : \A m2 \in Mirrors : Written(m2, s2)
                   /\ \A j \in 1..(i - 1) : Written(MirrorSeq[j], s)
                   /\ vol' = [vol EXCEPT ![m] = @ \cup {Slot(inflight, s, pend)}]
              /\ UNCHANGED <<disk, next, inflight, pend, status, needVoid, mem,
                             applied, acked, writes, dropped, faults, lost>>

\* Every slot is on every mirror and every barrier succeeds: the frame is
\* durable. Then it is applied and, for a commit, acknowledged.
SyncOk == /\ status \in {"up", "recovering"}
          /\ inflight # NoFrame
          /\ \A m \in Mirrors, s \in 1..pend.parts : Written(m, s)
          /\ disk' = [m \in Mirrors |-> disk[m] \cup vol[m]]
          /\ vol' = [m \in Mirrors |-> {}]
          /\ inflight' = NoFrame
          /\ pend' = NoContent
          /\ IF pend.kind = "commit"
             THEN /\ mem' = [mem EXCEPT ![pend.p] = @ + 1]
                  /\ acked' = acked \cup {pend}
             ELSE UNCHANGED <<mem, acked>>
          /\ applied' = applied \cup {pend}
          /\ needVoid' = (needVoid /\ pend.kind # "void")
          /\ UNCHANGED <<next, status, writes, dropped, faults, lost>>

\* An I/O error poisons a running engine. During recovery it fails the
\* open, which is retried without a crash: unsynced slots stay readable.
IoError1 == \/ /\ status = "up"
              /\ status' = "poisoned"
              /\ UNCHANGED <<disk, vol, next, inflight, pend, needVoid, mem,
                             applied, acked, writes, dropped, lost>>
           \/ /\ status = "recovering"
              /\ status' = "down"
              /\ inflight' = NoFrame
              /\ pend' = NoContent
              /\ UNCHANGED <<disk, vol, next, needVoid, mem, applied, acked,
                             writes, dropped, lost>>

IoError == /\ faults < MaxFaults
           /\ faults' = faults + 1
           /\ IoError1

\* A mirror writes an unsynced slot out on its own: it now survives a crash.
\* Together with Crash this lets any subset of unsynced slots survive.
Settle(m, x) == /\ x \in vol[m]
                /\ disk' = [disk EXCEPT ![m] = @ \cup {x}]
                /\ vol' = [vol EXCEPT ![m] = @ \ {x}]
                /\ UNCHANGED <<next, inflight, pend, status, needVoid, mem,
                               applied, acked, writes, dropped, faults, lost>>

\* Power loss: every slot not yet on disk is lost.
Crash == /\ status # "down"
         /\ faults < MaxFaults
         /\ faults' = faults + 1
         /\ vol' = [m \in Mirrors |-> {}]
         /\ status' = "down"
         /\ inflight' = NoFrame
         /\ pend' = NoContent
         \* A commit frame's log pages are written just before it and synced
         \* with it, so a crash can keep its slots yet lose a page it needs
         \* on every mirror: the frame is then unusable.
         /\ \/ lost' = lost
            \/ pend.kind = "commit" /\ lost' = lost \cup {pend.w}
         /\ UNCHANGED <<disk, next, needVoid, mem, applied, acked, writes, dropped>>

\* Bit rot or a misdirected write destroys one copy of a slot while another
\* mirror still holds it durably.
Rot(m, x) == /\ faults < MaxFaults
             /\ faults' = faults + 1
             /\ x \in disk[m]
             /\ \E m2 \in Mirrors \ {m} : x \in disk[m2]
             /\ disk' = [disk EXCEPT ![m] = @ \ {x}]
             /\ UNCHANGED <<vol, next, inflight, pend, status, needVoid, mem,
                            applied, acked, writes, dropped, lost>>

\* Open: scan, apply the recovered sequence, scrub it onto every mirror,
\* and void the ids after it.
RecoverStart ==
  /\ status = "down"
  \* Bound with \E so TLC computes the scan once, not at each use.
  /\ \E seen \in {Seen} : \E sc \in {ScanOf(seen)} :
     LET w == Walk(sc, 0, <<>>)
         seq == Range(w[1])
         end == w[2]
         kept == {ValueOf(sc, f) : f \in seq}
         top == IF sc.ids = {} THEN 0 ELSE Max(sc.ids)
         later == sc.ids /= {} /\ top >= end
         \* A void marker numbered past every id seen, discarding end..max.
         void == VoidMarkers /\ later
     IN /\ mem' = [p \in Parts |->
                    Cardinality({c \in kept : c.kind = "commit" /\ c.p = p})]
        /\ applied' = kept
        /\ dropped' = dropped \cup ({pr[2] : pr \in sc.pairs} \ kept)
        \* Scrub copies are synced before the open returns (D-223).
        /\ disk' = [m \in Mirrors |->
                    disk[m] \cup {x \in seen : x.f \in seq /\ x \notin vol[m]}]
        /\ status' = "recovering"
        /\ needVoid' = void
        /\ IF void
           THEN /\ next' = top + 2
                /\ inflight' = top + 1
                /\ pend' = Void(writes + 1, end, top)
                /\ writes' = writes + 1
           ELSE /\ next' = end
                /\ inflight' = NoFrame
                /\ pend' = NoContent
                /\ UNCHANGED writes
  /\ UNCHANGED <<vol, acked, faults, lost>>

\* The open returns a running engine.
RecoverDone == /\ status = "recovering"
               /\ ~needVoid
               /\ inflight = NoFrame
               /\ status' = "up"
               /\ UNCHANGED <<disk, vol, next, inflight, pend, needVoid, mem,
                              applied, acked, writes, dropped, faults, lost>>

Next == \/ \E p \in Parts : BeginCommit(p)
        \/ BeginOther
        \/ AppendNext
        \/ SyncOk
        \/ IoError
        \/ \E m \in Mirrors : \E x \in vol[m] : Settle(m, x)
        \/ Crash
        \/ \E m \in Mirrors : \E x \in disk[m] : Rot(m, x)
        \/ RecoverStart
        \/ RecoverDone

Spec == Init /\ [][Next]_vars

Running == status \in {"up", "poisoned", "recovering"}

AckedApplied == Running => acked \subseteq applied

NoResurrection == Running => applied \cap dropped \subseteq {NoContent}

NoGarble == Running => \A c \in applied : c.kind # "garbled"

Contiguous ==
  Running =>
    \A p \in Parts :
      LET cs == {c \in applied : c.kind = "commit" /\ c.p = p}
      IN /\ Cardinality(cs) = mem[p]
         /\ {c.pos : c \in cs} = 1..mem[p]
=============================================================================
