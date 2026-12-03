--------------------------- MODULE PageVersioning ---------------------------
(***************************************************************************)
(* Versioned, content-addressed pages in kontor-kv (spec doc 03 §1–§2,     *)
(* D-17, D-121; doc 14 §6; doc 13 W7).                                     *)
(*                                                                         *)
(* Pages are immutable and named by their hash. A write makes a new tree   *)
(* version by path copying: new pages for the changed leaf and the root,   *)
(* unchanged pages shared with earlier versions. Every page goes to every  *)
(* mirror; a copy that rots on one mirror is repaired from another.        *)
(* Retained versions stay readable (time travel). Reclamation writes a     *)
(* tombstone (D-121) and may then purge the page from the mirrors; repair  *)
(* never restores a tombstoned page.                                       *)
(*                                                                         *)
(* Pages are encrypted under epoch keys, and identical content under the   *)
(* same keys gives the identical page (deterministic rebuilds, D-179). So  *)
(* a page reclaimed while its keys are live could be produced again by a   *)
(* later write. The engine therefore reclaims only through re-keying: the  *)
(* retained versions are rewritten under fresh keys, and only pages of     *)
(* retired epochs are reclaimed, which no later write can produce.         *)
(*                                                                         *)
(* Checks:                                                                 *)
(*   RetainedReadable - every key of every retained version reads back the *)
(*                      value it had at that version.                      *)
(*   PurgedStayGone   - a purged page never reappears on its mirror.       *)
(*                                                                         *)
(* Rejected rules, each failing a check:                                   *)
(*   ReclaimLive = TRUE   - reclaim any page no retained version reaches,  *)
(*                          keys still live: fails RetainedReadable.       *)
(*   RepairTombstoned = TRUE - repair copies a page whatever its           *)
(*                          tombstone: fails PurgedStayGone.               *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, Sequences

CONSTANTS Keys, Vals, Mirrors, MaxVersions, MaxEpoch, MaxFaults,
          ReclaimLive, RepairTombstoned, None

ASSUME None \notin Vals /\ Cardinality(Mirrors) >= 2

\* A page is its content, so equal content is the same page (hash).
Leaf(k, v, e) == [kind |-> "leaf", key |-> k, val |-> v, epoch |-> e]
Root(kids, e) == [kind |-> "root", kids |-> kids, epoch |-> e]

PagesOf(r) == {r} \cup {r.kids[k] : k \in Keys}

VARIABLES store,     \* store[m]: pages on mirror m
          versions,  \* versions[i]: root page of tree version i
          retained,  \* versions still retained
          epoch,     \* current key epoch
          tomb,      \* tombstoned pages
          purged,    \* ghost: <<page, mirror>> purged
          truth,     \* ghost: truth[i][k] is the value of k at version i
          faults     \* ghost: faults so far

vars == <<store, versions, retained, epoch, tomb, purged, truth, faults>>

Reachable == UNION {PagesOf(versions[i]) : i \in retained}

Stored == UNION {store[m] : m \in Mirrors}

\* A read fetches each page on the path from some mirror holding a copy
\* that is not tombstoned (the engine forgets tombstoned hashes).
Fetchable(pg) == pg \in Stored /\ pg \notin tomb

Lookup(i, k) == LET r == versions[i] IN
                IF Fetchable(r) /\ Fetchable(r.kids[k]) THEN r.kids[k].val ELSE "unreadable"

Init == LET r == Root([k \in Keys |-> Leaf(k, None, 0)], 0) IN
        /\ store = [m \in Mirrors |-> PagesOf(r)]
        /\ versions = <<r>>
        /\ retained = {1}
        /\ epoch = 0
        /\ tomb = {}
        /\ purged = {}
        /\ truth = <<[k \in Keys |-> None]>>
        /\ faults = 0

\* Path copying: a new leaf and a new root; other leaves are shared.
Write(k, v) ==
  /\ Len(versions) < MaxVersions
  /\ LET old == versions[Len(versions)]
         new == Root([old.kids EXCEPT ![k] = Leaf(k, v, epoch)], epoch)
     IN /\ store' = [m \in Mirrors |-> store[m] \cup PagesOf(new)]
        /\ versions' = Append(versions, new)
        /\ retained' = retained \cup {Len(versions) + 1}
        /\ truth' = Append(truth, [truth[Len(truth)] EXCEPT ![k] = v])
  /\ UNCHANGED <<epoch, tomb, purged, faults>>

\* A historical version stops being retained. The latest always is.
Release(i) == /\ i \in retained
              /\ i # Len(versions)
              /\ retained' = retained \ {i}
              /\ UNCHANGED <<store, versions, epoch, tomb, purged, truth, faults>>

\* Re-key: every retained version is rewritten under the next epoch's keys.
Rewrite(r, e) == Root([k \in Keys |-> Leaf(k, r.kids[k].val, e)], e)

Rekey == /\ epoch < MaxEpoch
         /\ epoch' = epoch + 1
         /\ versions' = [i \in 1..Len(versions) |->
                          IF i \in retained THEN Rewrite(versions[i], epoch + 1)
                          ELSE versions[i]]
         /\ store' = [m \in Mirrors |->
                       store[m] \cup UNION {PagesOf(Rewrite(versions[i], epoch + 1)) :
                                              i \in retained}]
         /\ UNCHANGED <<retained, tomb, purged, truth, faults>>

\* Reclamation tombstones, in one step, every page it may reclaim: the
\* engine reclaims pages of retired epochs that no retained version
\* reaches.
Reclaimable(pg) == /\ pg \notin Reachable
                   /\ ReclaimLive \/ pg.epoch < epoch
Reclaim == /\ \E pg \in Stored \ tomb : Reclaimable(pg)
           /\ tomb' = tomb \cup {pg \in Stored : Reclaimable(pg)}
           /\ UNCHANGED <<store, versions, retained, epoch, purged, truth, faults>>

\* Compaction purges the tombstoned pages from one mirror.
Purge(m) == /\ store[m] \cap tomb # {}
            /\ store' = [store EXCEPT ![m] = @ \ tomb]
            /\ purged' = purged \cup {<<pg, m>> : pg \in store[m] \cap tomb}
            /\ UNCHANGED <<versions, retained, epoch, tomb, truth, faults>>

\* Bit rot or a misdirected write destroys one copy while another mirror
\* holds the page.
Rot(pg, m) == /\ faults < MaxFaults
              /\ pg \in store[m]
              /\ \E m2 \in Mirrors \ {m} : pg \in store[m2]
              /\ store' = [store EXCEPT ![m] = @ \ {pg}]
              /\ faults' = faults + 1
              /\ UNCHANGED <<versions, retained, epoch, tomb, purged, truth>>

\* Repair (read repair or scrub) copies a page to a mirror lacking it,
\* never a tombstoned one (D-121).
Repair(pg, m) == /\ pg \notin store[m]
                 /\ \E m2 \in Mirrors \ {m} : pg \in store[m2]
                 /\ RepairTombstoned \/ pg \notin tomb
                 /\ store' = [store EXCEPT ![m] = @ \cup {pg}]
                 /\ UNCHANGED <<versions, retained, epoch, tomb, purged, truth, faults>>

Next == \/ \E k \in Keys, v \in Vals : Write(k, v)
        \/ \E i \in 1..Len(versions) : Release(i)
        \/ Rekey
        \/ Reclaim
        \/ \E m \in Mirrors : Purge(m)
        \/ \E pg \in Stored, m \in Mirrors : Rot(pg, m) \/ Repair(pg, m)

Spec == Init /\ [][Next]_vars

RetainedReadable == \A i \in retained, k \in Keys : Lookup(i, k) = truth[i][k]

PurgedStayGone == \A x \in purged : x[1] \notin store[x[2]]
=============================================================================
