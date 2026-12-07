---------------------------- MODULE OfflineSubmission ----------------------------
(* Tentative offline writes (spec doc 04 §4, D-12, D-56, D-170; doc 17 W8,
   W16).

   A device queues writes while its node cannot be reached: each is
   prepared against the version the device last saw and stored durably,
   with its transaction id (author, sequence number). When the node is
   back the device sends them, one at a time. The node orders one only if
   its id is new and nothing it read was written after the version it read
   (the read set check); otherwise it refuses it, as a duplicate or a
   conflict. Requests can wait in the network and arrive after the device
   gave up on them, answers can be lost, and the device can crash; what it
   queued and what it settled are durable. Another client writes online.

   The device settles each queued write as committed, aborted or
   discarded, and the application believes it. The invariants say that
   belief is true, that nothing is lost or ordered twice, and that what is
   ordered is serializable.

   Four rules are switches, each of which a rejected design turns off:
   NodeDedup (the node refuses an id it has ordered), Validate (it checks
   the read set), ClientChecksLog (a duplicate settles as committed only
   if the device finds the write in the log, and as aborted otherwise) and
   VoidOnDiscard (discarding a write that was ever sent orders a write
   that changes nothing under its id first, so that the original can never
   be ordered after, and finds out if it already was). In the code that
   replacement deletes a row no one has, and the client tells it from the
   original by its statement's commitment root.

   Written for doc 17 W16, the model found two faults in the client, each
   confirmed by a test in crates/kontor-kv/tests/messages.rs before it was
   fixed: a duplicate was reported aborted without following the log
   (ClientChecksLog off), and a discard dropped a write that the node had
   ordered or could still order (VoidOnDiscard off). *)
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS Keys, MaxQueued, MaxOther,
          NodeDedup, Validate, ClientChecksLog, VoidOnDiscard

None == -1  \* no id

VARIABLES
    log,      \* what the node ordered: [tx, rv, reads, writes, void]
    queue,    \* the device's queued writes, by id: [rv, reads, writes]
    sent,     \* ids the device sent at least once (durable)
    outcome,  \* settled ids: "committed", "aborted" or "discarded"
    net,      \* requests on their way to the node
    answers,  \* answers on their way back
    waiting,  \* the id the device waits for an answer about, or None
    seen,     \* how much of the log the device has followed
    online,
    nextId,
    others

vars == <<log, queue, sent, outcome, net, answers, waiting, seen, online,
          nextId, others>>

Ids == 0..(MaxQueued - 1)

\* Positions in the log at which the device's write `id` was ordered.
OrderedAt(id) == {i \in 1..Len(log) : log[i].tx = id /\ ~log[i].void}
Ordered(id) == OrderedAt(id) # {}
Used(tx) == \E i \in 1..Len(log) : log[i].tx = tx

Conflicts(rv, reads) ==
    \E j \in (rv + 1)..Len(log) : log[j].writes \cap reads # {}

Init ==
    /\ log = <<>>
    /\ queue = [i \in {} |-> None]
    /\ sent = {}
    /\ outcome = [i \in {} |-> None]
    /\ net = {}
    /\ answers = {}
    /\ waiting = None
    /\ seen = 0
    /\ online \in BOOLEAN
    /\ nextId = 0
    /\ others = 0

Remove(f, x) == [y \in DOMAIN f \ {x} |-> f[y]]
Settle(id, o) ==
    /\ outcome' = outcome @@ (id :> o)
    /\ queue' = Remove(queue, id)

\* The device queues a write against what it has seen.
Queue ==
    /\ nextId < MaxQueued
    /\ \E reads \in SUBSET Keys, writes \in (SUBSET Keys) \ {{}} :
        queue' = queue @@ (nextId :> [rv |-> seen, reads |-> reads,
                                      writes |-> writes])
    /\ nextId' = nextId + 1
    /\ UNCHANGED <<log, sent, outcome, net, answers, waiting, seen, online,
                   others>>

\* Another client writes, online, reading nothing. Its ids are 100 and up,
\* apart from the device's.
Other ==
    /\ others < MaxOther
    /\ \E k \in Keys :
        log' = Append(log, [tx |-> 100 + others, rv |-> Len(log),
                            reads |-> {}, writes |-> {k}, void |-> FALSE])
    /\ others' = others + 1
    /\ UNCHANGED <<queue, sent, outcome, net, answers, waiting, seen, online,
                   nextId>>

Connect == /\ ~online /\ online' = TRUE
           /\ UNCHANGED <<log, queue, sent, outcome, net, answers, waiting,
                          seen, nextId, others>>
Disconnect == /\ online /\ online' = FALSE /\ waiting' = None
              /\ UNCHANGED <<log, queue, sent, outcome, net, answers, seen,
                             nextId, others>>

\* The device follows the log.
CatchUp ==
    /\ online /\ seen < Len(log) /\ seen' = Len(log)
    /\ UNCHANGED <<log, queue, sent, outcome, net, answers, waiting, online,
                   nextId, others>>

\* It sends a queued write.
Send(id) ==
    /\ online /\ waiting = None /\ id \in DOMAIN queue
    /\ net' = net \cup {[id |-> id, void |-> FALSE] @@ queue[id]}
    /\ sent' = sent \cup {id}
    /\ waiting' = id
    /\ UNCHANGED <<log, queue, outcome, answers, seen, online, nextId, others>>

\* The application discards a queued write. One that was never sent is
\* dropped here; one that was, with VoidOnDiscard, is replaced at the node
\* by an empty write under its id.
Discard(id) ==
    /\ waiting = None /\ id \in DOMAIN queue
    /\ IF VoidOnDiscard /\ id \in sent
       THEN /\ online
            /\ net' = net \cup {[id |-> id, void |-> TRUE, rv |-> 0,
                                 reads |-> {}, writes |-> {}]}
            /\ waiting' = id
            /\ UNCHANGED <<queue, outcome>>
       ELSE /\ Settle(id, "discarded")
            /\ UNCHANGED <<net, waiting>>
    /\ UNCHANGED <<log, sent, answers, seen, online, nextId, others>>

\* The node takes a request, whenever it arrives.
Node(m) ==
    /\ net' = net \ {m}
    /\ IF NodeDedup /\ Used(m.id)
       THEN /\ answers' = answers \cup {[id |-> m.id, void |-> m.void,
                                         says |-> "duplicate"]}
            /\ UNCHANGED log
       ELSE IF Validate /\ ~m.void /\ Conflicts(m.rv, m.reads)
       THEN /\ answers' = answers \cup {[id |-> m.id, void |-> m.void,
                                         says |-> "conflict"]}
            /\ UNCHANGED log
       ELSE /\ log' = Append(log, [tx |-> m.id, rv |-> m.rv, reads |-> m.reads,
                                   writes |-> m.writes, void |-> m.void])
            /\ answers' = answers \cup {[id |-> m.id, void |-> m.void,
                                         says |-> "ok"]}
    /\ UNCHANGED <<queue, sent, outcome, waiting, seen, online, nextId, others>>

\* The device reads the answer it waits for, and settles the write.
Answer(a) ==
    /\ online /\ waiting = a.id /\ a.id \in DOMAIN queue
    /\ answers' = answers \ {a}
    /\ waiting' = None
    /\ CASE a.says = "ok" /\ ~a.void ->
                /\ Settle(a.id, "committed") /\ UNCHANGED seen
         [] a.says = "ok" /\ a.void ->
                /\ Settle(a.id, "discarded") /\ UNCHANGED seen
         [] a.says = "conflict" ->
                /\ Settle(a.id, "aborted") /\ UNCHANGED seen
         [] a.says = "duplicate" /\ ClientChecksLog ->
                \* It follows the log to find the write: there, it was
                \* committed; if its id went to a replacement instead, which
                \* only a discard sends (perhaps an earlier one whose answer
                \* was lost), it was discarded.
                /\ seen' = Len(log)
                /\ Settle(a.id, IF Ordered(a.id) THEN "committed"
                                ELSE IF Used(a.id) THEN "discarded" ELSE "aborted")
         [] a.says = "duplicate" ->
                /\ Settle(a.id, "aborted") /\ UNCHANGED seen
    /\ UNCHANGED <<log, sent, net, online, nextId, others>>

\* An answer is lost, or the device gives up waiting; the request may
\* still reach the node.
Lose(a) ==
    /\ answers' = answers \ {a}
    /\ UNCHANGED <<log, queue, sent, outcome, net, waiting, seen, online,
                   nextId, others>>
GiveUp ==
    /\ waiting # None /\ waiting' = None
    /\ UNCHANGED <<log, queue, sent, outcome, net, answers, seen, online,
                   nextId, others>>

Next ==
    \/ Queue \/ Other \/ Connect \/ Disconnect \/ CatchUp \/ GiveUp
    \/ \E id \in Ids : Send(id) \/ Discard(id)
    \/ \E m \in net : Node(m)
    \/ \E a \in answers : Answer(a) \/ Lose(a)

Spec == Init /\ [][Next]_vars

-------------------------------------------------------------------------------
(* What the application is told is true, and stays true. *)

TypeOK ==
    /\ (waiting = None \/ waiting \in Ids)
    /\ DOMAIN outcome \subseteq Ids
    /\ \A id \in DOMAIN outcome : outcome[id] \in {"committed", "aborted", "discarded"}

\* No write is ordered twice.
Once == \A i, j \in 1..Len(log) : i # j => log[i].tx # log[j].tx

\* A write settled as committed is in the log.
CommittedTrue == \A id \in DOMAIN outcome :
    outcome[id] = "committed" => Ordered(id)

\* A write settled otherwise is not, and since requests can arrive late,
\* never will be: this holds in every later state too.
RefusedTrue == \A id \in DOMAIN outcome :
    outcome[id] \in {"aborted", "discarded"} => ~Ordered(id)

\* Nothing queued is lost: it is queued or settled, never both.
NoLoss == \A id \in 0..(nextId - 1) :
    (id \in DOMAIN queue) # (id \in DOMAIN outcome)

\* What the device ordered read nothing that changed after it read it.
Serializable == \A i \in 1..Len(log) :
    ~log[i].void =>
        \A j \in (log[i].rv + 1)..(i - 1) : log[j].writes \cap log[i].reads = {}

===============================================================================
