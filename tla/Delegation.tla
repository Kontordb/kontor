------------------------------- MODULE Delegation -------------------------------
(* Delegation windows and revocation (spec doc 14 §2 and §12, D-126, D-177,
   P-59; doc 17 W9, W16).

   An admin delegates a partition to a delegate for a range of windows,
   the hours [first, last] of log time. Entries are sealed under a window
   key N_e,w = KDF(N_e, w): the epoch's key and the window. The delegate
   receives the window keys of its range (those with entries, of every
   epoch, and the rest of the current epoch's), never N_e itself, so it
   reads only entries sealed in its windows. A delegate that may write has
   its transactions admitted only while its delegation lasts and covers the
   window. An admin ends the delegation (or revokes the delegate, which
   ends all of them).

   Two rules are switches, each of which a rejected design turns off:
   NodeWindow (the window of an entry is the hour of the log time at which
   the node orders it, and the node checks it; otherwise it is the hour of
   the writer's clock, which can be off by up to Skew) and RotateOnEnd
   (ending a delegation rotates the epoch at once, so that the window keys
   the delegate holds for the rest of its range open nothing new). End
   stands for every way a delegation loses windows from now on: ending it,
   revoking the delegate, and replacing it with a narrower one. The client
   starts the new epoch just before it signs the change, so nothing
   ordered between the two is sealed under keys the delegate holds.

   Written for doc 17 W16, the model's RotateOnEnd showed that only
   ending a delegation rotated: a test confirmed that a revoked delegate,
   and one whose delegation was narrowed, read rows written after, until
   the next daily rotation. Both now rotate first. *)
EXTENDS Integers, Sequences, FiniteSets

CONSTANTS MaxTime, MaxEpoch, MaxLog, Skew, NodeWindow, RotateOnEnd

Hours == 0..MaxTime

VARIABLES
    time,     \* the node's log time, in hours
    epoch,    \* the partition's current epoch
    log,      \* entries: [author, epoch, window, hour]
    given,    \* whether the delegation was made
    first, last, mayWrite,
    ended,    \* whether it was ended (or the delegate revoked)
    endPos,   \* how long the log was when it ended
    keys      \* the window keys the delegate holds: <<epoch, window>>

vars == <<time, epoch, log, given, first, last, mayWrite, ended, endPos, keys>>

Init ==
    /\ time = 0 /\ epoch = 0 /\ log = <<>>
    /\ given = FALSE /\ first = 0 /\ last = 0 /\ mayWrite = FALSE
    /\ ended = FALSE /\ endPos = 0 /\ keys = {}

Tick == /\ time < MaxTime /\ time' = time + 1
        /\ UNCHANGED <<epoch, log, given, first, last, mayWrite, ended, endPos, keys>>

\* Epochs rotate on their own, daily.
Rotate == /\ epoch < MaxEpoch /\ epoch' = epoch + 1
          /\ UNCHANGED <<time, log, given, first, last, mayWrite, ended, endPos, keys>>

\* The window a writer seals an entry under, and the node checks.
Windows == IF NodeWindow THEN {time}
           ELSE {w \in Hours : w >= time - Skew /\ w <= time + Skew}

Delegate ==
    /\ ~given
    /\ \E f, l \in Hours, wr \in BOOLEAN :
        /\ f <= l
        /\ given' = TRUE /\ first' = f /\ last' = l /\ mayWrite' = wr
        /\ keys' = {<<log[i].epoch, log[i].window>> :
                        i \in {j \in 1..Len(log) : log[j].window \in f..l}}
                   \cup {<<epoch, w>> : w \in {x \in f..l : x >= time}}
    /\ UNCHANGED <<time, epoch, log, ended, endPos>>

Admitted(w) == given /\ ~ended /\ mayWrite /\ w \in first..last

Write(author) ==
    /\ Len(log) < MaxLog
    /\ \E w \in Windows :
        /\ author = "delegate" => /\ Admitted(w)
                                  /\ <<epoch, w>> \in keys
        /\ log' = Append(log, [author |-> author, epoch |-> epoch,
                               window |-> w, hour |-> time])
    /\ UNCHANGED <<time, epoch, given, first, last, mayWrite, ended, endPos, keys>>

End ==
    /\ given /\ ~ended
    /\ ended' = TRUE /\ endPos' = Len(log)
    /\ IF RotateOnEnd THEN /\ epoch < MaxEpoch /\ epoch' = epoch + 1
                      ELSE UNCHANGED epoch
    /\ UNCHANGED <<time, log, given, first, last, mayWrite, keys>>

Next == Tick \/ Rotate \/ Delegate \/ End
        \/ Write("member") \/ Write("delegate")

Spec == Init /\ [][Next]_vars

-------------------------------------------------------------------------------
Readable(i) == <<log[i].epoch, log[i].window>> \in keys

TypeOK ==
    /\ time \in Hours /\ epoch \in 0..MaxEpoch
    /\ keys \subseteq (0..MaxEpoch) \X Hours

\* What the delegate wrote was ordered in its windows, while it lasted.
Scope == \A i \in 1..Len(log) :
    log[i].author = "delegate" =>
        /\ given /\ log[i].hour \in first..last
        /\ (ended => i <= endPos)

\* The delegate reads only what was written in its windows.
ReadScope == \A i \in 1..Len(log) :
    Readable(i) => log[i].hour \in first..last

\* Nothing written after the delegation ended is readable to the delegate.
NoReadAfterEnd == ended => \A i \in (endPos + 1)..Len(log) : ~Readable(i)
===============================================================================
