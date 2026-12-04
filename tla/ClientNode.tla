----------------------------- MODULE ClientNode -----------------------------
(***************************************************************************)
(* Clients, a storage node they do not trust, and a witness (spec doc 15   *)
(* W9, doc 03 §2.2, D-125).                                                *)
(*                                                                         *)
(* The node has no state: it can show any client anything next. That covers *)
(* forging, replaying, withholding, rolling back (to a client that starts  *)
(* over) and forking. What is under test are the rules of the clients and  *)
(* the witness. Signatures and hashes are taken to be unbreakable: an      *)
(* entry is a number, and 0 is one that no client signed.                  *)
(***************************************************************************)
EXTENDS Naturals, Sequences

CONSTANTS
  Clients,
  MaxWrites,
  MaxLen,
  CheckAuthor,  \* Clients refuse entries that nobody signed.
  CheckReplay,  \* Clients refuse entries they have seen.
  CheckProof    \* The witness signs only what extends what it signed before.

VARIABLES
  written,  \* Entries 1..written are signed.
  view,     \* What each client has been shown, in order.
  old,      \* What each client takes for the size the witness knows.
  ask,      \* Each client's request to the witness, under way.
  witness,  \* What the witness signed last.
  proved,   \* Every history the witness confirmed to a client.
  stale     \* Whether it ever confirmed one that others had moved beyond.

vars == <<written, view, old, ask, witness, proved, stale>>

None == [old |-> 0, head |-> <<>>, floor |-> <<>>, open |-> FALSE]

Prefix(a, b) == Len(a) <= Len(b) /\ SubSeq(b, 1, Len(a)) = a
Comparable(a, b) == Prefix(a, b) \/ Prefix(b, a)
Has(s, e) == \E i \in 1..Len(s) : s[i] = e

Init == /\ written = 0
        /\ view = [c \in Clients |-> <<>>]
        /\ old = [c \in Clients |-> 0]
        /\ ask = [c \in Clients |-> None]
        /\ witness = <<>>
        /\ proved = {}
        /\ stale = FALSE

\* A client signs an entry. The node may show it to anyone, or nobody.
Write(c) == /\ written < MaxWrites
            /\ written' = written + 1
            /\ UNCHANGED <<view, old, ask, witness, proved, stale>>

\* The node shows a client one more entry, and the client follows it.
Show(c, e) == /\ Len(view[c]) < MaxLen
              /\ CheckAuthor => e \in 1..written
              /\ CheckReplay => ~Has(view[c], e)
              /\ view' = [view EXCEPT ![c] = Append(@, e)]
              /\ UNCHANGED <<written, old, ask, witness, proved, stale>>

\* A client loses all it knew but its keys.
Forget(c) == /\ view' = [view EXCEPT ![c] = <<>>]
             /\ old' = [old EXCEPT ![c] = 0]
             /\ ask' = [ask EXCEPT ![c] = None]
             /\ UNCHANGED <<written, witness, proved, stale>>

\* A client asks the witness to confirm what it was shown. If the witness knows
\* more than that, it cannot ask, and reports a rollback.
Ask(c) == /\ ~ask[c].open
          /\ old[c] <= Len(view[c])
          /\ ask' = [ask EXCEPT ![c] = [old |-> old[c], head |-> view[c],
                                        floor |-> witness, open |-> TRUE]]
          /\ UNCHANGED <<written, view, old, witness, proved, stale>>

\* The request was about another size than the witness knows. It answers that.
Behind(c) == /\ ask[c].open
             /\ ask[c].old # Len(witness)
             /\ old' = [old EXCEPT ![c] = Len(witness)]
             /\ ask' = [ask EXCEPT ![c] = None]
             /\ UNCHANGED <<written, view, witness, proved, stale>>

\* Another history, and the client reports a fork.
Refuse(c) == /\ ask[c].open
             /\ ask[c].old = Len(witness)
             /\ CheckProof /\ ~Prefix(witness, ask[c].head)
             /\ ask' = [ask EXCEPT ![c] = None]
             /\ UNCHANGED <<written, view, old, witness, proved, stale>>

Confirm(c) == /\ ask[c].open
              /\ ask[c].old = Len(witness)
              /\ CheckProof => Prefix(witness, ask[c].head)
              /\ witness' = ask[c].head
              /\ proved' = proved \cup {ask[c].head}
              /\ stale' = (stale \/ ~Prefix(ask[c].floor, ask[c].head))
              /\ old' = [old EXCEPT ![c] = Len(ask[c].head)]
              /\ ask' = [ask EXCEPT ![c] = None]
              /\ UNCHANGED <<written, view>>

Next == \E c \in Clients :
          \/ Write(c) \/ Forget(c)
          \/ \E e \in 0..written : Show(c, e)
          \/ Ask(c) \/ Behind(c) \/ Refuse(c) \/ Confirm(c)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------

\* Nothing is forged.
Authentic == \A c \in Clients : ~Has(view[c], 0)

\* Nothing is replayed.
Once == \A c \in Clients : \A i, j \in 1..Len(view[c]) :
          view[c][i] = view[c][j] => i = j

\* Clients whose histories were confirmed have the same one.
Agreement == \A a, b \in proved : Comparable(a, b)

\* What was confirmed to anyone before a client asked, it has seen.
Fresh == ~stale

\* Without asking, clients cannot know. Expected to fail: it shows that the
\* model's node does fork.
AgreementUnasked == \A c, d \in Clients : Comparable(view[c], view[d])
=============================================================================
