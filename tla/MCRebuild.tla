---- MODULE MCRebuild ----
EXTENDS Rebuild
MCSubj == [r \in Rows |-> IF r = "a" THEN "s1" ELSE "s2"]
\* Bound the search: each rebuilder keeps at most two built trees.
StateBound == \A r \in Rebuilders : Cardinality(built[r]) <= 2
====
