----------------------------- MODULE Governance -----------------------------
EXTENDS Naturals, FiniteSets

CONSTANTS Members, Threshold

VARIABLES votes, decision

TypeOK ==
    /\ votes \subseteq Members
    /\ decision \in { "NONE", "APPROVED", "REJECTED" }

Init ==
    /\ votes = {}
    /\ decision = "NONE"

CastVote(m) ==
    /\ m \in Members \ votes
    /\ votes' = votes \cup {m}
    /\ IF Cardinality(votes') >= Threshold
       THEN decision' = "APPROVED"
       ELSE decision' = decision

Next ==
    \E m \in Members: CastVote(m)

Spec == Init /\ [][Next]_<<votes, decision>>

QuorumInvariant ==
    decision = "APPROVED" => Cardinality(votes) >= Threshold
=============================================================================
