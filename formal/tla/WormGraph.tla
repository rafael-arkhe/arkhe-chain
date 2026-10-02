----------------------------- MODULE WormGraph -----------------------------
EXTENDS Naturals, Sequences

VARIABLES ledger, wal

TypeOK ==
    /\ IsSequence(ledger)
    /\ IsSequence(wal)

Init ==
    /\ ledger = << >>
    /\ wal = << >>

Append(event) ==
    /\ wal' = Append(wal, event)
    /\ ledger' = Append(ledger, event)

Next ==
    \E e \in {1, 2, 3}: Append(e)

Spec == Init /\ [][Next]_<<ledger, wal>>

InvState04 == Len(ledger) = Len(wal)
=============================================================================
