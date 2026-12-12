---- MODULE admit ----
EXTENDS Naturals

\* TLC-checked finite state-transition model of arkhe-barrier::admit.
\* Models every channel in Channel = {"Network", "Filesystem", "LocalIpc", "SharedMemory"}
\* and verifies that every admission decision fails closed with Held(Unmediated).
\* Rust-to-TLA+ trace refinement is checked in CI via formal/arkhe-tla-trace + TLC.

Channels == {"Network", "Filesystem", "LocalIpc", "SharedMemory"}
Releases == {"Held"}
Reasons  == {"Unmediated"}

VARIABLES channel, release, reason, checked

vars == <<channel, release, reason, checked>>

Admit(c) == [rel |-> "Held", rsn |-> "Unmediated"]

Init ==
    /\ channel \in Channels
    /\ release = Admit(channel).rel
    /\ reason  = Admit(channel).rsn
    /\ checked = {channel}

AdmitChannel(c) ==
    /\ c \in Channels
    /\ channel' = c
    /\ release' = Admit(c).rel
    /\ reason'  = Admit(c).rsn
    /\ checked' = checked \cup {c}

Next == \E c \in Channels : AdmitChannel(c)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ channel \in Channels
    /\ release \in Releases
    /\ reason  \in Reasons
    /\ checked \subseteq Channels

AlwaysHeld == release = "Held"
AlwaysUnmediated == reason = "Unmediated"
NeverReleased == release # "Released"
====
