---- MODULE resume ----
EXTENDS Naturals

\* TLC-checked finite state-transition model of arkhe-state::resume.
\* Models Kind = {"Atomic", "Journal"} and verifies deterministic fail-closed
\* Unavailable behavior (NotImplemented for Atomic, NotConfigured for unconfigured Journal)
\* with no Resumed state reachable.
\* Rust-to-TLA+ trace refinement is checked in CI via formal/arkhe-tla-trace + TLC.

Kinds    == {"Atomic", "Journal"}
Outcomes == {"Unavailable"}
Reasons  == {"NotImplemented", "NotConfigured"}

VARIABLES kind, outcome, status, observed

vars == <<kind, outcome, status, observed>>

ResumeResult(k) ==
    IF k = "Atomic"
    THEN [res |-> "Unavailable", rsn |-> "NotImplemented"]
    ELSE [res |-> "Unavailable", rsn |-> "NotConfigured"]

Init ==
    /\ kind \in Kinds
    /\ outcome = ResumeResult(kind).res
    /\ status  = ResumeResult(kind).rsn
    /\ observed = [k \in Kinds |-> ResumeResult(k)]

InvokeResume(k) ==
    /\ k \in Kinds
    /\ kind'    = k
    /\ outcome' = ResumeResult(k).res
    /\ status'  = ResumeResult(k).rsn
    /\ observed' = [observed EXCEPT ![k] = ResumeResult(k)]

Next == \E k \in Kinds : InvokeResume(k)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ kind \in Kinds
    /\ outcome \in Outcomes
    /\ status  \in Reasons
    /\ \A k \in Kinds : observed[k] = ResumeResult(k)

AlwaysUnavailable == outcome = "Unavailable"
AlwaysNotImplemented == (kind = "Atomic") => (status = "NotImplemented")
DeterministicResume ==
    /\ outcome = observed[kind].res
    /\ status  = observed[kind].rsn
NeverResumed == outcome # "Resumed" /\ status # "Resumed"
====
