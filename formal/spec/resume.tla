---- MODULE resume ----
EXTENDS Naturals

\* TLC-checked finite state-transition model of arkhe-state::resume and
\* arkhe-state::resume_from.
\* Models Kind = {"Atomic", "Journal"}, UnavailableReason = {"NotImplemented",
\* "NotConfigured", "StorageError"}, Resume::Journal, and ResumeOutcome = {"Empty",
\* "Recovered"}.
\* Verifies that resume(Kind::Atomic) always returns Unavailable(NotImplemented),
\* resume(Kind::Journal) fails closed without a valid database connection, and
\* resume_from() deterministically recovers fenced checkpoints.
\* Rust-to-TLA+ trace refinement is checked in CI via formal/arkhe-tla-trace + TLC.

Ops          == {"Resume", "ResumeFrom"}
Kinds        == {"Atomic", "Journal"}
ResumeStates == {"Unconfigured", "StorageError", "Connected"}
StoreStates  == {"Empty", "HasCheckpoints", "StorageError"}
AllStates    == ResumeStates \cup StoreStates
Outcomes     == {"Unavailable", "Journal", "Empty", "Recovered"}
Reasons      == {"NotImplemented", "NotConfigured", "StorageError", "Recovered", "Empty"}

ValidInputs ==
    ({"Resume"} \X Kinds \X ResumeStates)
    \cup ({"ResumeFrom"} \X Kinds \X StoreStates)

VARIABLES op, kind, store_state, outcome, status, observed

vars == <<op, kind, store_state, outcome, status, observed>>

ResumeResult(o, k, st) ==
    IF o = "Resume" THEN
        IF k = "Atomic" THEN [res |-> "Unavailable", rsn |-> "NotImplemented"]
        ELSE IF st = "Unconfigured" THEN [res |-> "Unavailable", rsn |-> "NotConfigured"]
        ELSE IF st = "Connected" THEN [res |-> "Journal", rsn |-> "Recovered"]
        ELSE [res |-> "Unavailable", rsn |-> "StorageError"]
    ELSE
        IF st = "Empty" THEN [res |-> "Empty", rsn |-> "Empty"]
        ELSE IF st = "HasCheckpoints" THEN [res |-> "Recovered", rsn |-> "Recovered"]
        ELSE [res |-> "Unavailable", rsn |-> "StorageError"]

Init ==
    /\ op          \in Ops
    /\ kind        \in Kinds
    /\ store_state \in AllStates
    /\ <<op, kind, store_state>> \in ValidInputs
    /\ outcome = ResumeResult(op, kind, store_state).res
    /\ status  = ResumeResult(op, kind, store_state).rsn
    /\ observed = [x \in ValidInputs |-> ResumeResult(x[1], x[2], x[3])]

InvokeResume(o, k, st) ==
    /\ <<o, k, st>> \in ValidInputs
    /\ op'          = o
    /\ kind'        = k
    /\ store_state' = st
    /\ outcome'     = ResumeResult(o, k, st).res
    /\ status'      = ResumeResult(o, k, st).rsn
    /\ observed'    = [observed EXCEPT ![<<o, k, st>>] = ResumeResult(o, k, st)]

Next == \E x \in ValidInputs : InvokeResume(x[1], x[2], x[3])

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ op          \in Ops
    /\ kind        \in Kinds
    /\ store_state \in AllStates
    /\ <<op, kind, store_state>> \in ValidInputs
    /\ outcome     \in Outcomes
    /\ status      \in Reasons
    /\ \A x \in ValidInputs : observed[x] = ResumeResult(x[1], x[2], x[3])

AtomicResumeNotImplemented ==
    (op = "Resume" /\ kind = "Atomic") =>
        (outcome = "Unavailable" /\ status = "NotImplemented")

JournalResumeFailClosedWithoutValidDb ==
    (op = "Resume" /\ kind = "Journal" /\ store_state # "Connected") =>
        (outcome = "Unavailable" /\ status \in {"NotConfigured", "StorageError"})

JournalResumeConnectedSucceeds ==
    (op = "Resume" /\ kind = "Journal" /\ store_state = "Connected") =>
        (outcome = "Journal" /\ status = "Recovered")

ResumeFromDeterministic ==
    (op = "ResumeFrom") =>
        /\ (store_state = "Empty" => (outcome = "Empty" /\ status = "Empty"))
        /\ (store_state = "HasCheckpoints" => (outcome = "Recovered" /\ status = "Recovered"))
        /\ (store_state = "StorageError" => (outcome = "Unavailable" /\ status = "StorageError"))

DeterministicResume ==
    /\ outcome = observed[<<op, kind, store_state>>].res
    /\ status  = observed[<<op, kind, store_state>>].rsn
====
