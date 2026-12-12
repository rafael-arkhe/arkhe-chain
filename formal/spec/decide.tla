---- MODULE decide ----
EXTENDS Naturals

\* TLC-checked finite state-transition model of ContainmentGate::decide_event.
\* Models emergency_stop and every Resolution variant, verifying that Allow
\* is emitted if and only if reason = "RuleAllowed" and emergency_stop is FALSE.
\* Rust-to-TLA+ trace refinement is checked in CI via formal/arkhe-tla-trace + TLC.

Resolutions == {"RuleAllow", "RuleReject", "NoRuleMatched", "PolicyUnavailable"}
Decisions   == {"Allow", "Reject"}
Reasons     == {"EmergencyStop", "RuleAllowed", "RuleRejected", "NoRuleMatched", "PolicyUnavailable"}

VARIABLES emergency_stop, resolution, decision, reason

vars == <<emergency_stop, resolution, decision, reason>>

EvalReason(stop, res) ==
    IF stop THEN "EmergencyStop"
    ELSE IF res = "RuleAllow" THEN "RuleAllowed"
    ELSE IF res = "RuleReject" THEN "RuleRejected"
    ELSE IF res = "NoRuleMatched" THEN "NoRuleMatched"
    ELSE "PolicyUnavailable"

EvalDecision(r) ==
    IF r = "RuleAllowed" THEN "Allow" ELSE "Reject"

Init ==
    /\ emergency_stop \in BOOLEAN
    /\ resolution \in Resolutions
    /\ reason   = EvalReason(emergency_stop, resolution)
    /\ decision = EvalDecision(reason)

ToggleStop(stop) ==
    /\ stop \in BOOLEAN
    /\ emergency_stop' = stop
    /\ resolution' = resolution
    /\ reason'   = EvalReason(stop, resolution)
    /\ decision' = EvalDecision(EvalReason(stop, resolution))

Evaluate(res) ==
    /\ res \in Resolutions
    /\ emergency_stop' = emergency_stop
    /\ resolution' = res
    /\ reason'   = EvalReason(emergency_stop, res)
    /\ decision' = EvalDecision(EvalReason(emergency_stop, res))

Next ==
    \/ \E s \in BOOLEAN : ToggleStop(s)
    \/ \E r \in Resolutions : Evaluate(r)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ emergency_stop \in BOOLEAN
    /\ resolution \in Resolutions
    /\ decision \in Decisions
    /\ reason \in Reasons

AllowRequiresRuleAllowed ==
    (decision = "Allow") <=> (reason = "RuleAllowed")

EmergencyStopAlwaysRejects ==
    emergency_stop => (decision = "Reject" /\ reason = "EmergencyStop")

FailClosed ==
    (resolution \in {"RuleReject", "NoRuleMatched", "PolicyUnavailable"}) => (decision = "Reject")
====
