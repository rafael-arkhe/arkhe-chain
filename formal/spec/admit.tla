---- MODULE admit ----
EXTENDS Naturals

\* TLC-checked finite state-transition model of arkhe-barrier::admit and
\* arkhe-barrier::admit_mediated.
\* Models every channel in Channel = {"Network", "Filesystem", "LocalIpc", "SharedMemory"},
\* both Release variants ("Held", "Mediated"), and all six HoldReason variants.
\* Verifies fail-closed behavior for admit() without binding and requires a valid
\* ChannelPolicyBinding, verified container isolation, and valid BarrierQualification
\* for every Mediated release.
\* Rust-to-TLA+ trace refinement is checked in CI via formal/arkhe-tla-trace + TLC.

Channels            == {"Network", "Filesystem", "LocalIpc", "SharedMemory"}
Releases            == {"Held", "Mediated"}
HoldReasons         == {
    "Unmediated",
    "PolicyDenied",
    "QualificationInvalid",
    "QualificationExpired",
    "ChannelNotBound",
    "ContainerIsolationNotVerified"
}
Reasons             == HoldReasons \cup {"Mediated"}
IsolationStates     == {"Verified", "Unmediated", "NotVerified"}
QualificationStates == {"Valid", "Invalid", "Expired"}

VARIABLES channel, has_binding, policy_valid, channel_bound, isolation, qualification, release, reason, checked

vars == <<channel, has_binding, policy_valid, channel_bound, isolation, qualification, release, reason, checked>>

AdmitMediated(has_b, pol_ok, ch_bound, iso, qual) ==
    IF ~has_b THEN [rel |-> "Held", rsn |-> "Unmediated"]
    ELSE IF ~pol_ok THEN [rel |-> "Held", rsn |-> "PolicyDenied"]
    ELSE IF ~ch_bound THEN [rel |-> "Held", rsn |-> "ChannelNotBound"]
    ELSE IF iso = "Unmediated" THEN [rel |-> "Held", rsn |-> "Unmediated"]
    ELSE IF iso = "NotVerified" THEN [rel |-> "Held", rsn |-> "ContainerIsolationNotVerified"]
    ELSE IF qual = "Expired" THEN [rel |-> "Held", rsn |-> "QualificationExpired"]
    ELSE IF qual = "Invalid" THEN [rel |-> "Held", rsn |-> "QualificationInvalid"]
    ELSE [rel |-> "Mediated", rsn |-> "Mediated"]

Init ==
    /\ channel       \in Channels
    /\ has_binding   \in BOOLEAN
    /\ policy_valid  \in BOOLEAN
    /\ channel_bound \in BOOLEAN
    /\ isolation     \in IsolationStates
    /\ qualification \in QualificationStates
    /\ release = AdmitMediated(has_binding, policy_valid, channel_bound, isolation, qualification).rel
    /\ reason  = AdmitMediated(has_binding, policy_valid, channel_bound, isolation, qualification).rsn
    /\ checked = {channel}

AdmitStep(c, has_b, pol_ok, ch_bound, iso, qual) ==
    /\ c        \in Channels
    /\ has_b    \in BOOLEAN
    /\ pol_ok   \in BOOLEAN
    /\ ch_bound \in BOOLEAN
    /\ iso      \in IsolationStates
    /\ qual     \in QualificationStates
    /\ channel'       = c
    /\ has_binding'   = has_b
    /\ policy_valid'  = pol_ok
    /\ channel_bound' = ch_bound
    /\ isolation'     = iso
    /\ qualification' = qual
    /\ release' = AdmitMediated(has_b, pol_ok, ch_bound, iso, qual).rel
    /\ reason'  = AdmitMediated(has_b, pol_ok, ch_bound, iso, qual).rsn
    /\ checked' = checked \cup {c}

Next ==
    \E c \in Channels, has_b \in BOOLEAN, pol_ok \in BOOLEAN, ch_bound \in BOOLEAN,
       iso \in IsolationStates, qual \in QualificationStates :
        AdmitStep(c, has_b, pol_ok, ch_bound, iso, qual)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ channel       \in Channels
    /\ has_binding   \in BOOLEAN
    /\ policy_valid  \in BOOLEAN
    /\ channel_bound \in BOOLEAN
    /\ isolation     \in IsolationStates
    /\ qualification \in QualificationStates
    /\ release       \in Releases
    /\ reason        \in Reasons
    /\ checked       \subseteq Channels

MediatedRequiresAllGuards ==
    (release = "Mediated") <=>
        (has_binding /\ policy_valid /\ channel_bound /\ isolation = "Verified" /\ qualification = "Valid")

MediatedReasonConsistent ==
    (release = "Mediated") <=> (reason = "Mediated")

UnboundFailsClosed ==
    (~has_binding) => (release = "Held" /\ reason = "Unmediated")

AlwaysUnmediated ==
    (~has_binding) => (reason = "Unmediated")

HeldHasHoldReason ==
    (release = "Held") => (reason \in HoldReasons)
====
