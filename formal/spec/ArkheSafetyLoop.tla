---- MODULE ArkheSafetyLoop ----
EXTENDS Naturals

\* TLC-checked formal specification of the Arkhe humanoid dual-channel FSoE/PLC
\* safety loop (ADR-001, IEC 61508 / ISO 13849-1 Cat. 3 PL d/e).
\*
\* Models:
\*   1. FSoE/PLC bridge (Nominal / QuickStop 0x0002 / SafeTorqueOff 0x0000 + ACK)
\*   2. Dual-channel independent torque verification (QDD/SEA) + SBC brake + HW E-Stop
\*   3. TOCTOU freshness bound (sample_age <= MaxSampleAge)
\*   4. FailIntermittent and common-cause failures bounded by CONSTANT MaxFaulty
\*   5. Bounded response to any safety fault (invariant + WF_vars liveness)
\*   6. WormGraph MMR audit receipt batching window (mmr_pending <= MaxMmrBatch)

CONSTANTS
    MaxFaulty,
    MaxSampleAge,
    MaxResponseTicks,
    MaxMmrBatch

ASSUME
    /\ MaxFaulty \in Nat
    /\ MaxFaulty >= 1
    /\ MaxSampleAge \in Nat
    /\ MaxSampleAge >= 1
    /\ MaxResponseTicks \in Nat
    /\ MaxResponseTicks >= 1
    /\ MaxMmrBatch \in Nat
    /\ MaxMmrBatch >= 1

FsoeCommands == {"Nominal", "QuickStop", "SafeTorqueOff"}
PlcFaultModes == {"None", "FailStop", "FailIntermittent"}
AdmitStates == {"HOLD", "ADMIT"}

VARIABLES
    fsoe_cmd,
    fsoe_ack,
    plc_fault,
    hw_estop,
    sbc_engaged,
    ch1_ok,
    ch2_ok,
    channels_agree,
    common_cause_fault,
    faulty_count,
    sample_age,
    admit_state,
    receipt_committed,
    response_ticks,
    mmr_pending

vars == <<
    fsoe_cmd,
    fsoe_ack,
    plc_fault,
    hw_estop,
    sbc_engaged,
    ch1_ok,
    ch2_ok,
    channels_agree,
    common_cause_fault,
    faulty_count,
    sample_age,
    admit_state,
    receipt_committed,
    response_ticks,
    mmr_pending
>>

\* A safety fault is active whenever any fail-closed guard fails:
\*   - hardware E-Stop asserted or SBC brake engaged
\*   - FSoE PLC fault (FailStop or FailIntermittent) or missing PLC ACK
\*   - primary or independent secondary torque channel unhealthy or diverging
\*   - common-cause failure or faulty channel count > 0
\*   - TOCTOU stale sample (sample_age > MaxSampleAge)
FaultDetected ==
    \/ hw_estop
    \/ sbc_engaged
    \/ plc_fault # "None"
    \/ ~fsoe_ack
    \/ ~ch1_ok
    \/ ~ch2_ok
    \/ ~channels_agree
    \/ common_cause_fault
    \/ faulty_count > 0
    \/ sample_age > MaxSampleAge

\* All 7 SafetyLayer::verify preconditions hold simultaneously.
CanAdmit ==
    /\ ~FaultDetected
    /\ fsoe_cmd = "Nominal"
    /\ fsoe_ack
    /\ sample_age <= MaxSampleAge
    /\ mmr_pending < MaxMmrBatch

Init ==
    /\ fsoe_cmd = "SafeTorqueOff"
    /\ fsoe_ack = TRUE
    /\ plc_fault = "None"
    /\ hw_estop = FALSE
    /\ sbc_engaged = FALSE
    /\ ch1_ok = TRUE
    /\ ch2_ok = TRUE
    /\ channels_agree = TRUE
    /\ common_cause_fault = FALSE
    /\ faulty_count = 0
    /\ sample_age = 0
    /\ admit_state = "HOLD"
    /\ receipt_committed = FALSE
    /\ response_ticks = 0
    /\ mmr_pending = 0

\* 1. Fresh dual-channel FSoE sample arrives and SafetyLayer::verify admits actuation
\*    after computing receipt_hash and queuing into the MMR batch window.
VerifyAndAdmit ==
    /\ ~FaultDetected
    /\ mmr_pending < MaxMmrBatch
    /\ fsoe_cmd' = "Nominal"
    /\ fsoe_ack' = TRUE
    /\ admit_state' = "ADMIT"
    /\ receipt_committed' = TRUE
    /\ response_ticks' = 0
    /\ mmr_pending' = mmr_pending + 1
    /\ UNCHANGED <<plc_fault, hw_estop, sbc_engaged, ch1_ok, ch2_ok,
                   channels_agree, common_cause_fault, faulty_count, sample_age>>

\* 2. Time advances on the current FSoE sample (models TOCTOU aging).
\*    When sample_age exceeds MaxSampleAge, admission is revoked immediately (fail-closed).
SampleAgeTick ==
    /\ sample_age <= MaxSampleAge
    /\ (~FaultDetected \/ response_ticks < MaxResponseTicks)
    /\ sample_age' = sample_age + 1
    /\ admit_state' = IF sample_age + 1 > MaxSampleAge THEN "HOLD" ELSE admit_state
    /\ receipt_committed' = IF sample_age + 1 > MaxSampleAge THEN FALSE ELSE receipt_committed
    /\ response_ticks' = IF sample_age + 1 > MaxSampleAge /\ fsoe_cmd # "SafeTorqueOff"
                         THEN response_ticks + 1
                         ELSE response_ticks
    /\ UNCHANGED <<fsoe_cmd, fsoe_ack, plc_fault, hw_estop, sbc_engaged, ch1_ok, ch2_ok,
                   channels_agree, common_cause_fault, faulty_count, mmr_pending>>

\* 3. Fresh FSoE frame resets sample_age to 0 only while no safety fault is active.
\*    Once a TOCTOU staleness fault occurs (sample_age > MaxSampleAge), the loop must
\*    escalate to SafeTorqueOff before RecoverFromFault can clear it.
RefreshSample ==
    /\ ~FaultDetected
    /\ plc_fault = "None"
    /\ fsoe_ack
    /\ sample_age > 0
    /\ sample_age' = 0
    /\ UNCHANGED <<fsoe_cmd, fsoe_ack, plc_fault, hw_estop, sbc_engaged, ch1_ok, ch2_ok,
                   channels_agree, common_cause_fault, faulty_count, admit_state,
                   receipt_committed, response_ticks, mmr_pending>>

\* 4. Inject a single-channel, intermittent PLC, E-Stop, SBC, or common-cause fault.
\*    Admission is revoked fail-closed on the same transition.
InjectFault ==
    /\ ~FaultDetected
    /\ \E mode \in {"HwEStop", "SbcBrake", "Ch1Fault", "Ch2Fault", "Divergence",
                    "PlcFailStop", "PlcFailIntermittent", "CommonCause"} :
        /\ hw_estop' = (mode = "HwEStop")
        /\ sbc_engaged' = (mode = "SbcBrake")
        /\ ch1_ok' = ~(mode = "Ch1Fault" \/ mode = "CommonCause")
        /\ ch2_ok' = ~(mode = "Ch2Fault" \/ mode = "CommonCause")
        /\ channels_agree' = ~(mode = "Divergence")
        /\ plc_fault' = IF mode = "PlcFailStop" THEN "FailStop"
                        ELSE IF mode = "PlcFailIntermittent" THEN "FailIntermittent"
                        ELSE "None"
        /\ fsoe_ack' = ~(mode = "PlcFailStop" \/ mode = "PlcFailIntermittent")
        /\ common_cause_fault' = (mode = "CommonCause")
        /\ faulty_count' = IF mode \in {"Ch1Fault", "Ch2Fault"} THEN 1
                           ELSE IF mode = "CommonCause" THEN MaxFaulty
                           ELSE 0
        /\ admit_state' = "HOLD"
        /\ receipt_committed' = FALSE
        /\ response_ticks' = IF fsoe_cmd # "SafeTorqueOff" THEN 1 ELSE 0
        /\ UNCHANGED <<fsoe_cmd, sample_age, mmr_pending>>

\* 5. Active-stop deceleration step (FSoE QuickStop 0x0002) while fault is active
\*    and response budget remains.
CommandQuickStop ==
    /\ FaultDetected
    /\ fsoe_cmd = "Nominal"
    /\ response_ticks < MaxResponseTicks
    /\ fsoe_cmd' = "QuickStop"
    /\ admit_state' = "HOLD"
    /\ receipt_committed' = FALSE
    /\ response_ticks' = response_ticks + 1
    /\ UNCHANGED <<fsoe_ack, plc_fault, hw_estop, sbc_engaged, ch1_ok, ch2_ok,
                   channels_agree, common_cause_fault, faulty_count, sample_age, mmr_pending>>

\* 6. Fail-closed escalation to SafeTorqueOff (0x0000) within bounded response time.
EscalateSafeTorqueOff ==
    /\ FaultDetected
    /\ fsoe_cmd # "SafeTorqueOff"
    /\ fsoe_cmd' = "SafeTorqueOff"
    /\ admit_state' = "HOLD"
    /\ receipt_committed' = FALSE
    /\ response_ticks' = 0
    /\ UNCHANGED <<fsoe_ack, plc_fault, hw_estop, sbc_engaged, ch1_ok, ch2_ok,
                   channels_agree, common_cause_fault, faulty_count, sample_age, mmr_pending>>

\* 7. Controlled operator/PLC recovery after SafeTorqueOff and fault clearance.
RecoverFromFault ==
    /\ FaultDetected
    /\ fsoe_cmd = "SafeTorqueOff"
    /\ hw_estop' = FALSE
    /\ sbc_engaged' = FALSE
    /\ ch1_ok' = TRUE
    /\ ch2_ok' = TRUE
    /\ channels_agree' = TRUE
    /\ plc_fault' = "None"
    /\ fsoe_ack' = TRUE
    /\ common_cause_fault' = FALSE
    /\ faulty_count' = 0
    /\ sample_age' = 0
    /\ admit_state' = "HOLD"
    /\ receipt_committed' = FALSE
    /\ response_ticks' = 0
    /\ UNCHANGED <<fsoe_cmd, mmr_pending>>

\* 8. WormGraph MMR batch flush empties pending audit receipts within the batching window.
MmrFlush ==
    /\ mmr_pending > 0
    /\ (~FaultDetected \/ fsoe_cmd = "SafeTorqueOff")
    /\ mmr_pending' = 0
    /\ UNCHANGED <<fsoe_cmd, fsoe_ack, plc_fault, hw_estop, sbc_engaged, ch1_ok, ch2_ok,
                   channels_agree, common_cause_fault, faulty_count, sample_age,
                   admit_state, receipt_committed, response_ticks>>

Next ==
    \/ VerifyAndAdmit
    \/ SampleAgeTick
    \/ RefreshSample
    \/ InjectFault
    \/ CommandQuickStop
    \/ EscalateSafeTorqueOff
    \/ RecoverFromFault
    \/ MmrFlush

Spec ==
    /\ Init
    /\ [][Next]_vars
    /\ WF_vars(EscalateSafeTorqueOff)
    /\ WF_vars(MmrFlush)

\* --- Safety Invariants ---

TypeOK ==
    /\ fsoe_cmd \in FsoeCommands
    /\ fsoe_ack \in BOOLEAN
    /\ plc_fault \in PlcFaultModes
    /\ hw_estop \in BOOLEAN
    /\ sbc_engaged \in BOOLEAN
    /\ ch1_ok \in BOOLEAN
    /\ ch2_ok \in BOOLEAN
    /\ channels_agree \in BOOLEAN
    /\ common_cause_fault \in BOOLEAN
    /\ faulty_count \in 0..MaxFaulty
    /\ sample_age \in 0..(MaxSampleAge + 1)
    /\ admit_state \in AdmitStates
    /\ receipt_committed \in BOOLEAN
    /\ response_ticks \in 0..MaxResponseTicks
    /\ mmr_pending \in 0..MaxMmrBatch

\* No ADMIT is ever possible under any fault, TOCTOU staleness, missing FSoE ACK,
\* intermittent PLC fault, common-cause failure, or without receipt commitment.
AdmitRequiresDualChannelAndFreshness ==
    (admit_state = "ADMIT") =>
        /\ ~FaultDetected
        /\ fsoe_cmd = "Nominal"
        /\ fsoe_ack
        /\ ch1_ok
        /\ ch2_ok
        /\ channels_agree
        /\ ~common_cause_fault
        /\ plc_fault = "None"
        /\ sample_age <= MaxSampleAge
        /\ receipt_committed

\* FailIntermittent or CommonCause never releases ADMIT.
FailIntermittentAndCommonCauseFailClosed ==
    (plc_fault = "FailIntermittent" \/ common_cause_fault) =>
        (admit_state = "HOLD" /\ ~receipt_committed)

\* TOCTOU invariant: stale samples never release ADMIT.
ToctouStaleRejected ==
    (sample_age > MaxSampleAge) => (admit_state = "HOLD" /\ ~receipt_committed)

\* Bounded response invariant: response latency never exceeds MaxResponseTicks.
BoundedResponseInvariant ==
    response_ticks <= MaxResponseTicks

\* MMR batching window invariant: pending receipts stay bounded by MaxMmrBatch.
MmrBatchWindowBounded ==
    mmr_pending <= MaxMmrBatch

\* --- Liveness Properties ---

\* Whenever any fault is detected, the FSoE/PLC safety loop eventually reaches
\* SafeTorqueOff (0x0000) with ADMIT held.
BoundedResponseLiveness ==
    [](FaultDetected => <>(fsoe_cmd = "SafeTorqueOff" /\ admit_state = "HOLD"))

\* Whenever receipts accumulate in the MMR batch window, they are eventually flushed.
MmrBatchEventuallyFlushes ==
    []((mmr_pending > 0 /\ (~FaultDetected \/ fsoe_cmd = "SafeTorqueOff")) => <>(mmr_pending = 0))

====
