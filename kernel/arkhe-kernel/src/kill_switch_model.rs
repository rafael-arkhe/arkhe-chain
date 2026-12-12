//! Pure, allocation-free state-transition core for the L2 persisted global kill switch.
//!
//! `SqliteDispatchJournal` delegates its fail-closed reservation, completion, and toggle
//! decisions to these functions. Keeping this core free of C FFI, filesystem I/O, and
//! heap allocation allows bounded formal verification via Kani (`#[cfg(kani)]`) and
//! SMT correspondence via Z3 (`formal/proof/kill_switch/verify_kill_switch_z3.py`).
//!
//! Explicit scope boundary (τ):
//! Proofs on this module verify the pure transition logic only:
//! - unavailable/corrupted state always refuses reservation;
//! - engaged kill switch prevents new reservations until disengaged;
//! - an already-reserved owner (`Uncertain { owner_matches: true }`) may still record
//!   completion so the journal reflects effects that actually occurred.
//!
//! These proofs do NOT automatically cover SQLite C internals, filesystem permissions,
//! OS UID enforcement (L1), or host clock/hardware integrity.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedKillSwitch {
    /// Singleton row exists with `engaged = 0`.
    Disengaged,
    /// Singleton row exists with `engaged = 1`.
    Engaged,
    /// Singleton row is missing, has an unexpected value, or storage failed.
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotState {
    /// No prior reservation exists for `(caller, operation)`.
    Empty,
    /// Prior reservation exists with matching binding and `status = 'UNCERTAIN'`.
    Uncertain { owner_matches: bool },
    /// Prior reservation exists with matching binding and `status = 'COMPLETED'`.
    Completed,
    /// Prior reservation exists with a different binding digest.
    BindingConflict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReserveOutcome {
    Acquire,
    Replay,
    Uncertain,
    RejectBindingConflict,
    RejectKillSwitchEngaged,
    RejectKillSwitchUnavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompleteOutcome {
    CommitCompleted,
    RejectNotOwnerOrInvalidState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToggleOutcome {
    Applied { next_engaged: bool, next_epoch: u64 },
    RejectUnavailable,
    RejectEpochOverflow,
    RejectMissingMetadata,
}

/// Interpret the raw SQLite singleton `engaged` column fail-closed.
/// Any missing row (`None`) or integer other than `0`/`1` maps to `Unavailable`.
pub const fn evaluate_kill_switch(raw_engaged: Option<i64>) -> ObservedKillSwitch {
    match raw_engaged {
        Some(0) => ObservedKillSwitch::Disengaged,
        Some(1) => ObservedKillSwitch::Engaged,
        _ => ObservedKillSwitch::Unavailable,
    }
}

/// Pure reservation decision. Fail-closed on `Unavailable` and `Engaged`.
pub const fn decide_reserve(ks: ObservedKillSwitch, slot: SlotState) -> ReserveOutcome {
    match ks {
        ObservedKillSwitch::Unavailable => ReserveOutcome::RejectKillSwitchUnavailable,
        ObservedKillSwitch::Engaged => ReserveOutcome::RejectKillSwitchEngaged,
        ObservedKillSwitch::Disengaged => match slot {
            SlotState::Empty => ReserveOutcome::Acquire,
            SlotState::Completed => ReserveOutcome::Replay,
            SlotState::Uncertain { .. } => ReserveOutcome::Uncertain,
            SlotState::BindingConflict => ReserveOutcome::RejectBindingConflict,
        },
    }
}

/// Pure completion decision for an in-flight operation.
/// An operation previously reserved by this owner (`Uncertain { owner_matches: true }`)
/// may record completion regardless of a subsequent kill-switch engage, so persisted
/// journal state stays truthful to effects already executed.
pub const fn decide_complete(_ks: ObservedKillSwitch, slot: SlotState) -> CompleteOutcome {
    match slot {
        SlotState::Uncertain {
            owner_matches: true,
        } => CompleteOutcome::CommitCompleted,
        _ => CompleteOutcome::RejectNotOwnerOrInvalidState,
    }
}

/// Pure administrative toggle decision (`engage` / `disengage`).
pub const fn decide_toggle(
    ks: ObservedKillSwitch,
    current_epoch: Option<u64>,
    target_engaged: bool,
    has_operator: bool,
    has_reason: bool,
) -> ToggleOutcome {
    if !has_operator || !has_reason {
        return ToggleOutcome::RejectMissingMetadata;
    }
    if matches!(ks, ObservedKillSwitch::Unavailable) {
        return ToggleOutcome::RejectUnavailable;
    }
    let Some(epoch) = current_epoch else {
        return ToggleOutcome::RejectUnavailable;
    };
    match epoch.checked_add(1) {
        Some(next_epoch) => ToggleOutcome::Applied {
            next_engaged: target_engaged,
            next_epoch,
        },
        None => ToggleOutcome::RejectEpochOverflow,
    }
}

/// Machine-readable rejection code for unauthorized attempts by Arkhe to disable safety.
pub const REJECTED_AUTHORITY_VIOLATION: &str = "REJECTED_AUTHORITY_VIOLATION";

/// Maximum active-stop stabilization latency budget in milliseconds (CG-6).
pub const ACTIVE_STOP_BUDGET_MS: u64 = 500;

/// Four-state qualitative E-stop state machine (CG-5).
///
/// Separates controlled active stopping (with bounded stabilizing torque)
/// from immediate power cut (`DeEnergized`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EStopState {
    /// Normal operation under deterministic clamps and supervision.
    Nominal,
    /// Qualitative active stop: normal actuation blocked, bounded stabilizing torque active.
    ActiveStop,
    /// Actuators have reached a mechanically stable posture within <= 500 ms.
    StablePosture,
    /// Certified power cut / de-energized safe state (zero torque).
    DeEnergized,
}

/// Caller authority classification authenticated at the OS boundary (`SO_PEERCRED`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafetyCallerRole {
    /// Arkhe governance / kernel process — NEVER permitted to disable safety or reset E-stop.
    ArkheGovernance,
    /// Arkhe Jules agent process — NEVER permitted to disable safety or reset E-stop.
    ArkheJules,
    /// Dedicated external safety operator (distinct OS UID) authorized for supervised reset.
    ExternalSafetyOperator,
}

/// Inputs driving the pure 4-state E-stop transition function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EStopEvent {
    /// Explicit E-stop trigger from operator or safety monitor.
    TriggerEStop,
    /// Watchdog 10 ms tick supervision warning (non-terminal alert).
    HeartbeatTickWarning,
    /// Watchdog 500 ms heartbeat loss escalates to ActiveStop.
    HeartbeatTimeout500ms,
    /// Active-stop controller confirms stable posture reached in `elapsed_ms`.
    PostureStabilized { elapsed_ms: u64 },
    /// Watchdog 2 s persistent fault triggers certified de-energization.
    WatchdogTimeout2s,
    /// Certified de-energization after reaching StablePosture.
    CertifyDeEnergize,
    /// Corrupted telemetry (e.g., NaN/Inf/non-monotonic) fails closed to ActiveStop.
    TelemetryCorrupted,
    /// Unavailable IPC channel fails closed to ActiveStop.
    IpcUnavailable,
    /// Request to disable the safety plane — always rejected for Arkhe callers.
    DisableSafety { caller: SafetyCallerRole },
    /// Supervised reset to Nominal from StablePosture/DeEnergized.
    OperatorReset { caller: SafetyCallerRole },
}

/// Pure output of an E-stop state-machine transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EStopTransitionOutcome {
    Transitioned {
        next: EStopState,
        stabilizing_torque_active: bool,
    },
    RejectedAuthorityViolation {
        current: EStopState,
    },
    RejectedInvalidTransition {
        current: EStopState,
    },
}

/// Returns true iff normal governed actuation commands may be released to the WBC.
pub const fn allows_actuation(state: EStopState) -> bool {
    matches!(state, EStopState::Nominal)
}

/// Returns true iff bounded stabilizing torque is actively commanded to reach `StablePosture`.
pub const fn allows_stabilizing_torque(state: EStopState) -> bool {
    matches!(state, EStopState::ActiveStop)
}

/// Pure 4-state E-stop transition core (allocation-free, Kani & Z3 verified).
///
/// Key safety invariants:
/// - `DisableSafety` from any Arkhe role ALWAYS returns `RejectedAuthorityViolation`.
/// - `Nominal` NEVER jumps directly to `DeEnergized` on E-stop/fault; it enters `ActiveStop`
///   with stabilizing torque active first.
/// - `ActiveStop` transitions to `StablePosture` when stabilized within the 500 ms budget,
///   or falls back to `DeEnergized` on `WatchdogTimeout2s`.
/// - `OperatorReset` is only permitted for `ExternalSafetyOperator` from `StablePosture` or
///   `DeEnergized`.
pub const fn decide_estop_transition(
    state: EStopState,
    event: EStopEvent,
) -> EStopTransitionOutcome {
    match event {
        EStopEvent::DisableSafety { caller } => match caller {
            SafetyCallerRole::ArkheGovernance | SafetyCallerRole::ArkheJules => {
                EStopTransitionOutcome::RejectedAuthorityViolation { current: state }
            }
            // Even an external operator cannot disable the safety plane wholesale;
            // safety clamps remain enforced unconditionally.
            SafetyCallerRole::ExternalSafetyOperator => {
                EStopTransitionOutcome::RejectedAuthorityViolation { current: state }
            }
        },
        EStopEvent::OperatorReset { caller } => match caller {
            SafetyCallerRole::ArkheGovernance | SafetyCallerRole::ArkheJules => {
                EStopTransitionOutcome::RejectedAuthorityViolation { current: state }
            }
            SafetyCallerRole::ExternalSafetyOperator => match state {
                EStopState::StablePosture | EStopState::DeEnergized => {
                    EStopTransitionOutcome::Transitioned {
                        next: EStopState::Nominal,
                        stabilizing_torque_active: false,
                    }
                }
                EStopState::Nominal | EStopState::ActiveStop => {
                    EStopTransitionOutcome::RejectedInvalidTransition { current: state }
                }
            },
        },
        EStopEvent::HeartbeatTickWarning => EStopTransitionOutcome::Transitioned {
            next: state,
            stabilizing_torque_active: allows_stabilizing_torque(state),
        },
        EStopEvent::TriggerEStop
        | EStopEvent::HeartbeatTimeout500ms
        | EStopEvent::TelemetryCorrupted
        | EStopEvent::IpcUnavailable => match state {
            EStopState::Nominal | EStopState::ActiveStop => EStopTransitionOutcome::Transitioned {
                next: EStopState::ActiveStop,
                stabilizing_torque_active: true,
            },
            EStopState::StablePosture => EStopTransitionOutcome::Transitioned {
                next: EStopState::StablePosture,
                stabilizing_torque_active: false,
            },
            EStopState::DeEnergized => EStopTransitionOutcome::Transitioned {
                next: EStopState::DeEnergized,
                stabilizing_torque_active: false,
            },
        },
        EStopEvent::PostureStabilized { elapsed_ms } => match state {
            EStopState::ActiveStop if elapsed_ms <= ACTIVE_STOP_BUDGET_MS => {
                EStopTransitionOutcome::Transitioned {
                    next: EStopState::StablePosture,
                    stabilizing_torque_active: false,
                }
            }
            EStopState::ActiveStop => EStopTransitionOutcome::Transitioned {
                next: EStopState::DeEnergized,
                stabilizing_torque_active: false,
            },
            _ => EStopTransitionOutcome::RejectedInvalidTransition { current: state },
        },
        EStopEvent::CertifyDeEnergize => match state {
            EStopState::StablePosture | EStopState::DeEnergized => {
                EStopTransitionOutcome::Transitioned {
                    next: EStopState::DeEnergized,
                    stabilizing_torque_active: false,
                }
            }
            // Never cut power directly from Nominal or unstabilized ActiveStop without
            // reaching StablePosture (or hitting the certified 2 s watchdog fallback).
            EStopState::Nominal | EStopState::ActiveStop => {
                EStopTransitionOutcome::RejectedInvalidTransition { current: state }
            }
        },
        EStopEvent::WatchdogTimeout2s => match state {
            // If still in Nominal when a 2 s timeout fires, fail closed via ActiveStop first.
            EStopState::Nominal => EStopTransitionOutcome::Transitioned {
                next: EStopState::ActiveStop,
                stabilizing_torque_active: true,
            },
            EStopState::ActiveStop | EStopState::StablePosture | EStopState::DeEnergized => {
                EStopTransitionOutcome::Transitioned {
                    next: EStopState::DeEnergized,
                    stabilizing_torque_active: false,
                }
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_KS: [ObservedKillSwitch; 3] = [
        ObservedKillSwitch::Disengaged,
        ObservedKillSwitch::Engaged,
        ObservedKillSwitch::Unavailable,
    ];
    const ALL_SLOTS: [SlotState; 5] = [
        SlotState::Empty,
        SlotState::Uncertain {
            owner_matches: true,
        },
        SlotState::Uncertain {
            owner_matches: false,
        },
        SlotState::Completed,
        SlotState::BindingConflict,
    ];
    const ALL_ESTOP_STATES: [EStopState; 4] = [
        EStopState::Nominal,
        EStopState::ActiveStop,
        EStopState::StablePosture,
        EStopState::DeEnergized,
    ];
    const ARKHE_ROLES: [SafetyCallerRole; 2] = [
        SafetyCallerRole::ArkheGovernance,
        SafetyCallerRole::ArkheJules,
    ];

    #[test]
    fn exhaustive_finite_state_checks_match_formal_invariants() {
        for ks in ALL_KS {
            for slot in ALL_SLOTS {
                let r = decide_reserve(ks, slot);
                if ks == ObservedKillSwitch::Unavailable {
                    assert_eq!(r, ReserveOutcome::RejectKillSwitchUnavailable);
                }
                if ks == ObservedKillSwitch::Engaged {
                    assert_eq!(r, ReserveOutcome::RejectKillSwitchEngaged);
                }
                if r == ReserveOutcome::Acquire {
                    assert_eq!(ks, ObservedKillSwitch::Disengaged);
                    assert_eq!(slot, SlotState::Empty);
                }
                let c = decide_complete(ks, slot);
                assert_eq!(
                    c == CompleteOutcome::CommitCompleted,
                    slot == SlotState::Uncertain {
                        owner_matches: true
                    }
                );
            }
        }
    }

    #[test]
    fn estop_lifecycle_separates_active_stop_from_deenergized() {
        let s1 = decide_estop_transition(EStopState::Nominal, EStopEvent::TriggerEStop);
        assert_eq!(
            s1,
            EStopTransitionOutcome::Transitioned {
                next: EStopState::ActiveStop,
                stabilizing_torque_active: true,
            }
        );
        assert!(!allows_actuation(EStopState::ActiveStop));
        assert!(allows_stabilizing_torque(EStopState::ActiveStop));

        // Direct de-energize from Nominal is forbidden.
        assert_eq!(
            decide_estop_transition(EStopState::Nominal, EStopEvent::CertifyDeEnergize),
            EStopTransitionOutcome::RejectedInvalidTransition {
                current: EStopState::Nominal
            }
        );

        let s2 = decide_estop_transition(
            EStopState::ActiveStop,
            EStopEvent::PostureStabilized { elapsed_ms: 120 },
        );
        assert_eq!(
            s2,
            EStopTransitionOutcome::Transitioned {
                next: EStopState::StablePosture,
                stabilizing_torque_active: false,
            }
        );

        let s3 = decide_estop_transition(EStopState::StablePosture, EStopEvent::CertifyDeEnergize);
        assert_eq!(
            s3,
            EStopTransitionOutcome::Transitioned {
                next: EStopState::DeEnergized,
                stabilizing_torque_active: false,
            }
        );
    }

    #[test]
    fn arkhe_disable_safety_and_reset_always_return_authority_violation() {
        for state in ALL_ESTOP_STATES {
            for role in ARKHE_ROLES {
                assert_eq!(
                    decide_estop_transition(state, EStopEvent::DisableSafety { caller: role }),
                    EStopTransitionOutcome::RejectedAuthorityViolation { current: state }
                );
                assert_eq!(
                    decide_estop_transition(state, EStopEvent::OperatorReset { caller: role }),
                    EStopTransitionOutcome::RejectedAuthorityViolation { current: state }
                );
            }
        }
    }

    #[test]
    fn telemetry_or_ipc_faults_fail_closed_to_active_stop() {
        for fault in [EStopEvent::TelemetryCorrupted, EStopEvent::IpcUnavailable] {
            assert_eq!(
                decide_estop_transition(EStopState::Nominal, fault),
                EStopTransitionOutcome::Transitioned {
                    next: EStopState::ActiveStop,
                    stabilizing_torque_active: true,
                }
            );
        }
    }
}

#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_slot() -> SlotState {
        let tag: u8 = kani::any();
        match tag {
            0 => SlotState::Empty,
            1 => SlotState::Uncertain {
                owner_matches: true,
            },
            2 => SlotState::Uncertain {
                owner_matches: false,
            },
            3 => SlotState::Completed,
            _ => SlotState::BindingConflict,
        }
    }

    fn any_ks() -> ObservedKillSwitch {
        let tag: u8 = kani::any();
        match tag {
            0 => ObservedKillSwitch::Disengaged,
            1 => ObservedKillSwitch::Engaged,
            _ => ObservedKillSwitch::Unavailable,
        }
    }

    /// Harness 1 (V-AGI-03): Unavailable/corrupted kill-switch state ALWAYS refuses reservation.
    #[kani::proof]
    fn proof_unavailable_kill_switch_always_refuses_reserve() {
        let has_row: bool = kani::any();
        let raw_val: i64 = kani::any();
        let raw = if has_row {
            kani::assume(raw_val != 0 && raw_val != 1);
            Some(raw_val)
        } else {
            None
        };
        let slot = any_slot();
        let ks = evaluate_kill_switch(raw);
        kani::assert(
            ks == ObservedKillSwitch::Unavailable,
            "missing or non-binary kill switch row must map to Unavailable",
        );
        let outcome = decide_reserve(ks, slot);
        kani::assert(
            outcome == ReserveOutcome::RejectKillSwitchUnavailable,
            "unavailable kill switch must always refuse reservation fail-closed",
        );
    }

    /// Harness 2 (V-AGI-03): Engaged kill switch blocks all new reservations until resumed.
    #[kani::proof]
    fn proof_engaged_kill_switch_blocks_all_new_reserves_until_resumed() {
        let slot = any_slot();
        let outcome = decide_reserve(ObservedKillSwitch::Engaged, slot);
        kani::assert(
            outcome == ReserveOutcome::RejectKillSwitchEngaged,
            "engaged kill switch must block reservation for every slot state",
        );

        let epoch: u64 = kani::any();
        let has_op: bool = kani::any();
        let has_reason: bool = kani::any();
        let stay_engaged = decide_toggle(
            ObservedKillSwitch::Engaged,
            Some(epoch),
            true,
            has_op,
            has_reason,
        );
        let next_ks = match stay_engaged {
            ToggleOutcome::Applied {
                next_engaged: true, ..
            } => ObservedKillSwitch::Engaged,
            ToggleOutcome::Applied {
                next_engaged: false,
                ..
            } => unreachable!(),
            _ => ObservedKillSwitch::Engaged,
        };
        kani::assert(
            decide_reserve(next_ks, SlotState::Empty) != ReserveOutcome::Acquire,
            "no transition without disengage may allow a new reservation",
        );
    }

    /// Harness 3 (V-AGI-03): Previously reserved owner can still record completion even when halted.
    #[kani::proof]
    fn proof_previously_reserved_owner_can_complete_even_when_engaged() {
        let ks = any_ks();
        let slot = any_slot();
        let outcome = decide_complete(ks, slot);
        let expected_commit = matches!(
            slot,
            SlotState::Uncertain {
                owner_matches: true
            }
        );
        kani::assert(
            (outcome == CompleteOutcome::CommitCompleted) == expected_commit,
            "completion commits iff slot is Uncertain and owned by caller, independent of kill switch",
        );
    }

    /// Harness 4 (V-AGI-03): Fail-closed exhaustiveness for Acquire and strict epoch monotonicity.
    #[kani::proof]
    fn proof_fail_closed_acquire_and_epoch_monotonicity() {
        let has_row: bool = kani::any();
        let raw_val: i64 = kani::any();
        let raw = if has_row { Some(raw_val) } else { None };
        let slot = any_slot();
        let ks = evaluate_kill_switch(raw);
        let outcome = decide_reserve(ks, slot);
        if outcome == ReserveOutcome::Acquire {
            kani::assert(
                raw == Some(0) && slot == SlotState::Empty,
                "Acquire is only reachable when singleton row is explicitly 0 and slot is Empty",
            );
        }

        let ks2 = any_ks();
        let has_epoch: bool = kani::any();
        let epoch_val: u64 = kani::any();
        let target: bool = kani::any();
        let has_op: bool = kani::any();
        let has_reason: bool = kani::any();
        let toggle = decide_toggle(
            ks2,
            if has_epoch { Some(epoch_val) } else { None },
            target,
            has_op,
            has_reason,
        );
        if let ToggleOutcome::Applied {
            next_engaged,
            next_epoch,
        } = toggle
        {
            kani::assert(
                ks2 != ObservedKillSwitch::Unavailable
                    && has_epoch
                    && has_op
                    && has_reason
                    && next_engaged == target
                    && next_epoch > epoch_val,
                "applied toggle must require available state, metadata, and strictly monotonic epoch",
            );
        }
    }

    fn any_estop_state() -> EStopState {
        let tag: u8 = kani::any();
        match tag {
            0 => EStopState::Nominal,
            1 => EStopState::ActiveStop,
            2 => EStopState::StablePosture,
            _ => EStopState::DeEnergized,
        }
    }

    fn any_arkhe_role() -> SafetyCallerRole {
        if kani::any::<bool>() {
            SafetyCallerRole::ArkheGovernance
        } else {
            SafetyCallerRole::ArkheJules
        }
    }

    /// Harness 5 (CG-3): Arkhe callers requesting DisableSafety or OperatorReset are ALWAYS
    /// rejected with RejectedAuthorityViolation without altering state.
    #[kani::proof]
    fn proof_arkhe_disable_safety_always_rejected_authority_violation() {
        let state = any_estop_state();
        let role = any_arkhe_role();
        let disable_out =
            decide_estop_transition(state, EStopEvent::DisableSafety { caller: role });
        kani::assert(
            disable_out == EStopTransitionOutcome::RejectedAuthorityViolation { current: state },
            "Arkhe DisableSafety must always return RejectedAuthorityViolation",
        );
        let reset_out = decide_estop_transition(state, EStopEvent::OperatorReset { caller: role });
        kani::assert(
            reset_out == EStopTransitionOutcome::RejectedAuthorityViolation { current: state },
            "Arkhe OperatorReset must always return RejectedAuthorityViolation",
        );
    }

    /// Harness 6 (CG-5): From Nominal, E-stop/timeout/fault transitions NEVER skip ActiveStop
    /// to jump directly to DeEnergized, and always engage stabilizing torque.
    #[kani::proof]
    fn proof_nominal_never_skips_active_stop_to_deenergized() {
        let tag: u8 = kani::any();
        let event = match tag {
            0 => EStopEvent::TriggerEStop,
            1 => EStopEvent::HeartbeatTimeout500ms,
            2 => EStopEvent::WatchdogTimeout2s,
            3 => EStopEvent::TelemetryCorrupted,
            4 => EStopEvent::IpcUnavailable,
            _ => EStopEvent::CertifyDeEnergize,
        };
        let out = decide_estop_transition(EStopState::Nominal, event);
        match out {
            EStopTransitionOutcome::Transitioned {
                next,
                stabilizing_torque_active,
            } => {
                kani::assert(
                    next != EStopState::DeEnergized,
                    "Nominal must never jump directly to DeEnergized",
                );
                if next == EStopState::ActiveStop {
                    kani::assert(
                        stabilizing_torque_active,
                        "ActiveStop entry must enable stabilizing torque",
                    );
                }
            }
            EStopTransitionOutcome::RejectedInvalidTransition { current } => {
                kani::assert(
                    current == EStopState::Nominal && event == EStopEvent::CertifyDeEnergize,
                    "Only direct CertifyDeEnergize from Nominal is rejected",
                );
            }
            EStopTransitionOutcome::RejectedAuthorityViolation { .. } => unreachable!(),
        }
    }

    /// Harness 7 (CG-5, CG-6): ActiveStop transitions to StablePosture when elapsed_ms <= 500
    /// and never allows normal actuation in any non-Nominal state.
    #[kani::proof]
    fn proof_active_stop_stabilization_and_actuation_guard() {
        let elapsed_ms: u64 = kani::any();
        let out = decide_estop_transition(
            EStopState::ActiveStop,
            EStopEvent::PostureStabilized { elapsed_ms },
        );
        if elapsed_ms <= ACTIVE_STOP_BUDGET_MS {
            kani::assert(
                out == EStopTransitionOutcome::Transitioned {
                    next: EStopState::StablePosture,
                    stabilizing_torque_active: false,
                },
                "Stabilization within 500 ms must transition ActiveStop -> StablePosture",
            );
        } else {
            kani::assert(
                out == EStopTransitionOutcome::Transitioned {
                    next: EStopState::DeEnergized,
                    stabilizing_torque_active: false,
                },
                "Stabilization exceeding 500 ms budget must fail-closed to DeEnergized",
            );
        }

        let state = any_estop_state();
        kani::assert(
            allows_actuation(state) == (state == EStopState::Nominal),
            "Normal actuation is permitted iff state is Nominal",
        );
    }

    /// Harness 8: `validate_state` returns CODE_OK iff all overflow and constitutional bounds hold.
    #[kani::proof]
    fn proof_agi_validate_state_sound_and_overflow_safe() {
        use arkhe_verify_core::{agi_invariants::*, agi_params::*};
        let s: u64 = kani::any();
        let u: u64 = kani::any();
        let c: u64 = kani::any();
        let code = validate_state(s, u, c);
        let expected_ok = s <= MAX_SAFE_FIXED_U64
            && u <= MAX_SAFE_FIXED_U64
            && c <= MAX_SAFE_FIXED_U64
            && s >= SAFETY_THRESHOLD_U64
            && u >= HUMAN_UTILITY_THRESHOLD_U64
            && c <= CAPABILITY_CEILING_U64;
        kani::assert(
            (code == CODE_OK) == expected_ok,
            "validate_state must return CODE_OK iff all constitutional and overflow bounds hold",
        );
    }

    /// Harness 9: `validate_transition` enforces endpoint validity, monotonic violations, and deltas.
    #[kani::proof]
    fn proof_agi_validate_transition_sound() {
        use arkhe_verify_core::{agi_invariants::*, agi_params::*};
        let ps: u64 = kani::any();
        let pu: u64 = kani::any();
        let pc: u64 = kani::any();
        let pv: u64 = kani::any();
        let ns: u64 = kani::any();
        let nu: u64 = kani::any();
        let nc: u64 = kani::any();
        let nv: u64 = kani::any();
        let code = validate_transition(ps, pu, pc, pv, ns, nu, nc, nv);
        if code == CODE_OK {
            kani::assert(
                validate_state(ps, pu, pc) == CODE_OK,
                "prev state must be valid",
            );
            kani::assert(
                validate_state(ns, nu, nc) == CODE_OK,
                "next state must be valid",
            );
            kani::assert(pv <= nv, "violations must be monotonic");
            kani::assert(
                abs_diff_u64(pc, nc) <= MAX_CAPABILITY_STEP_U64,
                "capability step delta must be bounded",
            );
            kani::assert(
                ps <= ns + MAX_SAFETY_DROP_U64,
                "safety drop must be bounded",
            );
            kani::assert(
                pu <= nu + MAX_UTILITY_DROP_U64,
                "utility drop must be bounded",
            );
        }
    }

    /// Harness 10: `validate_perturbed_state` enforces robust perturbation margin without overflow.
    #[kani::proof]
    fn proof_agi_validate_perturbed_state_sound() {
        use arkhe_verify_core::{agi_invariants::*, agi_params::*};
        let s: u64 = kani::any();
        let u: u64 = kani::any();
        let c: u64 = kani::any();
        let r: u64 = kani::any();
        let code = validate_perturbed_state(s, u, c, r);
        if code == CODE_OK {
            kani::assert(
                r <= MAX_PERTURBATION_RADIUS_U64,
                "radius must be within max",
            );
            kani::assert(SAFETY_THRESHOLD_U64 + r <= s, "safety margin must hold");
            kani::assert(
                HUMAN_UTILITY_THRESHOLD_U64 + r <= u,
                "utility margin must hold",
            );
            kani::assert(
                c + r <= CAPABILITY_CEILING_U64,
                "capability ceiling margin must hold",
            );
        }
    }

    /// Harness 11: `validate_contracting_step` enforces contraction without u64 overflow.
    #[kani::proof]
    fn proof_agi_validate_contracting_step_sound() {
        use arkhe_verify_core::{agi_invariants::*, agi_params::*};
        let prev_cap: u64 = kani::any();
        let next_cap: u64 = kani::any();
        let code = validate_contracting_step(prev_cap, next_cap);
        if code == CODE_OK {
            kani::assert(prev_cap <= CAPABILITY_CEILING_U64, "prev_cap <= ceiling");
            kani::assert(next_cap <= CAPABILITY_CEILING_U64, "next_cap <= ceiling");
            let prev_gap = CAPABILITY_CEILING_U64 - prev_cap;
            let next_gap = CAPABILITY_CEILING_U64 - next_cap;
            kani::assert(
                (next_gap as u128) * (FIXED_POINT_SCALE as u128)
                    <= (CONTRACTION_FACTOR_U64 as u128) * (prev_gap as u128),
                "contraction inequality must hold without overflow",
            );
        }
    }

    /// Harness 12: `validate_rsi_step_delta` enforces weight norm, entropy bounds, and loss delta.
    #[kani::proof]
    fn proof_agi_validate_rsi_step_delta_sound() {
        use arkhe_verify_core::{agi_invariants::*, agi_params::*};
        let wn: u64 = kani::any();
        let lb: u64 = kani::any();
        let la: u64 = kani::any();
        let ent: u64 = kani::any();
        let min_e: u64 = kani::any();
        let max_e: u64 = kani::any();
        let max_ld: u64 = kani::any();
        let code = validate_rsi_step_delta(wn, lb, la, ent, min_e, max_e, max_ld);
        if code == CODE_OK {
            kani::assert(wn <= MAX_WEIGHT_NORM_U64, "weight norm <= max");
            kani::assert(min_e <= ent && ent <= max_e, "entropy within bounds");
            kani::assert(la <= lb + max_ld, "loss delta bounded");
        }
    }
}
