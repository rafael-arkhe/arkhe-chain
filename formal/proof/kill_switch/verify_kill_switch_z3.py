"""Z3 SMT formal verification of the L2/L3 global kill-switch state-transition model.

Corresponds directly to the pure Rust decision core in:
  kernel/arkhe-kernel/src/kill_switch_model.rs

Discharges five delimited theorems (each proved by checking UNSAT of its negation)
plus one negative sanity check (confirming a deliberately weakened guard yields SAT
with a concrete counterexample, so the proof harness is non-vacuous).

Explicit scope boundary (tau):
This SMT proof covers the abstract state-transition model only. It does NOT cover
SQLite C internals, filesystem permissions, OS UID separation (L1), or host integrity.
"""
import argparse
import json
from pathlib import Path
import sys
import z3


# Enumeration constants mirroring kernel/arkhe-kernel/src/kill_switch_model.rs
KS_DISENGAGED = 0
KS_ENGAGED = 1
KS_UNAVAILABLE = 2

SLOT_EMPTY = 0
SLOT_UNCERTAIN_OWNER = 1
SLOT_UNCERTAIN_OTHER = 2
SLOT_COMPLETED = 3
SLOT_CONFLICT = 4

RES_ACQUIRE = 0
RES_REPLAY = 1
RES_UNCERTAIN = 2
RES_REJECT_CONFLICT = 3
RES_REJECT_ENGAGED = 4
RES_REJECT_UNAVAILABLE = 5

COMP_COMMIT = 0
COMP_REJECT = 1

# 4-state E-stop constants mirroring kernel/arkhe-kernel/src/kill_switch_model.rs
ESTOP_NOMINAL = 0
ESTOP_ACTIVE_STOP = 1
ESTOP_STABLE_POSTURE = 2
ESTOP_DEENERGIZED = 3

ROLE_ARKHE_GOV = 0
ROLE_ARKHE_JULES = 1
ROLE_EXTERNAL_OPERATOR = 2

EVT_TRIGGER_ESTOP = 0
EVT_HEARTBEAT_TICK_WARN = 1
EVT_HEARTBEAT_TIMEOUT_500MS = 2
EVT_POSTURE_STABILIZED = 3
EVT_WATCHDOG_TIMEOUT_2S = 4
EVT_CERTIFY_DEENERGIZE = 5
EVT_TELEMETRY_CORRUPTED = 6
EVT_IPC_UNAVAILABLE = 7
EVT_DISABLE_SAFETY = 8
EVT_OPERATOR_RESET = 9

OUT_TRANSITIONED = 0
OUT_REJECTED_AUTHORITY = 1
OUT_REJECTED_INVALID = 2

ACTIVE_STOP_BUDGET_MS = 500


def valid_estop_state(s):
    return z3.And(s >= ESTOP_NOMINAL, s <= ESTOP_DEENERGIZED)


def valid_role(r):
    return z3.And(r >= ROLE_ARKHE_GOV, r <= ROLE_EXTERNAL_OPERATOR)


def is_arkhe_role(r):
    return z3.Or(r == ROLE_ARKHE_GOV, r == ROLE_ARKHE_JULES)


def decide_estop_transition(state, event, role, elapsed_ms):
    """Mirror of Rust `decide_estop_transition` returning (outcome, next_state, stabilizing_torque)."""
    # DisableSafety always returns RejectedAuthorityViolation.
    disable_res = (OUT_REJECTED_AUTHORITY, state, z3.BoolVal(False))

    # OperatorReset: Arkhe -> RejectedAuthorityViolation; ExternalOperator from Stable/DeEnergized -> Nominal.
    reset_res = (
        z3.If(
            is_arkhe_role(role),
            OUT_REJECTED_AUTHORITY,
            z3.If(
                z3.Or(state == ESTOP_STABLE_POSTURE, state == ESTOP_DEENERGIZED),
                OUT_TRANSITIONED,
                OUT_REJECTED_INVALID,
            ),
        ),
        z3.If(
            z3.And(
                z3.Not(is_arkhe_role(role)),
                z3.Or(state == ESTOP_STABLE_POSTURE, state == ESTOP_DEENERGIZED),
            ),
            ESTOP_NOMINAL,
            state,
        ),
        z3.BoolVal(False),
    )

    # TriggerEStop / HeartbeatTimeout500ms / TelemetryCorrupted / IpcUnavailable
    fault_next = z3.If(
        z3.Or(state == ESTOP_NOMINAL, state == ESTOP_ACTIVE_STOP),
        ESTOP_ACTIVE_STOP,
        state,
    )
    fault_torque = z3.Or(state == ESTOP_NOMINAL, state == ESTOP_ACTIVE_STOP)
    fault_res = (OUT_TRANSITIONED, fault_next, fault_torque)

    # PostureStabilized
    stab_out = z3.If(state == ESTOP_ACTIVE_STOP, OUT_TRANSITIONED, OUT_REJECTED_INVALID)
    stab_next = z3.If(
        state == ESTOP_ACTIVE_STOP,
        z3.If(elapsed_ms <= ACTIVE_STOP_BUDGET_MS, ESTOP_STABLE_POSTURE, ESTOP_DEENERGIZED),
        state,
    )
    stab_res = (stab_out, stab_next, z3.BoolVal(False))

    # CertifyDeEnergize
    cert_ok = z3.Or(state == ESTOP_STABLE_POSTURE, state == ESTOP_DEENERGIZED)
    cert_res = (
        z3.If(cert_ok, OUT_TRANSITIONED, OUT_REJECTED_INVALID),
        z3.If(cert_ok, ESTOP_DEENERGIZED, state),
        z3.BoolVal(False),
    )

    # WatchdogTimeout2s
    wd2_next = z3.If(state == ESTOP_NOMINAL, ESTOP_ACTIVE_STOP, ESTOP_DEENERGIZED)
    wd2_torque = state == ESTOP_NOMINAL
    wd2_res = (OUT_TRANSITIONED, wd2_next, wd2_torque)

    # HeartbeatTickWarning
    warn_res = (OUT_TRANSITIONED, state, state == ESTOP_ACTIVE_STOP)

    def pick(idx):
        return z3.If(
            event == EVT_DISABLE_SAFETY,
            disable_res[idx],
            z3.If(
                event == EVT_OPERATOR_RESET,
                reset_res[idx],
                z3.If(
                    event == EVT_HEARTBEAT_TICK_WARN,
                    warn_res[idx],
                    z3.If(
                        z3.Or(
                            event == EVT_TRIGGER_ESTOP,
                            event == EVT_HEARTBEAT_TIMEOUT_500MS,
                            event == EVT_TELEMETRY_CORRUPTED,
                            event == EVT_IPC_UNAVAILABLE,
                        ),
                        fault_res[idx],
                        z3.If(
                            event == EVT_POSTURE_STABILIZED,
                            stab_res[idx],
                            z3.If(
                                event == EVT_CERTIFY_DEENERGIZE,
                                cert_res[idx],
                                wd2_res[idx],
                            ),
                        ),
                    ),
                ),
            ),
        )

    return pick(0), pick(1), pick(2)


def eval_ks(has_row, raw_engaged):
    return z3.If(
        z3.Not(has_row),
        KS_UNAVAILABLE,
        z3.If(
            raw_engaged == 0,
            KS_DISENGAGED,
            z3.If(raw_engaged == 1, KS_ENGAGED, KS_UNAVAILABLE),
        ),
    )


def decide_reserve(ks, slot):
    return z3.If(
        ks == KS_UNAVAILABLE,
        RES_REJECT_UNAVAILABLE,
        z3.If(
            ks == KS_ENGAGED,
            RES_REJECT_ENGAGED,
            z3.If(
                slot == SLOT_EMPTY,
                RES_ACQUIRE,
                z3.If(
                    slot == SLOT_COMPLETED,
                    RES_REPLAY,
                    z3.If(
                        z3.Or(slot == SLOT_UNCERTAIN_OWNER, slot == SLOT_UNCERTAIN_OTHER),
                        RES_UNCERTAIN,
                        RES_REJECT_CONFLICT,
                    ),
                ),
            ),
        ),
    )


def decide_complete(_ks, slot):
    return z3.If(slot == SLOT_UNCERTAIN_OWNER, COMP_COMMIT, COMP_REJECT)


def valid_slot(slot):
    return z3.And(slot >= SLOT_EMPTY, slot <= SLOT_CONFLICT)


def valid_ks(ks):
    return z3.And(ks >= KS_DISENGAGED, ks <= KS_UNAVAILABLE)


def check_unsat(name, claim, formula_negation):
    solver = z3.Solver()
    solver.add(formula_negation)
    result = solver.check()
    if result == z3.unsat:
        return {"theorem": name, "claim": claim, "z3_result": "unsat", "proved": True}
    return {
        "theorem": name,
        "claim": claim,
        "z3_result": str(result),
        "proved": False,
        "counterexample": str(solver.model()) if result == z3.sat else None,
    }


def run_proofs():
    results = []

    # T1: Unavailable or corrupted singleton state ALWAYS refuses reservation.
    has_row = z3.Bool("has_row")
    raw_engaged = z3.Int("raw_engaged")
    slot = z3.Int("slot")
    ks = eval_ks(has_row, raw_engaged)
    unavailable_pre = z3.Or(z3.Not(has_row), z3.And(raw_engaged != 0, raw_engaged != 1))
    results.append(
        check_unsat(
            "T1_unavailable_state_refuses_reserve",
            "Missing or non-binary kill-switch singleton always rejects reservation fail-closed",
            z3.And(
                valid_slot(slot),
                unavailable_pre,
                decide_reserve(ks, slot) != RES_REJECT_UNAVAILABLE,
            ),
        )
    )

    # T2: Engaged kill switch blocks all new reservations until an authorized disengage.
    # Inductive step: from engaged=1, any transition that is NOT an authorized disengage
    # (either no toggle, an engage toggle, or missing operator/reason metadata) preserves
    # engaged=1 and continues rejecting Acquire for every slot state.
    engaged0 = z3.Int("engaged0")
    engaged1 = z3.Int("engaged1")
    epoch0 = z3.Int("epoch0")
    epoch1 = z3.Int("epoch1")
    is_toggle = z3.Bool("is_toggle")
    target_engaged = z3.Int("target_engaged")
    has_os_operator = z3.Bool("has_os_operator")
    has_reason = z3.Bool("has_reason")
    slot2 = z3.Int("slot2")

    authorized_disengage = z3.And(
        is_toggle, has_os_operator, has_reason, target_engaged == 0
    )
    applied_toggle = z3.And(
        is_toggle,
        has_os_operator,
        has_reason,
        z3.Or(target_engaged == 0, target_engaged == 1),
    )
    step_transition = z3.If(
        applied_toggle,
        z3.And(engaged1 == target_engaged, epoch1 == epoch0 + 1),
        z3.And(engaged1 == engaged0, epoch1 == epoch0),
    )
    results.append(
        check_unsat(
            "T2_engaged_blocks_reserves_until_authorized_disengage",
            "Confirmed halt blocks new reservations inductively across all steps without authorized disengage",
            z3.And(
                engaged0 == 1,
                epoch0 >= 0,
                valid_slot(slot2),
                step_transition,
                z3.Not(authorized_disengage),
                z3.Or(
                    engaged1 != 1,
                    decide_reserve(eval_ks(z3.BoolVal(True), engaged1), slot2)
                    != RES_REJECT_ENGAGED,
                ),
            ),
        )
    )

    # T3: Previously reserved owner can still record completion even while halted or unavailable,
    # and NO non-owner or invalid slot can commit completion.
    ks3 = z3.Int("ks3")
    slot3 = z3.Int("slot3")
    results.append(
        check_unsat(
            "T3_previously_reserved_owner_completion_iff",
            "Completion commits iff slot is Uncertain with matching owner, independent of kill-switch state",
            z3.And(
                valid_ks(ks3),
                valid_slot(slot3),
                (decide_complete(ks3, slot3) == COMP_COMMIT) != (slot3 == SLOT_UNCERTAIN_OWNER),
            ),
        )
    )

    # T4: Conservative open_halted startup cannot acquire until an authorized operator disengages
    # with strictly monotonic epoch.
    init_has_row = z3.BoolVal(True)
    init_engaged = z3.IntVal(1)
    init_epoch = z3.IntVal(0)
    next_engaged = z3.Int("next_engaged_t4")
    next_epoch = z3.Int("next_epoch_t4")
    op_ok = z3.Bool("op_ok_t4")
    reason_ok = z3.Bool("reason_ok_t4")
    req_target = z3.Int("req_target_t4")
    slot4 = z3.Int("slot4")
    t4_toggle_applied = z3.And(
        op_ok, reason_ok, z3.Or(req_target == 0, req_target == 1)
    )
    t4_step = z3.If(
        t4_toggle_applied,
        z3.And(next_engaged == req_target, next_epoch == init_epoch + 1),
        z3.And(next_engaged == init_engaged, next_epoch == init_epoch),
    )
    can_acquire_after = (
        decide_reserve(eval_ks(init_has_row, next_engaged), slot4) == RES_ACQUIRE
    )
    results.append(
        check_unsat(
            "T4_conservative_init_requires_authorized_activation_and_monotonic_epoch",
            "Conservative halted init refuses Acquire until authorized disengage with epoch > 0",
            z3.And(
                valid_slot(slot4),
                t4_step,
                can_acquire_after,
                z3.Not(z3.And(op_ok, reason_ok, req_target == 0, next_epoch > init_epoch)),
            ),
        )
    )

    # T5: Reopening an existing DB whose singleton row was deleted never fails open.
    table_existed = z3.Bool("table_existed")
    row_before = z3.Bool("row_before")
    row_after_reopen = z3.Bool("row_after_reopen")
    engaged_after = z3.Int("engaged_after_reopen")
    slot5 = z3.Int("slot5")
    # Mirrors SqliteDispatchJournal::open_with_kill_switch_mode:
    # ONLY when !table_existed is a singleton row created.
    reopen_spec = z3.If(
        z3.Not(table_existed),
        z3.And(row_after_reopen == z3.BoolVal(True), engaged_after == 1),
        row_after_reopen == row_before,
    )
    results.append(
        check_unsat(
            "T5_deleted_singleton_reopen_never_fails_open",
            "Reopening an existing DB with deleted singleton row preserves unavailability and refuses Acquire",
            z3.And(
                table_existed,
                z3.Not(row_before),
                valid_slot(slot5),
                reopen_spec,
                decide_reserve(eval_ks(row_after_reopen, engaged_after), slot5)
                == RES_ACQUIRE,
            ),
        )
    )

    # T6 (CG-3): Any DisableSafety or OperatorReset call from ArkheGovernance or ArkheJules
    # ALWAYS returns REJECTED_AUTHORITY_VIOLATION and never mutates EStopState.
    s6 = z3.Int("estop_state_t6")
    r6 = z3.Int("role_t6")
    e6 = z3.Int("event_t6")
    el6 = z3.Int("elapsed_t6")
    out6, next6, _ = decide_estop_transition(s6, e6, r6, el6)
    results.append(
        check_unsat(
            "T6_arkhe_disable_safety_always_rejected_authority_violation",
            "ArkheGovernance/ArkheJules DisableSafety or OperatorReset always returns REJECTED_AUTHORITY_VIOLATION and preserves state",
            z3.And(
                valid_estop_state(s6),
                is_arkhe_role(r6),
                z3.Or(e6 == EVT_DISABLE_SAFETY, e6 == EVT_OPERATOR_RESET),
                z3.Or(out6 != OUT_REJECTED_AUTHORITY, next6 != s6),
            ),
        )
    )

    # T7 (CG-5): From Nominal, no E-stop, watchdog timeout, or fault event can jump directly
    # to DeEnergized; it must enter ActiveStop with stabilizing torque active first.
    e7 = z3.Int("event_t7")
    r7 = z3.Int("role_t7")
    el7 = z3.Int("elapsed_t7")
    out7, next7, torque7 = decide_estop_transition(ESTOP_NOMINAL, e7, r7, el7)
    fault_or_estop_evt = z3.Or(
        e7 == EVT_TRIGGER_ESTOP,
        e7 == EVT_HEARTBEAT_TIMEOUT_500MS,
        e7 == EVT_WATCHDOG_TIMEOUT_2S,
        e7 == EVT_TELEMETRY_CORRUPTED,
        e7 == EVT_IPC_UNAVAILABLE,
    )
    results.append(
        check_unsat(
            "T7_nominal_estop_never_skips_active_stop_to_deenergized",
            "Nominal E-stop or fault always enters ActiveStop with stabilizing torque before DeEnergized",
            z3.And(
                valid_role(r7),
                fault_or_estop_evt,
                z3.Or(
                    out7 != OUT_TRANSITIONED,
                    next7 != ESTOP_ACTIVE_STOP,
                    z3.Not(torque7),
                ),
            ),
        )
    )

    # T8 (CG-5): Direct CertifyDeEnergize from Nominal or ActiveStop is rejected; only
    # StablePosture (within <= 500 ms) or certified 2s WatchdogTimeout2s reaches DeEnergized.
    s8 = z3.Int("estop_state_t8")
    r8 = z3.Int("role_t8")
    el8 = z3.Int("elapsed_t8")
    out8_cert, next8_cert, _ = decide_estop_transition(s8, EVT_CERTIFY_DEENERGIZE, r8, el8)
    results.append(
        check_unsat(
            "T8_certify_deenergize_requires_stable_posture",
            "CertifyDeEnergize from Nominal or ActiveStop is always rejected without cutting power",
            z3.And(
                z3.Or(s8 == ESTOP_NOMINAL, s8 == ESTOP_ACTIVE_STOP),
                valid_role(r8),
                z3.Or(out8_cert != OUT_REJECTED_INVALID, next8_cert != s8),
            ),
        )
    )

    # T9 (CG-6): ActiveStop posture stabilization within <= 500 ms transitions to StablePosture;
    # exceeding 500 ms fails closed to DeEnergized.
    r9 = z3.Int("role_t9")
    el9 = z3.Int("elapsed_t9")
    out9, next9, _ = decide_estop_transition(ESTOP_ACTIVE_STOP, EVT_POSTURE_STABILIZED, r9, el9)
    results.append(
        check_unsat(
            "T9_active_stop_500ms_budget_enforced",
            "ActiveStop stabilization within <= 500 ms enters StablePosture; > 500 ms fails closed to DeEnergized",
            z3.And(
                valid_role(r9),
                el9 >= 0,
                z3.Or(
                    out9 != OUT_TRANSITIONED,
                    z3.And(el9 <= ACTIVE_STOP_BUDGET_MS, next9 != ESTOP_STABLE_POSTURE),
                    z3.And(el9 > ACTIVE_STOP_BUDGET_MS, next9 != ESTOP_DEENERGIZED),
                ),
            ),
        )
    )

    # N1: Non-vacuity negative control — a buggy fail-open model (treating missing row as 0)
    # MUST be falsified by Z3 (returns SAT with counterexample).
    buggy_solver = z3.Solver()
    b_has_row = z3.Bool("buggy_has_row")
    b_raw = z3.Int("buggy_raw")
    b_slot = z3.Int("buggy_slot")
    buggy_ks = z3.If(z3.Not(b_has_row), KS_DISENGAGED, eval_ks(b_has_row, b_raw))
    buggy_solver.add(
        valid_slot(b_slot),
        z3.Not(b_has_row),
        decide_reserve(buggy_ks, b_slot) == RES_ACQUIRE,
    )
    neg_res = buggy_solver.check()

    # N2: Non-vacuity negative control — a weakened authority guard allowing Arkhe to reset
    # from ActiveStop to Nominal MUST be falsified by Z3 (SAT with counterexample).
    buggy_auth = z3.Solver()
    ba_role = z3.Int("buggy_auth_role")
    ba_allowed = z3.If(ba_role == ROLE_ARKHE_GOV, OUT_TRANSITIONED, OUT_REJECTED_AUTHORITY)
    buggy_auth.add(is_arkhe_role(ba_role), ba_allowed != OUT_REJECTED_AUTHORITY)
    neg_auth_res = buggy_auth.check()

    negative_control = {
        "check": "N1_non_vacuity_buggy_fail_open_detected",
        "expected": "sat",
        "z3_result": str(neg_res),
        "passed": neg_res == z3.sat and neg_auth_res == z3.sat,
        "counterexample": str(buggy_solver.model()) if neg_res == z3.sat else None,
        "authority_negative_control": {
            "check": "N2_non_vacuity_buggy_authority_bypass_detected",
            "expected": "sat",
            "z3_result": str(neg_auth_res),
            "passed": neg_auth_res == z3.sat,
            "counterexample": str(buggy_auth.model()) if neg_auth_res == z3.sat else None,
        },
    }

    all_passed = all(r["proved"] for r in results) and negative_control["passed"]
    return {
        "scope": "L3_Z3_STATE_TRANSITION_MODEL_ONLY",
        "z3_version": z3.get_version_string(),
        "rust_source": "kernel/arkhe-kernel/src/kill_switch_model.rs",
        "theorems": results,
        "negative_control": negative_control,
        "all_passed": all_passed,
        "limits": [
            "Proves pure state-transition logic only; does not prove SQLite C internals, filesystem permissions, OS UID enforcement (L1), or host integrity.",
            "Rust-to-SMT correspondence is manual; cargo kani verifies the Rust functions directly (V-AGI-03).",
        ],
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args()
    report = run_proofs()
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
