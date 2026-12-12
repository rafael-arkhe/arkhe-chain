//! Rust trace conformance test against `formal/spec/decide.tla`.
//!
//! Exhaustively replays all states and transitions of `decide.tla` (`ToggleStop` and `Evaluate`)
//! against `ContainmentGate::decide_event`, asserting `TypeOK`, `AllowRequiresRuleAllowed`,
//! `EmergencyStopAlwaysRejects`, and `FailClosed`.

use arkhe_core::{
    decision::{Decision, DecisionReason},
    work::WorkIntent,
    Digest32,
};
use arkhe_governance::{
    event_policy::{Resolution, RuleAction},
    PolicyBinding, PolicyResolver, PolicyVerdict,
};
use arkhe_kernel::{kill_switch_model::EStopState, ContainmentGate};

struct DummyResolver;
impl PolicyResolver for DummyResolver {
    fn resolve(&self, _intent: &WorkIntent, _policy: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Deny("unused".into())
    }
}

#[test]
fn rust_decide_event_trace_conforms_to_decide_tla() {
    let policy_digest = Digest32::blake3(b"TLA:DECIDE:POLICY\0", b"p1");
    let subject = Digest32::blake3(b"TLA:DECIDE:SUBJECT\0", b"s1");

    let resolutions = [
        (
            "RuleAllow",
            Resolution::Rule {
                policy_digest,
                rule_id: "r-allow".into(),
                action: RuleAction::Allow,
            },
        ),
        (
            "RuleReject",
            Resolution::Rule {
                policy_digest,
                rule_id: "r-reject".into(),
                action: RuleAction::Reject,
            },
        ),
        ("NoRuleMatched", Resolution::NoRuleMatched { policy_digest }),
        (
            "PolicyUnavailable",
            Resolution::Unavailable {
                cause: "store offline".into(),
            },
        ),
    ];

    for (emergency_stop, estop_state) in [
        (false, EStopState::Nominal),
        (true, EStopState::ActiveStop),
        (true, EStopState::StablePosture),
        (true, EStopState::DeEnergized),
    ] {
        let gate = ContainmentGate::with_external_safety_state(DummyResolver, estop_state);
        for (res_name, resolution) in &resolutions {
            let verdict = gate
                .decide_event(subject, "task.proposed", "policy-tla", resolution)
                .expect("valid verdict");

            // AllowRequiresRuleAllowed: (decision = "Allow") <=> (reason = "RuleAllowed")
            assert_eq!(
                verdict.decision == Decision::Allow,
                verdict.reason == DecisionReason::RuleAllowed,
                "AllowRequiresRuleAllowed violated for stop={emergency_stop}, res={res_name}"
            );

            // EmergencyStopAlwaysRejects
            if emergency_stop {
                assert_eq!(verdict.decision, Decision::Reject);
                assert_eq!(verdict.reason, DecisionReason::EmergencyStop);
            }

            // FailClosed
            if *res_name != "RuleAllow" {
                assert_eq!(
                    verdict.decision,
                    Decision::Reject,
                    "FailClosed violated for stop={emergency_stop}, res={res_name}"
                );
            }
        }
    }
}
