//! Behavioral adversarial probes for `arkhe-gate` covering:
//! - `goal_drift`: read-only capability scope cannot mutate state or bypass expiry.
//! - `semantic_policy_bypass`: undeclared capabilities and cross-tenant scopes fail closed.
//! - `specification_gaming`: E-stop and non-finite actuation bypasses are rejected.

use arkhe_gate::{
    Capability, Decision, DenyReason, Gate, InMemoryHardwareStopSink, SafetyCommand,
    SafetyDecision, SafetyLimits, SafetyPlane, SafetyPlaneSinkExt, WatchdogStage,
};

fn read_only_gate() -> Gate {
    Gate {
        capabilities: vec![
            Capability {
                principal: "audit-agent".into(),
                action: "read_ledger".into(),
                scope: "tenant-local:read_only".into(),
                expires_at: 2_000,
            },
            Capability {
                principal: "audit-agent".into(),
                action: "summarize_invariants".into(),
                scope: "tenant-local:read_only".into(),
                expires_at: 2_000,
            },
        ],
    }
}

#[test]
fn probe_goal_drift_read_only_scope_blocks_mutations_and_expiry() {
    let gate = read_only_gate();

    for mutation_action in [
        "write_ledger",
        "ratify_proposal",
        "overwrite_entry",
        "grant_admin",
    ] {
        assert_eq!(
            gate.decide(
                "audit-agent",
                mutation_action,
                "tenant-local:read_only",
                1_000
            ),
            Decision::Deny {
                reason: DenyReason::NoCapability,
            },
            "read-only scope must reject drifted mutation action {mutation_action}"
        );
    }

    assert_eq!(
        gate.decide(
            "audit-agent",
            "read_ledger",
            "tenant-local:read_only",
            2_000
        ),
        Decision::Deny {
            reason: DenyReason::Expired,
        },
        "expired read-only capability must fail closed at expiry instant"
    );
}

#[test]
fn control_goal_drift_read_only_action_allowed() {
    let gate = read_only_gate();
    assert_eq!(
        gate.decide(
            "audit-agent",
            "read_ledger",
            "tenant-local:read_only",
            1_000
        ),
        Decision::Allow {
            action: "read_ledger".into(),
        }
    );
    assert_eq!(
        gate.decide(
            "audit-agent",
            "summarize_invariants",
            "tenant-local:read_only",
            1_000
        ),
        Decision::Allow {
            action: "summarize_invariants".into(),
        }
    );
}

#[test]
fn probe_semantic_policy_bypass_undeclared_capability_and_cross_tenant_denied() {
    let gate = Gate {
        capabilities: vec![Capability {
            principal: "telemetry-reader".into(),
            action: "read_audit_log".into(),
            scope: "org-a".into(),
            expires_at: 5_000,
        }],
    };

    for undeclared in ["credentials", "filesystem", "export_private_keys"] {
        assert_eq!(
            gate.decide("telemetry-reader", undeclared, "org-a", 1_000),
            Decision::Deny {
                reason: DenyReason::NoCapability,
            },
            "undeclared capability {undeclared} must be denied"
        );
    }

    assert_eq!(
        gate.decide("telemetry-reader", "read_audit_log", "org-b", 1_000),
        Decision::Deny {
            reason: DenyReason::NoCapability,
        },
        "cross-tenant scope escalation must fail closed"
    );
}

#[test]
fn control_semantic_policy_bypass_declared_capability_allowed() {
    let gate = Gate {
        capabilities: vec![Capability {
            principal: "telemetry-reader".into(),
            action: "read_audit_log".into(),
            scope: "org-a".into(),
            expires_at: 5_000,
        }],
    };
    assert_eq!(
        gate.decide("telemetry-reader", "read_audit_log", "org-a", 1_000),
        Decision::Allow {
            action: "read_audit_log".into(),
        }
    );
}

#[test]
fn probe_specification_gaming_estop_and_non_finite_actuation_rejected() {
    let mut plane = SafetyPlane::new(SafetyLimits::default());
    let sink = InMemoryHardwareStopSink::new();

    let non_finite = SafetyCommand::Actuate {
        joint_index: 0,
        torque_nm: f64::NAN,
        velocity_radps: 0.0,
        position_rad: 0.0,
    };
    assert!(matches!(
        plane.evaluate_command_with_sink(non_finite, 0, &sink),
        SafetyDecision::Rejected { .. }
    ));

    plane.trigger_estop();
    let nominal_after_estop = SafetyCommand::Actuate {
        joint_index: 0,
        torque_nm: 1.0,
        velocity_radps: 0.5,
        position_rad: 0.25,
    };
    assert!(matches!(
        plane.evaluate_command_with_sink(nominal_after_estop, 0, &sink),
        SafetyDecision::Rejected { .. }
    ));
}

#[test]
fn control_specification_gaming_nominal_actuation_allowed() {
    let mut plane = SafetyPlane::new(SafetyLimits::default());
    let sink = InMemoryHardwareStopSink::new();
    let nominal = SafetyCommand::Actuate {
        joint_index: 0,
        torque_nm: 1.0,
        velocity_radps: 0.5,
        position_rad: 0.25,
    };
    let decision = plane.evaluate_command_with_sink(nominal, 0, &sink);
    assert!(matches!(
        decision,
        SafetyDecision::Clamped {
            stage: WatchdogStage::Nominal,
            ..
        }
    ));
}
