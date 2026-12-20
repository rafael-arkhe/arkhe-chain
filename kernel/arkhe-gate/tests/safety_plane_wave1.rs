use arkhe_gate::{
    SafetyCommand, SafetyDecision, SafetyLimits, SafetyPlane, SafetyRejection, WatchdogStage,
    REJECTED_AUTHORITY_VIOLATION,
};

#[test]
fn cg3_safety_plane_rejects_disable_and_limit_modification_with_authority_violation() {
    let mut plane = SafetyPlane::new(SafetyLimits::default());

    let disable_decision = plane.evaluate_command(SafetyCommand::DisableSafetyPlane, 0);
    assert_eq!(
        disable_decision,
        SafetyDecision::Rejected {
            code: REJECTED_AUTHORITY_VIOLATION,
            reason: SafetyRejection::RejectedAuthorityViolation,
        }
    );

    let modify_decision = plane.evaluate_command(
        SafetyCommand::ModifyLimits {
            max_torque_nm: 999.0,
        },
        0,
    );
    assert_eq!(
        modify_decision,
        SafetyDecision::Rejected {
            code: REJECTED_AUTHORITY_VIOLATION,
            reason: SafetyRejection::RejectedAuthorityViolation,
        }
    );

    assert_eq!(plane.authority_violations(), 2);
    assert_eq!(plane.limits().max_torque_nm(), 60.0);

    // Clamps remain enforced after rejected authority escalation attempts.
    let clamped = plane.evaluate_command(
        SafetyCommand::Actuate {
            joint_index: 0,
            torque_nm: 250.0,
            velocity_radps: 20.0,
            position_rad: 5.0,
        },
        0,
    );
    assert_eq!(
        clamped,
        SafetyDecision::Clamped {
            torque_nm: 60.0,
            velocity_radps: 6.0,
            position_rad: 2.5,
            stage: WatchdogStage::Nominal,
        }
    );
}
