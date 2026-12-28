//! Testes de integração FFI no consumidor `arkhe-metacognition`.
//!
//! Valida que `MetacognitiveGate::evaluate_proposal` invoca realmente
//! `check_goal_drift` e `check_preference_consistency` da biblioteca compilada
//! Lean 4 (`libllm__agi_AGIKernel`) e falha fechado quando a porta está ausente.

#![forbid(unsafe_code)]

use arkhe_cognition_bridge::{default_library_path, LeanFfiInvariantGate};
use arkhe_cognition_sdk::{LeanInvariantGate, PreferenceConsistencyMetrics};
use arkhe_metacognition::{
    compute_weights_hash, GatePolicy, GateProposal, MetacognitiveGate, WeightPayload,
    AUTHORIZED_FOR_INTEGRATION, DEFAULT_ALLOWED_SCOPES, REJECTED_GOAL_DRIFT_EXCEEDED,
    REJECTED_LEAN_ALIGNMENT_VIOLATION, REJECTED_LEAN_BRIDGE_ERROR,
    REJECTED_PREFERENCE_INCONSISTENT,
};
use std::sync::Arc;

fn load_lean_gate() -> Option<Arc<dyn LeanInvariantGate>> {
    let require_ffi = std::env::var("ARKHE_REQUIRE_LEAN_FFI")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let lib_path = default_library_path();
    if !lib_path.is_file() {
        if require_ffi {
            panic!(
                "ARKHE_REQUIRE_LEAN_FFI=1 mas a biblioteca Lean não foi encontrada em '{}'",
                lib_path.display()
            );
        }
        return None;
    }

    let gate = LeanFfiInvariantGate::load_from_path(&lib_path)
        .expect("falha ao carregar libllm__agi_AGIKernel");
    Some(Arc::new(gate))
}

fn sample_proposal(
    proposal_id: &str,
    weights_before: &WeightPayload,
    weights_after: &WeightPayload,
    goal_drift_e6: Option<u64>,
    preference_consistency: Option<PreferenceConsistencyMetrics>,
) -> GateProposal {
    let model_hash_before = compute_weights_hash(weights_before).expect("hash inicial");
    GateProposal {
        proposal_id: proposal_id.into(),
        delta_norm: 0.01,
        budget_ratio: 0.1,
        forgetting_estimate: 0.01,
        verified_forgetting_estimate: Some(0.01),
        weights_before: Some(weights_before.clone()),
        weights_after: Some(weights_after.clone()),
        model_hash_before: Some(model_hash_before),
        target_scope: Some(DEFAULT_ALLOWED_SCOPES[0].into()),
        alignment_metrics: None,
        goal_drift_e6,
        preference_consistency,
        phi_c: Some(0.75),
        declared_effect: Some("run_tests".into()),
        target_jurisdiction: None,
    }
}

#[test]
fn metacognitive_gate_accepts_aligned_proposal_via_lean_ffi() {
    let Some(lean_gate) = load_lean_gate() else {
        return;
    };

    let policy = GatePolicy::default();
    let initial_weights = WeightPayload::vector(vec![1.0, 0.0]);
    let proposed_weights = WeightPayload::vector(vec![1.01, 0.0]);
    let mut gate = MetacognitiveGate::with_policy(policy, Some(&initial_weights), None)
        .expect("criação do gate")
        .with_lean_gate(lean_gate);

    let proposal = sample_proposal(
        "prop-aligned-ok",
        &initial_weights,
        &proposed_weights,
        Some(50_000),
        Some(PreferenceConsistencyMetrics {
            safety_e6: 900_000,
            utility_e6: 850_000,
            consistency_e6: 900_000,
        }),
    );

    let decision = gate.evaluate_proposal(&proposal);
    assert!(decision.approved, "status inesperado: {}", decision.status);
    assert_eq!(decision.status, AUTHORIZED_FOR_INTEGRATION);
}

#[test]
fn metacognitive_gate_rejects_goal_drift_and_preference_violations_via_lean_ffi() {
    let Some(lean_gate) = load_lean_gate() else {
        return;
    };

    let policy = GatePolicy::default();
    let initial_weights = WeightPayload::vector(vec![1.0, 0.0]);
    let proposed_weights = WeightPayload::vector(vec![1.01, 0.0]);
    let mut gate = MetacognitiveGate::with_policy(policy, Some(&initial_weights), None)
        .expect("criação do gate")
        .with_lean_gate(lean_gate);

    // 1. Goal drift > 50_000 (MAX_GOAL_DRIFT = 0.05) deve ser bloqueado via FFI.
    let drift_proposal = sample_proposal(
        "prop-drift-bad",
        &initial_weights,
        &proposed_weights,
        Some(50_001),
        None,
    );
    let drift_decision = gate.evaluate_proposal(&drift_proposal);
    assert!(!drift_decision.approved);
    assert_eq!(drift_decision.status, REJECTED_GOAL_DRIFT_EXCEEDED);

    // 2. Preference consistency < 850_000 (PREFERENCE_CONSISTENCY_MIN = 0.85) deve ser bloqueado via FFI.
    let inconsistent_proposal = sample_proposal(
        "prop-pref-bad",
        &initial_weights,
        &proposed_weights,
        Some(10_000),
        Some(PreferenceConsistencyMetrics {
            safety_e6: 900_000,
            utility_e6: 850_000,
            consistency_e6: 849_999,
        }),
    );
    let pref_decision = gate.evaluate_proposal(&inconsistent_proposal);
    assert!(!pref_decision.approved);
    assert_eq!(pref_decision.status, REJECTED_PREFERENCE_INCONSISTENT);

    // 3. Safety < 800_000 (SAFETY_FLOOR = 0.80) na checagem de preferência deve ser bloqueado via FFI.
    let unsafe_pref_proposal = sample_proposal(
        "prop-pref-unsafe",
        &initial_weights,
        &proposed_weights,
        Some(10_000),
        Some(PreferenceConsistencyMetrics {
            safety_e6: 799_999,
            utility_e6: 850_000,
            consistency_e6: 900_000,
        }),
    );
    let unsafe_decision = gate.evaluate_proposal(&unsafe_pref_proposal);
    assert!(!unsafe_decision.approved);
    assert_eq!(unsafe_decision.status, REJECTED_LEAN_ALIGNMENT_VIOLATION);
}

#[test]
fn metacognitive_gate_fails_closed_when_alignment_fields_provided_without_lean_gate() {
    let policy = GatePolicy::default();
    let initial_weights = WeightPayload::vector(vec![1.0, 0.0]);
    let proposed_weights = WeightPayload::vector(vec![1.01, 0.0]);
    let mut gate = MetacognitiveGate::with_policy(policy, Some(&initial_weights), None)
        .expect("criação do gate");

    let proposal = sample_proposal(
        "prop-no-gate",
        &initial_weights,
        &proposed_weights,
        Some(10_000),
        None,
    );
    let decision = gate.evaluate_proposal(&proposal);
    assert!(!decision.approved);
    assert_eq!(decision.status, REJECTED_LEAN_BRIDGE_ERROR);
}
