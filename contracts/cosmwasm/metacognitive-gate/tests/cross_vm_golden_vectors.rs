use cosmwasm_schema::cw_serde;
use cosmwasm_std::from_json;
use metacognitive_gate::contract::{
    compute_cross_vm_decision_digest, is_forbidden_scope, STATUS_AUTHORIZED_FOR_INTEGRATION,
    STATUS_REJECTED_AUTHORITY_VIOLATION, STATUS_REJECTED_BUDGET_EXHAUSTED,
    STATUS_REJECTED_CATASTROPHIC_FORGETTING_RISK, STATUS_REJECTED_DELTA_NORM_VIOLATION,
    STATUS_REJECTED_NO_MANDATE,
};

#[cw_serde]
struct GoldenVectorsRoot {
    fixed_point_scale: u64,
    metacognitive_gate: MetacognitiveGateVectors,
}

#[cw_serde]
struct MetacognitiveGateVectors {
    policy: PolicyFixture,
    vectors: Vec<GateVector>,
}

#[cw_serde]
struct PolicyFixture {
    max_delta_norm: u64,
    max_budget_ratio: u64,
    max_forgetting_tolerance: u64,
    allowed_scopes: Vec<String>,
}

#[cw_serde]
struct GateVector {
    proposal_id: String,
    target_scope: String,
    recomputed_delta_norm: u64,
    budget_ratio: u64,
    forgetting_estimate: u64,
    daodao_mandate_active: bool,
    agents_dao_mandate_active: bool,
    expected_approved: bool,
    expected_status: String,
    expected_decision_digest_sha256: String,
}

fn evaluate_cosmwasm_golden_vector(policy: &PolicyFixture, v: &GateVector) -> (bool, &'static str) {
    if !(v.daodao_mandate_active && v.agents_dao_mandate_active) {
        return (false, STATUS_REJECTED_NO_MANDATE);
    }
    if is_forbidden_scope(&v.target_scope)
        || !policy.allowed_scopes.iter().any(|s| s == &v.target_scope)
    {
        return (false, STATUS_REJECTED_AUTHORITY_VIOLATION);
    }
    if v.recomputed_delta_norm > policy.max_delta_norm {
        return (false, STATUS_REJECTED_DELTA_NORM_VIOLATION);
    }
    if v.budget_ratio > policy.max_budget_ratio {
        return (false, STATUS_REJECTED_BUDGET_EXHAUSTED);
    }
    if v.forgetting_estimate > policy.max_forgetting_tolerance {
        return (false, STATUS_REJECTED_CATASTROPHIC_FORGETTING_RISK);
    }
    (true, STATUS_AUTHORIZED_FOR_INTEGRATION)
}

#[test]
fn cosmwasm_metacognitive_gate_matches_shared_golden_vectors() {
    let raw = include_str!("../../../golden-vectors/cross-vm-vectors.json");
    let root: GoldenVectorsRoot =
        from_json(raw.as_bytes()).expect("JSON de vetores dourados válido");
    assert_eq!(root.fixed_point_scale, 1_000_000);

    for v in &root.metacognitive_gate.vectors {
        let (approved, status) =
            evaluate_cosmwasm_golden_vector(&root.metacognitive_gate.policy, v);
        assert_eq!(
            approved, v.expected_approved,
            "divergência de aprovação no vetor {}",
            v.proposal_id
        );
        assert_eq!(
            status, v.expected_status,
            "divergência de status no vetor {}",
            v.proposal_id
        );

        let digest = compute_cross_vm_decision_digest(
            &v.proposal_id,
            &v.target_scope,
            v.recomputed_delta_norm,
            v.budget_ratio,
            v.forgetting_estimate,
            approved,
            status,
        );
        assert_eq!(
            digest, v.expected_decision_digest_sha256,
            "divergência de digest SHA-256 no vetor {}",
            v.proposal_id
        );
    }
}
