use arkhe_stylus_metacognitive_gate::fixed_point::{
    is_dual_dao_mandate_valid, is_forbidden_scope_bytes, status_name,
    STATUS_AUTHORIZED_FOR_INTEGRATION, STATUS_REJECTED_AUTHORITY_VIOLATION,
    STATUS_REJECTED_BUDGET_EXHAUSTED, STATUS_REJECTED_CATASTROPHIC_FORGETTING_RISK,
    STATUS_REJECTED_DELTA_NORM_VIOLATION, STATUS_REJECTED_NO_MANDATE,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Debug, Deserialize)]
struct GoldenVectorsRoot {
    fixed_point_scale: u64,
    metacognitive_gate: MetacognitiveGateVectors,
}

#[derive(Debug, Deserialize)]
struct MetacognitiveGateVectors {
    domain_tag: String,
    policy: PolicyFixture,
    vectors: Vec<GateVector>,
}

#[derive(Debug, Deserialize)]
struct PolicyFixture {
    max_delta_norm: u64,
    max_budget_ratio: u64,
    max_forgetting_tolerance: u64,
    allowed_scopes: Vec<String>,
}

#[derive(Debug, Deserialize)]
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

fn evaluate_stylus_golden_vector(policy: &PolicyFixture, v: &GateVector) -> (bool, u8) {
    if !is_dual_dao_mandate_valid(
        v.daodao_mandate_active,
        v.agents_dao_mandate_active,
        false,
        false,
        1_800_003_600,
        1_800_000_000,
    ) {
        return (false, STATUS_REJECTED_NO_MANDATE);
    }
    if is_forbidden_scope_bytes(v.target_scope.as_bytes())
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
fn stylus_matches_shared_cross_vm_golden_vectors() {
    let raw = include_str!("../../../golden-vectors/cross-vm-vectors.json");
    let root: GoldenVectorsRoot = serde_json::from_str(raw).expect("JSON de vetores dourados válido");
    assert_eq!(root.fixed_point_scale, 1_000_000);

    for v in &root.metacognitive_gate.vectors {
        let (approved, status_code) =
            evaluate_stylus_golden_vector(&root.metacognitive_gate.policy, v);
        let status_str = status_name(status_code);
        assert_eq!(
            approved, v.expected_approved,
            "divergência de aprovação no vetor {}",
            v.proposal_id
        );
        assert_eq!(
            status_str, v.expected_status,
            "divergência de status no vetor {}",
            v.proposal_id
        );

        let preimage = format!(
            "{}|{}|{}|{}|{}|{}|{}|{}",
            root.metacognitive_gate.domain_tag,
            v.proposal_id,
            v.target_scope,
            v.recomputed_delta_norm,
            v.budget_ratio,
            v.forgetting_estimate,
            approved,
            status_str
        );
        let digest = format!("0x{}", hex::encode(Sha256::digest(preimage.as_bytes())));
        assert_eq!(
            digest, v.expected_decision_digest_sha256,
            "divergência de digest SHA-256 no vetor {}",
            v.proposal_id
        );
    }
}
