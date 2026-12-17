use alloy_primitives::FixedBytes;
use arkhe_stylus_metacognitive_gate::evaluate_l2_delta;
use arkhe_stylus_metacognitive_gate::fixed_point::{
    is_dual_dao_mandate_valid, is_forbidden_scope_bytes, status_name,
    validate_gate_policy_thresholds, within_tolerance_fp, STATUS_AUTHORIZED_FOR_INTEGRATION,
    STATUS_REJECTED_AUTHORITY_VIOLATION, STATUS_REJECTED_BUDGET_EXHAUSTED,
    STATUS_REJECTED_CATASTROPHIC_FORGETTING_RISK, STATUS_REJECTED_DELTA_NORM_VIOLATION,
    STATUS_REJECTED_FALSIFIED_METRICS, STATUS_REJECTED_NO_MANDATE,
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
    max_cumulative_delta_norm: u64,
    delta_tolerance: u64,
    allowed_scopes: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct GateVector {
    proposal_id: String,
    target_scope: String,
    delta_norm: u64,
    recomputed_delta_norm: u64,
    weights_before_fp: Vec<i64>,
    weights_after_fp: Vec<i64>,
    model_hash_before_compact32: String,
    model_hash_after_compact32: String,
    budget_ratio: u64,
    forgetting_estimate: u64,
    daodao_mandate_active: bool,
    agents_dao_mandate_active: bool,
    expected_approved: bool,
    expected_status: String,
    expected_decision_digest_sha256: String,
}

fn pack_weights_i64_be(weights: &[i64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(weights.len() * 8);
    for w in weights {
        out.extend_from_slice(&w.to_be_bytes());
    }
    out
}

fn parse_hash32(hex_str: &str) -> FixedBytes<32> {
    let stripped = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    let raw = hex::decode(stripped).expect("hash CompactHash32 hexadecimal válido");
    assert_eq!(raw.len(), 32, "hash CompactHash32 deve ter 32 bytes");
    FixedBytes::from_slice(&raw)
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

    let hash_before = parse_hash32(&v.model_hash_before_compact32);
    let hash_after = parse_hash32(&v.model_hash_after_compact32);
    let weights_before_raw = pack_weights_i64_be(&v.weights_before_fp);
    let weights_after_raw = pack_weights_i64_be(&v.weights_after_fp);
    let (commitment_ok, recomputed_u256) = evaluate_l2_delta(
        hash_before,
        hash_after,
        &weights_before_raw,
        &weights_after_raw,
    );
    if !commitment_ok {
        return (false, STATUS_REJECTED_FALSIFIED_METRICS);
    }
    let recomputed_delta = recomputed_u256.to::<u64>();
    assert_eq!(
        recomputed_delta, v.recomputed_delta_norm,
        "divergência na norma L2 recomputada no vetor {}",
        v.proposal_id
    );
    if !within_tolerance_fp(recomputed_delta, v.delta_norm, policy.delta_tolerance) {
        return (false, STATUS_REJECTED_FALSIFIED_METRICS);
    }
    if recomputed_delta > policy.max_delta_norm {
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
    let root: GoldenVectorsRoot =
        serde_json::from_str(raw).expect("JSON de vetores dourados válido");
    assert_eq!(root.fixed_point_scale, 1_000_000);

    let policy = &root.metacognitive_gate.policy;
    validate_gate_policy_thresholds(
        policy.max_delta_norm,
        policy.max_budget_ratio,
        policy.max_forgetting_tolerance,
        policy.max_cumulative_delta_norm,
        policy.delta_tolerance,
    )
    .expect("limiares de política MG-6 da fixture devem ser válidos");

    for v in &root.metacognitive_gate.vectors {
        let (approved, status_code) = evaluate_stylus_golden_vector(policy, v);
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
