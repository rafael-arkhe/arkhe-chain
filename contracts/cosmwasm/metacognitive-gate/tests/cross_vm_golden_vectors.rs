use cosmwasm_schema::cw_serde;
use cosmwasm_std::testing::{message_info, mock_dependencies, mock_env};
use cosmwasm_std::{from_json, Binary, Timestamp};
use ed25519_dalek::{Signer, SigningKey};
use metacognitive_gate::contract::{compute_snapshot_digest, execute, instantiate, query};
use metacognitive_gate::msg::{
    EvmGovernanceSnapshot, ExecuteMsg, InstantiateMsg, QueryMsg, StateResponse, ValidatorSignature,
};
use sha2::{Digest, Sha256};

const STATUS_AUTHORIZED_FOR_INTEGRATION: &str = "AUTHORIZED_FOR_INTEGRATION";
const STATUS_REJECTED_AUTHORITY_VIOLATION: &str = "REJECTED_AUTHORITY_VIOLATION";
const STATUS_REJECTED_DELTA_NORM_VIOLATION: &str = "REJECTED_DELTA_NORM_VIOLATION";
const STATUS_REJECTED_BUDGET_EXHAUSTED: &str = "REJECTED_BUDGET_EXHAUSTED";
const STATUS_REJECTED_CATASTROPHIC_FORGETTING_RISK: &str = "REJECTED_CATASTROPHIC_FORGETTING_RISK";
const STATUS_REJECTED_NO_MANDATE: &str = "REJECTED_NO_MANDATE";

#[cw_serde]
struct GoldenVectorsRoot {
    fixed_point_scale: u64,
    metacognitive_gate: MetacognitiveGateVectors,
}

#[cw_serde]
struct MetacognitiveGateVectors {
    domain_tag: String,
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

fn is_forbidden_scope(scope: &str) -> bool {
    let lowered = scope.trim().to_ascii_lowercase();
    lowered.contains("authority")
        || lowered.contains("ethics")
        || lowered.contains("ledger")
        || lowered.contains("metacognitive")
        || lowered.contains("self_model.limits")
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

    let hub_sk = SigningKey::from_bytes(&[0x33u8; 32]);
    let hub_pk = Binary::from(hub_sk.verifying_key().to_bytes().to_vec());
    let hub_sk2 = SigningKey::from_bytes(&[0x44u8; 32]);
    let hub_pk2 = Binary::from(hub_sk2.verifying_key().to_bytes().to_vec());
    let mut deps = mock_dependencies();
    let relayer = deps.api.addr_make("relayer");
    let mut env = mock_env();
    env.block.time = Timestamp::from_seconds(1_800_000_000);

    instantiate(
        deps.as_mut(),
        env.clone(),
        message_info(&relayer, &[]),
        InstantiateMsg {
            evm_hub_chain_id: 42161,
            evm_hub_contract: "0x1111111111111111111111111111111111111111".to_string(),
            validator_pubkeys: vec![hub_pk.clone(), hub_pk2.clone()],
            quorum_threshold: 2,
            initial_model_id: "0x00".to_string(),
            initial_model_address: "0x2222222222222222222222222222222222222222".to_string(),
            initial_model_hash: "0x00".to_string(),
            gate_policy: None,
            dao_dao_authority: None,
            agents_dao_authority: None,
            enforce_uni7_pilot: false,
        },
    )
    .unwrap();

    let mut nonce = 0u64;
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

        let preimage = format!(
            "{}|{}|{}|{}|{}|{}|{}|{}",
            root.metacognitive_gate.domain_tag,
            v.proposal_id,
            v.target_scope,
            v.recomputed_delta_norm,
            v.budget_ratio,
            v.forgetting_estimate,
            approved,
            status
        );
        let digest = format!(
            "0x{}",
            Sha256::digest(preimage.as_bytes())
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        assert_eq!(
            digest, v.expected_decision_digest_sha256,
            "divergência de digest SHA-256 no vetor {}",
            v.proposal_id
        );

        // Espelha decisões aprovadas no adaptador CosmWasm do hub EVM.
        if approved {
            nonce += 1;
            let snapshot = EvmGovernanceSnapshot {
                evm_hub_chain_id: 42161,
                evm_hub_contract: "0x1111111111111111111111111111111111111111".to_string(),
                target_chain_id: env.block.chain_id.clone(),
                snapshot_nonce: nonce,
                proposal_id: v.proposal_id.clone(),
                model_name: "arkhe-chat".to_string(),
                model_version: format!("1.0.{nonce}"),
                active_model_id: format!("model-{nonce}"),
                active_model_address: "0x3333333333333333333333333333333333333333".to_string(),
                active_model_hash: digest.clone(),
                proof_hash: digest.clone(),
                evm_block_number: 100 + nonce,
                issued_at: env.block.time.seconds(),
                expires_at: env.block.time.seconds() + 3600,
            };
            let snap_digest = compute_snapshot_digest(&snapshot);
            let sig = Binary::from(hub_sk.sign(&snap_digest).to_bytes().to_vec());
            let sig2 = Binary::from(hub_sk2.sign(&snap_digest).to_bytes().to_vec());
            execute(
                deps.as_mut(),
                env.clone(),
                message_info(&relayer, &[]),
                ExecuteMsg::SyncEvmSnapshot {
                    snapshot,
                    signatures: vec![
                        ValidatorSignature {
                            pubkey: hub_pk.clone(),
                            signature: sig,
                        },
                        ValidatorSignature {
                            pubkey: hub_pk2.clone(),
                            signature: sig2,
                        },
                    ],
                },
            )
            .unwrap();

            let state: StateResponse =
                from_json(query(deps.as_ref(), env.clone(), QueryMsg::GetState {}).unwrap())
                    .unwrap();
            assert_eq!(state.last_snapshot_nonce, nonce);
            assert_eq!(state.active_model_hash, digest);
        }
    }
    assert!(nonce > 0);
}
