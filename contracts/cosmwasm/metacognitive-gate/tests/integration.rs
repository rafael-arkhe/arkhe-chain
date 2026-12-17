//! Testes unitários e de integração do adaptador espelho CosmWasm `metacognitive-gate`.
//! Valida snapshots autenticados por quórum M-de-N de validadores do hub EVM e rejeita
//! payloads fora de domínio, forjados, duplicados, sem quórum, reaplicados ou expirados.

use cosmwasm_std::testing::{message_info, mock_dependencies, mock_env};
use cosmwasm_std::{from_json, Addr, Binary, Coin, Timestamp};
use ed25519_dalek::{Signer, SigningKey};

use metacognitive_gate::contract::{compute_snapshot_digest, execute, instantiate, query};
use metacognitive_gate::error::ContractError;
use metacognitive_gate::msg::{
    ConfigResponse, EvmGovernanceSnapshot, ExecuteMsg, InstantiateMsg, LedgerEntryResponse,
    QueryMsg, StateResponse, ValidatorSignature,
};

const EVM_HUB_CHAIN_ID: u64 = 42161;
const EVM_HUB_CONTRACT: &str = "0x1111111111111111111111111111111111111111";
const INITIAL_MODEL_ADDR: &str = "0x2222222222222222222222222222222222222222";
const NEXT_MODEL_ADDR: &str = "0x3333333333333333333333333333333333333333";

fn validator_keys() -> [SigningKey; 3] {
    [
        SigningKey::from_bytes(&[0x11u8; 32]),
        SigningKey::from_bytes(&[0x22u8; 32]),
        SigningKey::from_bytes(&[0x33u8; 32]),
    ]
}

fn pubkeys_from(keys: &[SigningKey]) -> Vec<Binary> {
    keys.iter()
        .map(|k| Binary::from(k.verifying_key().to_bytes().to_vec()))
        .collect()
}

fn sign_by(key: &SigningKey, snapshot: &EvmGovernanceSnapshot) -> ValidatorSignature {
    let digest = compute_snapshot_digest(snapshot);
    ValidatorSignature {
        pubkey: Binary::from(key.verifying_key().to_bytes().to_vec()),
        signature: Binary::from(key.sign(&digest).to_bytes().to_vec()),
    }
}

fn sign_quorum(keys: &[SigningKey], snapshot: &EvmGovernanceSnapshot) -> Vec<ValidatorSignature> {
    keys.iter().map(|k| sign_by(k, snapshot)).collect()
}

fn base_snapshot(chain_id: &str, nonce: u64, now: u64) -> EvmGovernanceSnapshot {
    EvmGovernanceSnapshot {
        evm_hub_chain_id: EVM_HUB_CHAIN_ID,
        evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
        target_chain_id: chain_id.to_string(),
        snapshot_nonce: nonce,
        proposal_id: format!("prop-{nonce}"),
        model_name: "arkhe-core".to_string(),
        model_version: format!("2.{nonce}.0"),
        active_model_id: format!("arkhe-core@2.{nonce}.0"),
        active_model_address: NEXT_MODEL_ADDR.to_string(),
        active_model_hash: format!("0x{:064x}", nonce + 100),
        proof_hash: format!("0x{:064x}", nonce + 200),
        evm_block_number: 1_000_000 + nonce,
        issued_at: now,
        expires_at: now + 3600,
    }
}

#[test]
fn valid_signed_evm_snapshot_updates_mirror_state_and_ledger() {
    let mut deps = mock_dependencies();
    let mut env = mock_env();
    env.block.chain_id = "cosmos-mirror-1".to_string();
    env.block.time = Timestamp::from_seconds(1_800_000_000);

    let keys = validator_keys();
    let info = message_info(&Addr::unchecked("relayer"), &[]);

    instantiate(
        deps.as_mut(),
        env.clone(),
        info.clone(),
        InstantiateMsg {
            evm_hub_chain_id: EVM_HUB_CHAIN_ID,
            evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
            validator_pubkeys: pubkeys_from(&keys),
            quorum_threshold: 2,
            initial_model_id: "arkhe-core@1.0.0".to_string(),
            initial_model_address: INITIAL_MODEL_ADDR.to_string(),
            initial_model_hash:
                "0x0000000000000000000000000000000000000000000000000000000000000001".to_string(),
            gate_policy: None,
            dao_dao_authority: None,
            agents_dao_authority: None,
            enforce_uni7_pilot: false,
        },
    )
    .expect("instanciação 2-de-3 deve suceder");

    let cfg: ConfigResponse =
        from_json(query(deps.as_ref(), env.clone(), QueryMsg::GetConfig {}).unwrap()).unwrap();
    assert_eq!(cfg.quorum_threshold, 2);
    assert_eq!(cfg.validator_pubkeys.len(), 3);

    let snap = base_snapshot(&env.block.chain_id, 1, env.block.time.seconds());
    let sigs = sign_quorum(&keys[0..2], &snap);

    execute(
        deps.as_mut(),
        env.clone(),
        info,
        ExecuteMsg::SyncEvmSnapshot {
            snapshot: snap.clone(),
            signatures: sigs,
        },
    )
    .expect("snapshot válido com quórum 2-de-3 deve ser aceito");

    let state: StateResponse =
        from_json(query(deps.as_ref(), env.clone(), QueryMsg::GetState {}).unwrap()).unwrap();
    assert_eq!(state.active_model_id, "arkhe-core@2.1.0");
    assert_eq!(state.active_model_address, NEXT_MODEL_ADDR);
    assert_eq!(state.last_snapshot_nonce, 1);
    assert_eq!(state.ledger_length, 1);

    let entry: LedgerEntryResponse =
        from_json(query(deps.as_ref(), env, QueryMsg::GetLedgerEntry { sequence: 0 }).unwrap())
            .unwrap();
    let entry = entry.entry.expect("entrada 0 deve existir no ledger");
    assert_eq!(entry.proposal_id, "prop-1");
    assert_eq!(entry.snapshot_nonce, 1);
}

#[test]
fn rejects_invalid_quorum_configuration_on_instantiate() {
    let mut deps = mock_dependencies();
    let env = mock_env();
    let info = message_info(&Addr::unchecked("relayer"), &[]);
    let keys = validator_keys();

    // Quórum 1-de-1 (chave única) é rejeitado.
    let err = instantiate(
        deps.as_mut(),
        env.clone(),
        info.clone(),
        InstantiateMsg {
            evm_hub_chain_id: EVM_HUB_CHAIN_ID,
            evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
            validator_pubkeys: pubkeys_from(&keys[0..1]),
            quorum_threshold: 1,
            initial_model_id: "arkhe-core@1.0.0".to_string(),
            initial_model_address: INITIAL_MODEL_ADDR.to_string(),
            initial_model_hash: "0x01".to_string(),
            gate_policy: None,
            dao_dao_authority: None,
            agents_dao_authority: None,
            enforce_uni7_pilot: false,
        },
    )
    .unwrap_err();
    assert!(matches!(err, ContractError::InvalidQuorumConfig { .. }));

    // Chaves duplicadas no conjunto de validadores são rejeitadas.
    let err = instantiate(
        deps.as_mut(),
        env,
        info,
        InstantiateMsg {
            evm_hub_chain_id: EVM_HUB_CHAIN_ID,
            evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
            validator_pubkeys: vec![
                Binary::from(keys[0].verifying_key().to_bytes().to_vec()),
                Binary::from(keys[0].verifying_key().to_bytes().to_vec()),
            ],
            quorum_threshold: 2,
            initial_model_id: "arkhe-core@1.0.0".to_string(),
            initial_model_address: INITIAL_MODEL_ADDR.to_string(),
            initial_model_hash: "0x01".to_string(),
            gate_policy: None,
            dao_dao_authority: None,
            agents_dao_authority: None,
            enforce_uni7_pilot: false,
        },
    )
    .unwrap_err();
    assert!(matches!(err, ContractError::InvalidQuorumConfig { .. }));
}

#[test]
fn rejects_out_of_domain_forged_replayed_and_expired_snapshots() {
    let mut deps = mock_dependencies();
    let mut env = mock_env();
    env.block.chain_id = "cosmos-mirror-1".to_string();
    env.block.time = Timestamp::from_seconds(1_800_000_000);

    let keys = validator_keys();
    let rogue_key = SigningKey::from_bytes(&[0x99u8; 32]);
    let info = message_info(&Addr::unchecked("relayer"), &[]);

    instantiate(
        deps.as_mut(),
        env.clone(),
        info.clone(),
        InstantiateMsg {
            evm_hub_chain_id: EVM_HUB_CHAIN_ID,
            evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
            validator_pubkeys: pubkeys_from(&keys),
            quorum_threshold: 2,
            initial_model_id: "arkhe-core@1.0.0".to_string(),
            initial_model_address: INITIAL_MODEL_ADDR.to_string(),
            initial_model_hash: "0x01".to_string(),
            gate_policy: None,
            dao_dao_authority: None,
            agents_dao_authority: None,
            enforce_uni7_pilot: false,
        },
    )
    .unwrap();

    // 1. Rejeita chainId EVM fora de domínio.
    let mut wrong_evm_chain = base_snapshot(&env.block.chain_id, 1, env.block.time.seconds());
    wrong_evm_chain.evm_hub_chain_id = 1;
    let err = execute(
        deps.as_mut(),
        env.clone(),
        info.clone(),
        ExecuteMsg::SyncEvmSnapshot {
            signatures: sign_quorum(&keys[0..2], &wrong_evm_chain),
            snapshot: wrong_evm_chain,
        },
    )
    .unwrap_err();
    assert!(matches!(err, ContractError::OutOfDomainSnapshot { .. }));

    // 2. Rejeita endereço de hub EVM fora de domínio.
    let mut wrong_hub_addr = base_snapshot(&env.block.chain_id, 1, env.block.time.seconds());
    wrong_hub_addr.evm_hub_contract = "0x9999999999999999999999999999999999999999".to_string();
    let err = execute(
        deps.as_mut(),
        env.clone(),
        info.clone(),
        ExecuteMsg::SyncEvmSnapshot {
            signatures: sign_quorum(&keys[0..2], &wrong_hub_addr),
            snapshot: wrong_hub_addr,
        },
    )
    .unwrap_err();
    assert!(matches!(err, ContractError::OutOfDomainSnapshot { .. }));

    // 3. Rejeita target_chain_id fora de domínio.
    let wrong_target = base_snapshot("outra-cadeia-99", 1, env.block.time.seconds());
    let err = execute(
        deps.as_mut(),
        env.clone(),
        info.clone(),
        ExecuteMsg::SyncEvmSnapshot {
            signatures: sign_quorum(&keys[0..2], &wrong_target),
            snapshot: wrong_target,
        },
    )
    .unwrap_err();
    assert!(matches!(err, ContractError::OutOfDomainSnapshot { .. }));

    // 4. Rejeita signatário não autorizado no conjunto de validadores.
    let unauthorized = base_snapshot(&env.block.chain_id, 1, env.block.time.seconds());
    let err = execute(
        deps.as_mut(),
        env.clone(),
        info.clone(),
        ExecuteMsg::SyncEvmSnapshot {
            signatures: vec![
                sign_by(&keys[0], &unauthorized),
                sign_by(&rogue_key, &unauthorized),
            ],
            snapshot: unauthorized,
        },
    )
    .unwrap_err();
    assert_eq!(err, ContractError::UnauthorizedSigner {});

    // 5. Rejeita assinatura forjada para pubkey autorizada.
    let forged = base_snapshot(&env.block.chain_id, 1, env.block.time.seconds());
    let mut bad_sig = sign_by(&keys[1], &forged);
    bad_sig.signature = Binary::from(vec![0xAAu8; 64]);
    let err = execute(
        deps.as_mut(),
        env.clone(),
        info.clone(),
        ExecuteMsg::SyncEvmSnapshot {
            signatures: vec![sign_by(&keys[0], &forged), bad_sig],
            snapshot: forged,
        },
    )
    .unwrap_err();
    assert_eq!(err, ContractError::InvalidSignature {});

    // 6. Rejeita quórum insuficiente (1 assinatura quando o limiar exige 2).
    let low_quorum = base_snapshot(&env.block.chain_id, 1, env.block.time.seconds());
    let err = execute(
        deps.as_mut(),
        env.clone(),
        info.clone(),
        ExecuteMsg::SyncEvmSnapshot {
            signatures: vec![sign_by(&keys[0], &low_quorum)],
            snapshot: low_quorum,
        },
    )
    .unwrap_err();
    assert_eq!(
        err,
        ContractError::InsufficientQuorum {
            required: 2,
            provided: 1,
        }
    );

    // 7. Rejeita duplicação do mesmo validador tentando atingir quórum.
    let dup_signer = base_snapshot(&env.block.chain_id, 1, env.block.time.seconds());
    let sig0 = sign_by(&keys[0], &dup_signer);
    let err = execute(
        deps.as_mut(),
        env.clone(),
        info.clone(),
        ExecuteMsg::SyncEvmSnapshot {
            signatures: vec![sig0.clone(), sig0],
            snapshot: dup_signer,
        },
    )
    .unwrap_err();
    assert_eq!(err, ContractError::DuplicateSigner {});

    // 8. Rejeita snapshot expirado.
    let mut expired = base_snapshot(&env.block.chain_id, 1, env.block.time.seconds());
    expired.expires_at = env.block.time.seconds();
    let err = execute(
        deps.as_mut(),
        env.clone(),
        info.clone(),
        ExecuteMsg::SyncEvmSnapshot {
            signatures: sign_quorum(&keys[0..2], &expired),
            snapshot: expired,
        },
    )
    .unwrap_err();
    assert!(matches!(err, ContractError::ExpiredSnapshot { .. }));

    // 9. Aceita nonce 1 com quórum 2-de-3 e rejeita replay do mesmo nonce 1.
    let valid = base_snapshot(&env.block.chain_id, 1, env.block.time.seconds());
    let sigs = sign_quorum(&keys[0..2], &valid);
    execute(
        deps.as_mut(),
        env.clone(),
        info.clone(),
        ExecuteMsg::SyncEvmSnapshot {
            snapshot: valid.clone(),
            signatures: sigs.clone(),
        },
    )
    .unwrap();

    let err = execute(
        deps.as_mut(),
        env.clone(),
        info,
        ExecuteMsg::SyncEvmSnapshot {
            snapshot: valid,
            signatures: sigs,
        },
    )
    .unwrap_err();
    assert_eq!(
        err,
        ContractError::StaleSnapshotNonce {
            last: 1,
            received: 1
        }
    );

    // 10. Rejeita envio inesperado de fundos.
    let funded_info = message_info(&Addr::unchecked("relayer"), &[Coin::new(10u128, "ujuno")]);
    let snap2 = base_snapshot(&env.block.chain_id, 2, env.block.time.seconds());
    let err = execute(
        deps.as_mut(),
        env,
        funded_info,
        ExecuteMsg::SyncEvmSnapshot {
            signatures: sign_quorum(&keys[1..3], &snap2),
            snapshot: snap2,
        },
    )
    .unwrap_err();
    assert_eq!(err, ContractError::UnexpectedFunds {});
}

fn weights_hash_hex(weights: &[i64]) -> String {
    let digest = metacognitive_gate::contract::compute_weights_hash_fp(weights)
        .expect("vetor de pesos não vazio deve produzir digest");
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[test]
fn gate_mg1_to_mg7_dual_dao_zero_delta_replay_and_uni7_pilot() {
    use arkhe_gate_fp_core::compute_weights_hash_fp;
    use metacognitive_gate::contract::{
        AUTHORIZED_FOR_INTEGRATION, REJECTED_APPROVAL_REPLAY, REJECTED_AUTHORITY_VIOLATION,
        REJECTED_BUDGET_EXHAUSTED, REJECTED_CATASTROPHIC_FORGETTING_RISK,
        REJECTED_CUMULATIVE_BUDGET_EXCEEDED, REJECTED_DELTA_NORM_VIOLATION,
        REJECTED_FALSIFIED_METRICS, REJECTED_NO_MANDATE, REJECTED_STALE_PREDECESSOR,
    };
    use metacognitive_gate::msg::{
        GateDecisionMsg, GateLedgerEntryResponse, GatePolicyMsg, GateProposalMsg,
        GateStateResponse, FIXED_POINT_SCALE,
    };

    let hash_hex = |weights: &[i64]| -> String {
        let digest = compute_weights_hash_fp(weights).expect("vetor de pesos não vazio");
        let mut out = String::with_capacity(66);
        out.push_str("0x");
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    };

    let h0 = hash_hex(&[0]);
    let h_one = hash_hex(&[1_000_000]);
    let h_over = hash_hex(&[5_000_001]);
    let h_stale = hash_hex(&[1]);
    let h1 = hash_hex(&[4_000_000]);
    let h_budget = hash_hex(&[8_500_000]);
    let h2 = hash_hex(&[8_000_000]);
    let h3 = hash_hex(&[11_000_000]);

    let mut deps = mock_dependencies();
    let mut env = mock_env();
    env.block.chain_id = "uni-7".to_string();
    env.block.time = Timestamp::from_seconds(1_800_000_000);

    let keys = validator_keys();
    let daodao = deps.api.addr_make("daodao");
    let agents_dao = deps.api.addr_make("agentsdao");
    let relayer = deps.api.addr_make("relayer");

    // Rejeita instanciação com limiares inválidos MG-6 (max_delta_norm == 0, max_cumulative < max_delta, max_budget == 0 ou > 1e6, delta_tolerance > max_delta).
    for invalid_policy in [
        GatePolicyMsg {
            max_delta_norm: 0,
            max_budget_ratio: 800_000,
            max_forgetting_tolerance: 150_000,
            max_cumulative_delta_norm: 10 * FIXED_POINT_SCALE,
            delta_tolerance: 0,
            allowed_scopes: vec!["lifelong_projector.encoder".to_string()],
        },
        GatePolicyMsg {
            max_delta_norm: 5 * FIXED_POINT_SCALE,
            max_budget_ratio: 800_000,
            max_forgetting_tolerance: 150_000,
            max_cumulative_delta_norm: 4 * FIXED_POINT_SCALE,
            delta_tolerance: 1,
            allowed_scopes: vec!["lifelong_projector.encoder".to_string()],
        },
        GatePolicyMsg {
            max_delta_norm: 5 * FIXED_POINT_SCALE,
            max_budget_ratio: 0,
            max_forgetting_tolerance: 150_000,
            max_cumulative_delta_norm: 10 * FIXED_POINT_SCALE,
            delta_tolerance: 1,
            allowed_scopes: vec!["lifelong_projector.encoder".to_string()],
        },
        GatePolicyMsg {
            max_delta_norm: 5 * FIXED_POINT_SCALE,
            max_budget_ratio: FIXED_POINT_SCALE + 1,
            max_forgetting_tolerance: 150_000,
            max_cumulative_delta_norm: 10 * FIXED_POINT_SCALE,
            delta_tolerance: 1,
            allowed_scopes: vec!["lifelong_projector.encoder".to_string()],
        },
        GatePolicyMsg {
            max_delta_norm: 5 * FIXED_POINT_SCALE,
            max_budget_ratio: 800_000,
            max_forgetting_tolerance: FIXED_POINT_SCALE + 1,
            max_cumulative_delta_norm: 10 * FIXED_POINT_SCALE,
            delta_tolerance: 1,
            allowed_scopes: vec!["lifelong_projector.encoder".to_string()],
        },
        GatePolicyMsg {
            max_delta_norm: 5 * FIXED_POINT_SCALE,
            max_budget_ratio: 800_000,
            max_forgetting_tolerance: 150_000,
            max_cumulative_delta_norm: 10 * FIXED_POINT_SCALE,
            delta_tolerance: 5 * FIXED_POINT_SCALE + 1,
            allowed_scopes: vec!["lifelong_projector.encoder".to_string()],
        },
    ] {
        let err = instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            InstantiateMsg {
                evm_hub_chain_id: EVM_HUB_CHAIN_ID,
                evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
                validator_pubkeys: pubkeys_from(&keys),
                quorum_threshold: 2,
                initial_model_id: "arkhe-core@1.0.0".to_string(),
                initial_model_address: INITIAL_MODEL_ADDR.to_string(),
                initial_model_hash: h0.clone(),
                gate_policy: Some(invalid_policy),
                dao_dao_authority: Some(daodao.to_string()),
                agents_dao_authority: Some(agents_dao.to_string()),
                enforce_uni7_pilot: true,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::InvalidPolicy { .. }));
    }

    // Rejeita instanciação com escopo proibido (MG-6) ou autoridades DAO idênticas.
    let bad_policy = GatePolicyMsg {
        max_delta_norm: 5 * FIXED_POINT_SCALE,
        max_budget_ratio: 800_000,
        max_forgetting_tolerance: 150_000,
        max_cumulative_delta_norm: 10 * FIXED_POINT_SCALE,
        delta_tolerance: 1,
        allowed_scopes: vec!["metacognitive.gate".to_string()],
    };
    let err = instantiate(
        deps.as_mut(),
        env.clone(),
        message_info(&relayer, &[]),
        InstantiateMsg {
            evm_hub_chain_id: EVM_HUB_CHAIN_ID,
            evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
            validator_pubkeys: pubkeys_from(&keys),
            quorum_threshold: 2,
            initial_model_id: "arkhe-core@1.0.0".to_string(),
            initial_model_address: INITIAL_MODEL_ADDR.to_string(),
            initial_model_hash: h0.clone(),
            gate_policy: Some(bad_policy),
            dao_dao_authority: Some(daodao.to_string()),
            agents_dao_authority: Some(agents_dao.to_string()),
            enforce_uni7_pilot: true,
        },
    )
    .unwrap_err();
    assert!(matches!(err, ContractError::ForbiddenScope { .. }));

    // Rejeita instanciação com limiares de política MG-6 inválidos.
    let invalid_policies = [
        GatePolicyMsg {
            max_delta_norm: 0,
            max_budget_ratio: 800_000,
            max_forgetting_tolerance: 150_000,
            max_cumulative_delta_norm: 10 * FIXED_POINT_SCALE,
            delta_tolerance: 1,
            allowed_scopes: vec!["lifelong_projector.encoder".to_string()],
        },
        GatePolicyMsg {
            max_delta_norm: 5 * FIXED_POINT_SCALE,
            max_budget_ratio: 800_000,
            max_forgetting_tolerance: 150_000,
            max_cumulative_delta_norm: 4 * FIXED_POINT_SCALE,
            delta_tolerance: 1,
            allowed_scopes: vec!["lifelong_projector.encoder".to_string()],
        },
        GatePolicyMsg {
            max_delta_norm: 5 * FIXED_POINT_SCALE,
            max_budget_ratio: FIXED_POINT_SCALE + 1,
            max_forgetting_tolerance: 150_000,
            max_cumulative_delta_norm: 10 * FIXED_POINT_SCALE,
            delta_tolerance: 1,
            allowed_scopes: vec!["lifelong_projector.encoder".to_string()],
        },
        GatePolicyMsg {
            max_delta_norm: 5 * FIXED_POINT_SCALE,
            max_budget_ratio: 800_000,
            max_forgetting_tolerance: FIXED_POINT_SCALE + 1,
            max_cumulative_delta_norm: 10 * FIXED_POINT_SCALE,
            delta_tolerance: 1,
            allowed_scopes: vec!["lifelong_projector.encoder".to_string()],
        },
    ];
    for invalid_policy in invalid_policies {
        let err = instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            InstantiateMsg {
                evm_hub_chain_id: EVM_HUB_CHAIN_ID,
                evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
                validator_pubkeys: pubkeys_from(&keys),
                quorum_threshold: 2,
                initial_model_id: "arkhe-core@1.0.0".to_string(),
                initial_model_address: INITIAL_MODEL_ADDR.to_string(),
                initial_model_hash: h0.clone(),
                gate_policy: Some(invalid_policy),
                dao_dao_authority: Some(daodao.to_string()),
                agents_dao_authority: Some(agents_dao.to_string()),
                enforce_uni7_pilot: true,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::InvalidPolicy { .. }));
    }

    let valid_policy = GatePolicyMsg {
        max_delta_norm: 5 * FIXED_POINT_SCALE,
        max_budget_ratio: 800_000,
        max_forgetting_tolerance: 150_000,
        max_cumulative_delta_norm: 10 * FIXED_POINT_SCALE,
        delta_tolerance: 1,
        allowed_scopes: vec!["lifelong_projector.encoder".to_string()],
    };
    instantiate(
        deps.as_mut(),
        env.clone(),
        message_info(&relayer, &[]),
        InstantiateMsg {
            evm_hub_chain_id: EVM_HUB_CHAIN_ID,
            evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
            validator_pubkeys: pubkeys_from(&keys),
            quorum_threshold: 2,
            initial_model_id: "arkhe-core@1.0.0".to_string(),
            initial_model_address: INITIAL_MODEL_ADDR.to_string(),
            initial_model_hash: h0.clone(),
            gate_policy: Some(valid_policy),
            dao_dao_authority: Some(daodao.to_string()),
            agents_dao_authority: Some(agents_dao.to_string()),
            enforce_uni7_pilot: true,
        },
    )
    .unwrap();

    let make_prop = |id: &str,
                     model_id: &str,
                     hb: &str,
                     ha: &str,
                     wb: Vec<i64>,
                     wa: Vec<i64>,
                     delta: u64,
                     budget: u64,
                     forget: u64| GateProposalMsg {
        proposal_id: id.to_string(),
        new_model_id: model_id.to_string(),
        new_model_address: NEXT_MODEL_ADDR.to_string(),
        model_hash_before: hb.to_string(),
        model_hash_after: ha.to_string(),
        delta_norm: delta,
        budget_ratio: budget,
        forgetting_estimate: forget,
        target_scope: "lifelong_projector.encoder".to_string(),
        weights_before_fp: wb,
        weights_after_fp: wa,
    };

    // Piloto estrito uni-7 rejeita outra chain_id.
    let mut wrong_chain_env = env.clone();
    wrong_chain_env.block.chain_id = "juno-1".to_string();
    let err = execute(
        deps.as_mut(),
        wrong_chain_env,
        message_info(&relayer, &[]),
        ExecuteMsg::EvaluateAndPromote {
            proposal: make_prop(
                "p-wrong-chain",
                "m1",
                &h0,
                &h_one,
                vec![0],
                vec![1_000_000],
                1_000_000,
                100_000,
                10_000,
            ),
        },
    )
    .unwrap_err();
    assert!(matches!(err, ContractError::WrongPilotChain { .. }));

    // MG-1: delta falsificado (vetores dão 2.0, declara 1.0, hashes coerentes com os vetores).
    let h0_2d = hash_hex(&[0, 0]);
    let h2_2d = hash_hex(&[2_000_000, 0]);
    let res = execute(
        deps.as_mut(),
        env.clone(),
        message_info(&relayer, &[]),
        ExecuteMsg::EvaluateAndPromote {
            proposal: make_prop(
                "p-mg1",
                "m1",
                &h0_2d,
                &h2_2d,
                vec![0, 0],
                vec![2_000_000, 0],
                1_000_000,
                100_000,
                10_000,
            ),
        },
    )
    .unwrap();
    let dec: GateDecisionMsg = from_json(res.data.unwrap()).unwrap();
    assert!(!dec.approved);
    assert_eq!(dec.status, REJECTED_FALSIFIED_METRICS);
    assert_eq!(dec.recomputed_delta_norm, Some(2_000_000));
    assert_eq!(dec.proof_hash.len(), 64);

    // MG-1/MG-4: pesos sintéticos divergentes do model_hash_after -> REJECTED_FALSIFIED_METRICS (fail-closed).
    let res_synth = execute(
        deps.as_mut(),
        env.clone(),
        message_info(&relayer, &[]),
        ExecuteMsg::EvaluateAndPromote {
            proposal: make_prop(
                "p-mg1-synthetic-weights",
                "m1",
                &h0,
                &h1,
                vec![0],
                vec![1_000_000],
                1_000_000,
                100_000,
                10_000,
            ),
        },
    )
    .unwrap();
    let dec_synth: GateDecisionMsg = from_json(res_synth.data.unwrap()).unwrap();
    assert!(!dec_synth.approved);
    assert_eq!(dec_synth.status, REJECTED_FALSIFIED_METRICS);
    assert_eq!(dec_synth.recomputed_delta_norm, None);

    // MG-6: escopo proibido.
    let mut p_scope = make_prop(
        "p-mg6",
        "m1",
        &h0,
        &h_one,
        vec![0],
        vec![1_000_000],
        1_000_000,
        100_000,
        10_000,
    );
    p_scope.target_scope = "gate.policy".to_string();
    let res = execute(
        deps.as_mut(),
        env.clone(),
        message_info(&relayer, &[]),
        ExecuteMsg::EvaluateAndPromote { proposal: p_scope },
    )
    .unwrap();
    let dec: GateDecisionMsg = from_json(res.data.unwrap()).unwrap();
    assert_eq!(dec.status, REJECTED_AUTHORITY_VIOLATION);

    // MG-4: predecessor obsoleto (compromisso dos pesos é válido, mas model_hash_before != active_model_hash).
    let res = execute(
        deps.as_mut(),
        env.clone(),
        message_info(&relayer, &[]),
        ExecuteMsg::EvaluateAndPromote {
            proposal: make_prop(
                "p-mg4",
                "m1",
                &h_stale,
                &h_one,
                vec![1],
                vec![1_000_000],
                999_999,
                100_000,
                10_000,
            ),
        },
    )
    .unwrap();
    let dec: GateDecisionMsg = from_json(res.data.unwrap()).unwrap();
    assert_eq!(dec.status, REJECTED_STALE_PREDECESSOR);

    // MG-3: delta > max_delta_norm, forgetting > max_forgetting_tolerance.
    let res = execute(
        deps.as_mut(),
        env.clone(),
        message_info(&relayer, &[]),
        ExecuteMsg::EvaluateAndPromote {
            proposal: make_prop(
                "p-mg3-delta",
                "m1",
                &h0,
                &h_over,
                vec![0],
                vec![5_000_001],
                5_000_001,
                100_000,
                10_000,
            ),
        },
    )
    .unwrap();
    let dec: GateDecisionMsg = from_json(res.data.unwrap()).unwrap();
    assert_eq!(dec.status, REJECTED_DELTA_NORM_VIOLATION);

    let res = execute(
        deps.as_mut(),
        env.clone(),
        message_info(&relayer, &[]),
        ExecuteMsg::EvaluateAndPromote {
            proposal: make_prop(
                "p-mg3-forget",
                "m1",
                &h0,
                &h_one,
                vec![0],
                vec![1_000_000],
                1_000_000,
                100_000,
                150_001,
            ),
        },
    )
    .unwrap();
    let dec: GateDecisionMsg = from_json(res.data.unwrap()).unwrap();
    assert_eq!(dec.status, REJECTED_CATASTROPHIC_FORGETTING_RISK);

    // Mandato parcial (apenas DAODAO) -> REJECTED_NO_MANDATE.
    let exp = env.block.time.seconds() + 3600;
    execute(
        deps.as_mut(),
        env.clone(),
        message_info(&daodao, &[]),
        ExecuteMsg::ApproveMandateByDaoDao {
            proposal_id: "p-ok-1".to_string(),
            new_model_id: "m1".to_string(),
            model_hash_after: h1.clone(),
            expires_at: exp,
        },
    )
    .unwrap();

    let p1 = make_prop(
        "p-ok-1",
        "m1",
        &h0,
        &h1,
        vec![0],
        vec![4_000_000],
        4_000_000,
        100_000,
        10_000,
    );
    let res = execute(
        deps.as_mut(),
        env.clone(),
        message_info(&relayer, &[]),
        ExecuteMsg::EvaluateAndPromote {
            proposal: p1.clone(),
        },
    )
    .unwrap();
    let dec: GateDecisionMsg = from_json(res.data.unwrap()).unwrap();
    assert!(!dec.approved);
    assert_eq!(dec.status, REJECTED_NO_MANDATE);

    // Aprovação da Agents DAO completa o mandato dual-DAO -> AUTHORIZED_FOR_INTEGRATION + evento cross-chain.
    execute(
        deps.as_mut(),
        env.clone(),
        message_info(&agents_dao, &[]),
        ExecuteMsg::ApproveMandateByAgentsDao {
            proposal_id: "p-ok-1".to_string(),
            new_model_id: "m1".to_string(),
            model_hash_after: h1.clone(),
            expires_at: exp,
        },
    )
    .unwrap();

    let res = execute(
        deps.as_mut(),
        env.clone(),
        message_info(&relayer, &[]),
        ExecuteMsg::EvaluateAndPromote { proposal: p1 },
    )
    .unwrap();
    let dec: GateDecisionMsg = from_json(res.data.unwrap()).unwrap();
    assert!(dec.approved);
    assert_eq!(dec.status, AUTHORIZED_FOR_INTEGRATION);
    assert!(res
        .events
        .iter()
        .any(|e| e.ty == "arkhe_cross_chain_promote"));

    // budget_ratio recomputado: 4.0 + 4.5 = 8.5 / 10.0 = 0.85 > 0.80 mesmo declarando 0.1 -> REJECTED_BUDGET_EXHAUSTED.
    let res = execute(
        deps.as_mut(),
        env.clone(),
        message_info(&relayer, &[]),
        ExecuteMsg::EvaluateAndPromote {
            proposal: make_prop(
                "p-recomp-budget",
                "m2",
                &h1,
                &h_budget,
                vec![4_000_000],
                vec![8_500_000],
                4_500_000,
                100_000,
                10_000,
            ),
        },
    )
    .unwrap();
    let dec: GateDecisionMsg = from_json(res.data.unwrap()).unwrap();
    assert_eq!(dec.status, REJECTED_BUDGET_EXHAUSTED);

    // Transição de delta zero aprovada uma vez, bloqueada por replay na segunda tentativa.
    for pid in ["p-zero-1", "p-zero-2"] {
        let mid = format!("m-{pid}");
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&daodao, &[]),
            ExecuteMsg::ApproveMandateByDaoDao {
                proposal_id: pid.to_string(),
                new_model_id: mid.clone(),
                model_hash_after: h1.clone(),
                expires_at: exp,
            },
        )
        .unwrap();
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&agents_dao, &[]),
            ExecuteMsg::ApproveMandateByAgentsDao {
                proposal_id: pid.to_string(),
                new_model_id: mid,
                model_hash_after: h1.clone(),
                expires_at: exp,
            },
        )
        .unwrap();
    }
    let res_z1 = execute(
        deps.as_mut(),
        env.clone(),
        message_info(&relayer, &[]),
        ExecuteMsg::EvaluateAndPromote {
            proposal: make_prop(
                "p-zero-1",
                "m-p-zero-1",
                &h1,
                &h1,
                vec![4_000_000],
                vec![4_000_000],
                0,
                100_000,
                10_000,
            ),
        },
    )
    .unwrap();
    let dec_z1: GateDecisionMsg = from_json(res_z1.data.unwrap()).unwrap();
    assert!(dec_z1.approved);

    let res_z2 = execute(
        deps.as_mut(),
        env.clone(),
        message_info(&relayer, &[]),
        ExecuteMsg::EvaluateAndPromote {
            proposal: make_prop(
                "p-zero-2",
                "m-p-zero-2",
                &h1,
                &h1,
                vec![4_000_000],
                vec![4_000_000],
                0,
                100_000,
                10_000,
            ),
        },
    )
    .unwrap();
    let dec_z2: GateDecisionMsg = from_json(res_z2.data.unwrap()).unwrap();
    assert!(!dec_z2.approved);
    assert_eq!(dec_z2.status, REJECTED_APPROVAL_REPLAY);

    // Passo 2 (4.0 -> 8.0) aprovado, depois 8.0 + 3.0 = 11.0 > 10.0 -> REJECTED_CUMULATIVE_BUDGET_EXCEEDED.
    execute(
        deps.as_mut(),
        env.clone(),
        message_info(&daodao, &[]),
        ExecuteMsg::ApproveMandateByDaoDao {
            proposal_id: "p-ok-2".to_string(),
            new_model_id: "m2".to_string(),
            model_hash_after: h2.clone(),
            expires_at: exp,
        },
    )
    .unwrap();
    execute(
        deps.as_mut(),
        env.clone(),
        message_info(&agents_dao, &[]),
        ExecuteMsg::ApproveMandateByAgentsDao {
            proposal_id: "p-ok-2".to_string(),
            new_model_id: "m2".to_string(),
            model_hash_after: h2.clone(),
            expires_at: exp,
        },
    )
    .unwrap();
    let res_ok2 = execute(
        deps.as_mut(),
        env.clone(),
        message_info(&relayer, &[]),
        ExecuteMsg::EvaluateAndPromote {
            proposal: make_prop(
                "p-ok-2",
                "m2",
                &h1,
                &h2,
                vec![4_000_000],
                vec![8_000_000],
                4_000_000,
                100_000,
                10_000,
            ),
        },
    )
    .unwrap();
    let dec_ok2: GateDecisionMsg = from_json(res_ok2.data.unwrap()).unwrap();
    assert!(dec_ok2.approved);

    let res_cum = execute(
        deps.as_mut(),
        env.clone(),
        message_info(&relayer, &[]),
        ExecuteMsg::EvaluateAndPromote {
            proposal: make_prop(
                "p-cum-over",
                "m3",
                &h2,
                &h3,
                vec![8_000_000],
                vec![11_000_000],
                3_000_000,
                100_000,
                10_000,
            ),
        },
    )
    .unwrap();
    let dec_cum: GateDecisionMsg = from_json(res_cum.data.unwrap()).unwrap();
    assert_eq!(dec_cum.status, REJECTED_CUMULATIVE_BUDGET_EXCEEDED);

    // Consulta estado e ledger append-only.
    let gate_state: GateStateResponse =
        from_json(query(deps.as_ref(), env.clone(), QueryMsg::GetGateState {}).unwrap()).unwrap();
    assert_eq!(gate_state.active_model_hash, h2);
    assert_eq!(gate_state.cumulative_delta_norm, 8_000_000);
    assert_eq!(gate_state.bridge_nonce, 3);
    assert!(gate_state.gate_ledger_length >= 11);

    let entry0: GateLedgerEntryResponse = from_json(
        query(
            deps.as_ref(),
            env,
            QueryMsg::GetGateLedgerEntry { sequence: 0 },
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(entry0.entry.unwrap().status, REJECTED_FALSIFIED_METRICS);
}

#[test]
fn rejects_synthetic_weights_mismatched_from_model_hashes() {
    use metacognitive_gate::contract::{
        compute_weights_hash_fp, AUTHORIZED_FOR_INTEGRATION, REJECTED_FALSIFIED_METRICS,
    };
    use metacognitive_gate::msg::{
        GateDecisionMsg, GatePolicyMsg, GateProposalMsg, FIXED_POINT_SCALE,
    };

    assert_eq!(compute_weights_hash_fp(&[]), None);
    // Paridade bit a bit com `compute_weights_hash_fp_packed` de `stylus-metacognitive-gate` (CompactHash32 / SHA-512 truncado).
    assert_eq!(
        weights_hash_hex(&[0, -1_500_000, 3_000_000, 4_000_000]),
        "f70a9c1f179045c966f368586349e9345d15dde00e83461fcaba2eb6652f0f3e"
    );

    let mut deps = mock_dependencies();
    let mut env = mock_env();
    env.block.chain_id = "uni-7".to_string();
    env.block.time = Timestamp::from_seconds(1_800_000_000);

    let keys = validator_keys();
    let daodao = deps.api.addr_make("daodao");
    let agents_dao = deps.api.addr_make("agentsdao");
    let relayer = deps.api.addr_make("relayer");

    let weights_before = vec![0i64, 0i64];
    let weights_real_after_over_cap = vec![10_000_000i64, 0i64];
    let weights_synthetic_after = vec![1_000_000i64, 0i64];
    let weights_valid_after = vec![3_000_000i64, 4_000_000i64];

    let hash_before = weights_hash_hex(&weights_before);
    let hash_real_after_over_cap = weights_hash_hex(&weights_real_after_over_cap);
    let hash_valid_after = weights_hash_hex(&weights_valid_after);

    let policy = GatePolicyMsg {
        max_delta_norm: 5 * FIXED_POINT_SCALE,
        max_budget_ratio: 800_000,
        max_forgetting_tolerance: 150_000,
        max_cumulative_delta_norm: 10 * FIXED_POINT_SCALE,
        delta_tolerance: 1,
        allowed_scopes: vec!["lifelong_projector.encoder".to_string()],
    };
    instantiate(
        deps.as_mut(),
        env.clone(),
        message_info(&relayer, &[]),
        InstantiateMsg {
            evm_hub_chain_id: EVM_HUB_CHAIN_ID,
            evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
            validator_pubkeys: pubkeys_from(&keys),
            quorum_threshold: 2,
            initial_model_id: "arkhe-core@1.0.0".to_string(),
            initial_model_address: INITIAL_MODEL_ADDR.to_string(),
            initial_model_hash: hash_before.clone(),
            gate_policy: Some(policy),
            dao_dao_authority: Some(daodao.to_string()),
            agents_dao_authority: Some(agents_dao.to_string()),
            enforce_uni7_pilot: true,
        },
    )
    .unwrap();

    let exp = env.block.time.seconds() + 3600;
    for (pid, mid, ha) in [
        (
            "p-synth-after",
            "m-synth-1",
            hash_real_after_over_cap.as_str(),
        ),
        ("p-synth-before", "m-synth-2", hash_valid_after.as_str()),
        ("p-valid-0x-upper", "m-valid-1", hash_valid_after.as_str()),
    ] {
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&daodao, &[]),
            ExecuteMsg::ApproveMandateByDaoDao {
                proposal_id: pid.to_string(),
                new_model_id: mid.to_string(),
                model_hash_after: ha.to_string(),
                expires_at: exp,
            },
        )
        .unwrap();
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&agents_dao, &[]),
            ExecuteMsg::ApproveMandateByAgentsDao {
                proposal_id: pid.to_string(),
                new_model_id: mid.to_string(),
                model_hash_after: ha.to_string(),
                expires_at: exp,
            },
        )
        .unwrap();
    }

    // 1. Proponente envia vetores sintéticos de delta baixo tentando promover `hash_real_after_over_cap`.
    let res = execute(
        deps.as_mut(),
        env.clone(),
        message_info(&relayer, &[]),
        ExecuteMsg::EvaluateAndPromote {
            proposal: GateProposalMsg {
                proposal_id: "p-synth-after".to_string(),
                new_model_id: "m-synth-1".to_string(),
                new_model_address: NEXT_MODEL_ADDR.to_string(),
                model_hash_before: hash_before.clone(),
                model_hash_after: hash_real_after_over_cap,
                delta_norm: 1_000_000,
                budget_ratio: 100_000,
                forgetting_estimate: 10_000,
                target_scope: "lifelong_projector.encoder".to_string(),
                weights_before_fp: weights_before.clone(),
                weights_after_fp: weights_synthetic_after,
            },
        },
    )
    .unwrap();
    let dec: GateDecisionMsg = from_json(res.data.unwrap()).unwrap();
    assert!(!dec.approved);
    assert_eq!(dec.status, REJECTED_FALSIFIED_METRICS);

    // 2. Proponente adultera `weights_before_fp` divergindo de `model_hash_before`.
    let res = execute(
        deps.as_mut(),
        env.clone(),
        message_info(&relayer, &[]),
        ExecuteMsg::EvaluateAndPromote {
            proposal: GateProposalMsg {
                proposal_id: "p-synth-before".to_string(),
                new_model_id: "m-synth-2".to_string(),
                new_model_address: NEXT_MODEL_ADDR.to_string(),
                model_hash_before: hash_before.clone(),
                model_hash_after: hash_valid_after.clone(),
                delta_norm: 5_000_000,
                budget_ratio: 500_000,
                forgetting_estimate: 10_000,
                target_scope: "lifelong_projector.encoder".to_string(),
                weights_before_fp: vec![1, 0],
                weights_after_fp: weights_valid_after.clone(),
            },
        },
    )
    .unwrap();
    let dec: GateDecisionMsg = from_json(res.data.unwrap()).unwrap();
    assert!(!dec.approved);
    assert_eq!(dec.status, REJECTED_FALSIFIED_METRICS);

    // 3. Hashes com prefixo `0x` e caixa hexadecimal maiúscula correspondentes aos pesos reais são aceitos.
    let res = execute(
        deps.as_mut(),
        env,
        message_info(&relayer, &[]),
        ExecuteMsg::EvaluateAndPromote {
            proposal: GateProposalMsg {
                proposal_id: "p-valid-0x-upper".to_string(),
                new_model_id: "m-valid-1".to_string(),
                new_model_address: NEXT_MODEL_ADDR.to_string(),
                model_hash_before: format!("0x{}", hash_before.to_ascii_uppercase()),
                model_hash_after: format!("0X{}", hash_valid_after.to_ascii_uppercase()),
                delta_norm: 5_000_000,
                budget_ratio: 500_000,
                forgetting_estimate: 10_000,
                target_scope: "lifelong_projector.encoder".to_string(),
                weights_before_fp: weights_before,
                weights_after_fp: weights_valid_after,
            },
        },
    )
    .unwrap();
    let dec: GateDecisionMsg = from_json(res.data.unwrap()).unwrap();
    assert!(dec.approved);
    assert_eq!(dec.status, AUTHORIZED_FOR_INTEGRATION);
    assert_eq!(dec.recomputed_delta_norm, Some(5_000_000));
}
