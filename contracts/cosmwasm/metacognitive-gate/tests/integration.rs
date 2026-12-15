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
            signatures: vec![sign_by(&keys[0], &unauthorized), sign_by(&rogue_key, &unauthorized)],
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
