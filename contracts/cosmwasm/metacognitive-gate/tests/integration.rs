//! Testes unitários e de integração do adaptador espelho CosmWasm `metacognitive-gate`.
//! Valida snapshots assinados pelo hub EVM e rejeita payloads fora de domínio, forjados ou expirados.

use cosmwasm_std::testing::{message_info, mock_dependencies, mock_env};
use cosmwasm_std::{from_json, Addr, Binary, Coin, Timestamp};
use ed25519_dalek::{Signer, SigningKey};

use metacognitive_gate::contract::{compute_snapshot_digest, execute, instantiate, query};
use metacognitive_gate::error::ContractError;
use metacognitive_gate::msg::{
    EvmGovernanceSnapshot, ExecuteMsg, InstantiateMsg, LedgerEntryResponse, QueryMsg, StateResponse,
};

const EVM_HUB_CHAIN_ID: u64 = 42161;
const EVM_HUB_CONTRACT: &str = "0x1111111111111111111111111111111111111111";
const INITIAL_MODEL_ADDR: &str = "0x2222222222222222222222222222222222222222";
const NEXT_MODEL_ADDR: &str = "0x3333333333333333333333333333333333333333";

fn hub_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x77u8; 32])
}

fn sign_snapshot(key: &SigningKey, snapshot: &EvmGovernanceSnapshot) -> Binary {
    let digest = compute_snapshot_digest(snapshot);
    Binary::from(key.sign(&digest).to_bytes().to_vec())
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

    let key = hub_signing_key();
    let info = message_info(&Addr::unchecked("relayer"), &[]);

    instantiate(
        deps.as_mut(),
        env.clone(),
        info.clone(),
        InstantiateMsg {
            evm_hub_chain_id: EVM_HUB_CHAIN_ID,
            evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
            hub_signer_pubkey: Binary::from(key.verifying_key().to_bytes().to_vec()),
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
    .expect("instanciação deve suceder");

    let snap = base_snapshot(&env.block.chain_id, 1, env.block.time.seconds());
    let sig = sign_snapshot(&key, &snap);

    execute(
        deps.as_mut(),
        env.clone(),
        info,
        ExecuteMsg::SyncEvmSnapshot {
            snapshot: snap.clone(),
            signature: sig,
        },
    )
    .expect("snapshot válido assinado pelo hub EVM deve ser aceito");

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
fn rejects_out_of_domain_forged_replayed_and_expired_snapshots() {
    let mut deps = mock_dependencies();
    let mut env = mock_env();
    env.block.chain_id = "cosmos-mirror-1".to_string();
    env.block.time = Timestamp::from_seconds(1_800_000_000);

    let key = hub_signing_key();
    let rogue_key = SigningKey::from_bytes(&[0x99u8; 32]);
    let info = message_info(&Addr::unchecked("relayer"), &[]);

    instantiate(
        deps.as_mut(),
        env.clone(),
        info.clone(),
        InstantiateMsg {
            evm_hub_chain_id: EVM_HUB_CHAIN_ID,
            evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
            hub_signer_pubkey: Binary::from(key.verifying_key().to_bytes().to_vec()),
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
            signature: sign_snapshot(&key, &wrong_evm_chain),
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
            signature: sign_snapshot(&key, &wrong_hub_addr),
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
            signature: sign_snapshot(&key, &wrong_target),
            snapshot: wrong_target,
        },
    )
    .unwrap_err();
    assert!(matches!(err, ContractError::OutOfDomainSnapshot { .. }));

    // 4. Rejeita assinatura forjada por chave não autorizada.
    let forged = base_snapshot(&env.block.chain_id, 1, env.block.time.seconds());
    let err = execute(
        deps.as_mut(),
        env.clone(),
        info.clone(),
        ExecuteMsg::SyncEvmSnapshot {
            signature: sign_snapshot(&rogue_key, &forged),
            snapshot: forged,
        },
    )
    .unwrap_err();
    assert_eq!(err, ContractError::InvalidSignature {});

    // 5. Rejeita snapshot expirado.
    let mut expired = base_snapshot(&env.block.chain_id, 1, env.block.time.seconds());
    expired.expires_at = env.block.time.seconds();
    let err = execute(
        deps.as_mut(),
        env.clone(),
        info.clone(),
        ExecuteMsg::SyncEvmSnapshot {
            signature: sign_snapshot(&key, &expired),
            snapshot: expired,
        },
    )
    .unwrap_err();
    assert!(matches!(err, ContractError::ExpiredSnapshot { .. }));

    // 6. Aceita nonce 1 e rejeita replay do mesmo nonce 1.
    let valid = base_snapshot(&env.block.chain_id, 1, env.block.time.seconds());
    let sig = sign_snapshot(&key, &valid);
    execute(
        deps.as_mut(),
        env.clone(),
        info.clone(),
        ExecuteMsg::SyncEvmSnapshot {
            snapshot: valid.clone(),
            signature: sig.clone(),
        },
    )
    .unwrap();

    let err = execute(
        deps.as_mut(),
        env.clone(),
        info,
        ExecuteMsg::SyncEvmSnapshot {
            snapshot: valid,
            signature: sig,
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

    // 7. Rejeita envio inesperado de fundos.
    let funded_info = message_info(&Addr::unchecked("relayer"), &[Coin::new(10u128, "ujuno")]);
    let snap2 = base_snapshot(&env.block.chain_id, 2, env.block.time.seconds());
    let err = execute(
        deps.as_mut(),
        env,
        funded_info,
        ExecuteMsg::SyncEvmSnapshot {
            signature: sign_snapshot(&key, &snap2),
            snapshot: snap2,
        },
    )
    .unwrap_err();
    assert_eq!(err, ContractError::UnexpectedFunds {});
}
