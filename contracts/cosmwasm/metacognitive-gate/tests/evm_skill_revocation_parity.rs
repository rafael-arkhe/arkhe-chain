//! Teste cruzado de paridade fail-closed entre
//! `contracts/agievm/src/AegisPolicyRegistry.sol::emergencyRevokeSkill` (timelock 48h)
//! e `contracts/cosmwasm/metacognitive-gate` no domínio Juno.

use cosmwasm_std::testing::{message_info, mock_dependencies, mock_env};
use cosmwasm_std::{from_json, Binary, Timestamp};
use ed25519_dalek::{Signer, SigningKey};

use metacognitive_gate::contract::{
    compute_skill_revocation_digest, compute_weights_hash_fp, execute, instantiate, query,
    AUTHORIZED_FOR_INTEGRATION, REJECTED_REVOKED_SKILL,
};
use metacognitive_gate::error::ContractError;
use metacognitive_gate::msg::{
    ExecuteMsg, GateDecisionMsg, GatePolicyMsg, GatePolicyResponse, GateProposalMsg,
    GateStateResponse, InstantiateMsg, QueryMsg, RevokedSkillResponse, SkillRevocationEvent,
    ValidatorSignature, EMERGENCY_REVOKE_TIMELOCK_SECS, FIXED_POINT_SCALE,
};

const EVM_HUB_CHAIN_ID: u64 = 42161;
const EVM_HUB_CONTRACT: &str = "0x1111111111111111111111111111111111111111";
const INITIAL_MODEL_ADDR: &str = "0x2222222222222222222222222222222222222222";
const NEXT_MODEL_ADDR: &str = "0x3333333333333333333333333333333333333333";
const REVOKED_SKILL_ID: &str = "0x736b696c6c2d737761702d763100000000000000000000000000000000000001";
const HEALTHY_SKILL_ID: &str = "0x736b696c6c2d737761702d763200000000000000000000000000000000000002";
const EVM_REVOKE_TX_HASH: &str =
    "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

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

fn hash_weights(weights: &[i64]) -> String {
    let digest = compute_weights_hash_fp(weights).expect("pesos não vazios produzem hash válido");
    let mut out = String::from("0x");
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn sign_revocation_quorum(
    keys: &[SigningKey],
    target_chain_id: &str,
    event: &SkillRevocationEvent,
) -> Vec<ValidatorSignature> {
    let digest =
        compute_skill_revocation_digest(EVM_HUB_CHAIN_ID, EVM_HUB_CONTRACT, target_chain_id, event);
    keys.iter()
        .map(|k| ValidatorSignature {
            pubkey: Binary::from(k.verifying_key().to_bytes().to_vec()),
            signature: Binary::from(k.sign(&digest).to_bytes().to_vec()),
        })
        .collect()
}

#[test]
fn test_emergency_revoke_in_aegis_blocks_execution_in_juno_gate() {
    let mut deps = mock_dependencies();
    let relayer = deps.api.addr_make("relayer");
    let daodao = deps.api.addr_make("daodao");
    let agents_dao = deps.api.addr_make("agents_dao");

    let mut env = mock_env();
    env.block.chain_id = "uni-7".to_string();
    let revoked_at = 1_800_000_000u64;
    env.block.time = Timestamp::from_seconds(revoked_at);

    let keys = validator_keys();
    let weights_before = vec![1_000_000i64, 2_000_000, 3_000_000];
    let weights_after = vec![1_500_000i64, 2_000_000, 3_000_000];
    let hash_before = hash_weights(&weights_before);
    let hash_after = hash_weights(&weights_after);

    let gate_policy = GatePolicyMsg {
        max_delta_norm: 5 * FIXED_POINT_SCALE,
        max_budget_ratio: 800_000,
        max_forgetting_tolerance: 150_000,
        max_cumulative_delta_norm: 10 * FIXED_POINT_SCALE,
        delta_tolerance: 1,
        allowed_scopes: vec![
            REVOKED_SKILL_ID.to_string(),
            format!("skill:{REVOKED_SKILL_ID}"),
            HEALTHY_SKILL_ID.to_string(),
        ],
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
            gate_policy: Some(gate_policy),
            dao_dao_authority: Some(daodao.to_string()),
            agents_dao_authority: Some(agents_dao.to_string()),
            enforce_uni7_pilot: true,
        },
    )
    .expect("instanciação do metacognitive-gate deve suceder");

    let policy_before: GatePolicyResponse =
        from_json(query(deps.as_ref(), env.clone(), QueryMsg::GetGatePolicy {}).unwrap()).unwrap();

    // Aprova mandato conjunto completo (DAODAO + Agents DAO) para a proposta vinculada à skill.
    let mandate_expires = revoked_at + EMERGENCY_REVOKE_TIMELOCK_SECS + 86_400;
    for (auth, is_daodao) in [(&daodao, true), (&agents_dao, false)] {
        let msg = if is_daodao {
            ExecuteMsg::ApproveMandateByDaoDao {
                proposal_id: "prop-revoked-skill-1".to_string(),
                new_model_id: "arkhe-core@2.0.0".to_string(),
                model_hash_after: hash_after.clone(),
                expires_at: mandate_expires,
            }
        } else {
            ExecuteMsg::ApproveMandateByAgentsDao {
                proposal_id: "prop-revoked-skill-1".to_string(),
                new_model_id: "arkhe-core@2.0.0".to_string(),
                model_hash_after: hash_after.clone(),
                expires_at: mandate_expires,
            }
        };
        execute(deps.as_mut(), env.clone(), message_info(auth, &[]), msg).unwrap();
    }

    // Antes da sincronização EVM, a skill não consta como revogada.
    let status_before: RevokedSkillResponse = from_json(
        query(
            deps.as_ref(),
            env.clone(),
            QueryMsg::GetRevokedSkill {
                skill_id: REVOKED_SKILL_ID.to_string(),
            },
        )
        .unwrap(),
    )
    .unwrap();
    assert!(!status_before.is_revoked);
    assert!(!status_before.pending_reconciliation);
    assert!(status_before.revocation.is_none());

    // 1. Espelha o evento de AegisPolicyRegistry.sol::emergencyRevokeSkill (timelock 48h = 172800s).
    let timelock_until = revoked_at + EMERGENCY_REVOKE_TIMELOCK_SECS;
    assert_eq!(EMERGENCY_REVOKE_TIMELOCK_SECS, 172_800);
    let revocation_event = SkillRevocationEvent {
        skill_id: REVOKED_SKILL_ID.to_string(),
        revoked_at,
        timelock_until,
        evm_tx_hash: EVM_REVOKE_TX_HASH.to_string(),
    };
    let sigs = sign_revocation_quorum(&keys[0..2], &env.block.chain_id, &revocation_event);

    execute(
        deps.as_mut(),
        env.clone(),
        message_info(&relayer, &[]),
        ExecuteMsg::SyncEmergencySkillRevocation {
            event: revocation_event.clone(),
            signatures: sigs,
        },
    )
    .expect("sincronização com quórum 2-de-3 deve persistir REVOKED_SKILLS");

    // 2. Durante o timelock de 48h (pendente de reconciliação), o gate Juno deve bloquear fail-closed.
    env.block.time = Timestamp::from_seconds(revoked_at + 3_600);
    let during_timelock: RevokedSkillResponse = from_json(
        query(
            deps.as_ref(),
            env.clone(),
            QueryMsg::GetRevokedSkill {
                skill_id: REVOKED_SKILL_ID.to_string(),
            },
        )
        .unwrap(),
    )
    .unwrap();
    assert!(during_timelock.is_revoked);
    assert!(during_timelock.pending_reconciliation);
    assert_eq!(during_timelock.revocation, Some(revocation_event));

    let blocked_proposal = GateProposalMsg {
        proposal_id: "prop-revoked-skill-1".to_string(),
        new_model_id: "arkhe-core@2.0.0".to_string(),
        new_model_address: NEXT_MODEL_ADDR.to_string(),
        model_hash_before: hash_before.clone(),
        model_hash_after: hash_after.clone(),
        delta_norm: 500_000,
        budget_ratio: 50_000,
        forgetting_estimate: 10_000,
        target_scope: REVOKED_SKILL_ID.to_string(),
        weights_before_fp: weights_before.clone(),
        weights_after_fp: weights_after.clone(),
    };

    let res_pending = execute(
        deps.as_mut(),
        env.clone(),
        message_info(&relayer, &[]),
        ExecuteMsg::EvaluateAndPromote {
            proposal: blocked_proposal.clone(),
        },
    )
    .unwrap();
    let decision_pending: GateDecisionMsg = from_json(res_pending.data.unwrap()).unwrap();
    assert!(!decision_pending.approved);
    assert_eq!(decision_pending.status, REJECTED_REVOKED_SKILL);

    // Também bloqueia referência com prefixo `skill:` e hex em maiúsculas.
    let mut prefixed_proposal = blocked_proposal.clone();
    prefixed_proposal.target_scope = format!("skill:{}", REVOKED_SKILL_ID.to_ascii_uppercase());
    let res_prefixed = execute(
        deps.as_mut(),
        env.clone(),
        message_info(&relayer, &[]),
        ExecuteMsg::EvaluateAndPromote {
            proposal: prefixed_proposal,
        },
    )
    .unwrap();
    let decision_prefixed: GateDecisionMsg = from_json(res_prefixed.data.unwrap()).unwrap();
    assert!(!decision_prefixed.approved);
    assert_eq!(decision_prefixed.status, REJECTED_REVOKED_SKILL);

    // 3. Após o término do timelock de 48h, o bloqueio REJECTED_REVOKED_SKILL permanece definitivo.
    env.block.time = Timestamp::from_seconds(timelock_until + 1);
    let after_timelock: RevokedSkillResponse = from_json(
        query(
            deps.as_ref(),
            env.clone(),
            QueryMsg::GetRevokedSkill {
                skill_id: REVOKED_SKILL_ID.to_string(),
            },
        )
        .unwrap(),
    )
    .unwrap();
    assert!(after_timelock.is_revoked);
    assert!(!after_timelock.pending_reconciliation);

    let res_after = execute(
        deps.as_mut(),
        env.clone(),
        message_info(&relayer, &[]),
        ExecuteMsg::EvaluateAndPromote {
            proposal: blocked_proposal,
        },
    )
    .unwrap();
    let decision_after: GateDecisionMsg = from_json(res_after.data.unwrap()).unwrap();
    assert!(!decision_after.approved);
    assert_eq!(decision_after.status, REJECTED_REVOKED_SKILL);

    // 4. Estado ativo e limiares imutáveis do GATE_CONFIG permanecem intactos após bloqueios.
    let state_after_block: GateStateResponse =
        from_json(query(deps.as_ref(), env.clone(), QueryMsg::GetGateState {}).unwrap()).unwrap();
    assert_eq!(state_after_block.active_model_hash, hash_before);
    assert_eq!(state_after_block.cumulative_delta_norm, 0);
    assert_eq!(state_after_block.bridge_nonce, 0);

    let policy_after: GatePolicyResponse =
        from_json(query(deps.as_ref(), env.clone(), QueryMsg::GetGatePolicy {}).unwrap()).unwrap();
    assert_eq!(policy_after.policy_hash, policy_before.policy_hash);
    assert_eq!(policy_after.policy, policy_before.policy);

    // 5. Outra skill não revogada continua sendo aprovada normalmente com mandato válido.
    for (auth, is_daodao) in [(&daodao, true), (&agents_dao, false)] {
        let msg = if is_daodao {
            ExecuteMsg::ApproveMandateByDaoDao {
                proposal_id: "prop-healthy-skill-1".to_string(),
                new_model_id: "arkhe-core@2.1.0".to_string(),
                model_hash_after: hash_after.clone(),
                expires_at: mandate_expires,
            }
        } else {
            ExecuteMsg::ApproveMandateByAgentsDao {
                proposal_id: "prop-healthy-skill-1".to_string(),
                new_model_id: "arkhe-core@2.1.0".to_string(),
                model_hash_after: hash_after.clone(),
                expires_at: mandate_expires,
            }
        };
        execute(deps.as_mut(), env.clone(), message_info(auth, &[]), msg).unwrap();
    }

    let healthy_proposal = GateProposalMsg {
        proposal_id: "prop-healthy-skill-1".to_string(),
        new_model_id: "arkhe-core@2.1.0".to_string(),
        new_model_address: NEXT_MODEL_ADDR.to_string(),
        model_hash_before: hash_before,
        model_hash_after: hash_after,
        delta_norm: 500_000,
        budget_ratio: 50_000,
        forgetting_estimate: 10_000,
        target_scope: HEALTHY_SKILL_ID.to_string(),
        weights_before_fp: weights_before,
        weights_after_fp: weights_after,
    };
    let res_healthy = execute(
        deps.as_mut(),
        env,
        message_info(&relayer, &[]),
        ExecuteMsg::EvaluateAndPromote {
            proposal: healthy_proposal,
        },
    )
    .unwrap();
    let decision_healthy: GateDecisionMsg = from_json(res_healthy.data.unwrap()).unwrap();
    assert!(decision_healthy.approved);
    assert_eq!(decision_healthy.status, AUTHORIZED_FOR_INTEGRATION);
}

#[test]
fn test_sync_emergency_skill_revocation_enforces_quorum_and_48h_timelock() {
    let mut deps = mock_dependencies();
    let relayer = deps.api.addr_make("relayer");
    let mut env = mock_env();
    env.block.chain_id = "uni-7".to_string();
    let revoked_at = 1_800_000_000u64;
    env.block.time = Timestamp::from_seconds(revoked_at);

    let keys = validator_keys();
    let rogue_key = SigningKey::from_bytes(&[0x99u8; 32]);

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
            initial_model_hash:
                "0x0000000000000000000000000000000000000000000000000000000000000001".to_string(),
            gate_policy: None,
            dao_dao_authority: None,
            agents_dao_authority: None,
            enforce_uni7_pilot: false,
        },
    )
    .unwrap();

    let valid_event = SkillRevocationEvent {
        skill_id: REVOKED_SKILL_ID.to_string(),
        revoked_at,
        timelock_until: revoked_at + EMERGENCY_REVOKE_TIMELOCK_SECS,
        evm_tx_hash: EVM_REVOKE_TX_HASH.to_string(),
    };

    // 1. Rejeita quórum insuficiente (1-de-3).
    let err = execute(
        deps.as_mut(),
        env.clone(),
        message_info(&relayer, &[]),
        ExecuteMsg::SyncEmergencySkillRevocation {
            event: valid_event.clone(),
            signatures: sign_revocation_quorum(&keys[0..1], &env.block.chain_id, &valid_event),
        },
    )
    .unwrap_err();
    assert!(matches!(
        err,
        ContractError::InsufficientQuorum {
            required: 2,
            provided: 1
        }
    ));

    // 2. Rejeita assinante fora do quórum autorizado.
    let err = execute(
        deps.as_mut(),
        env.clone(),
        message_info(&relayer, &[]),
        ExecuteMsg::SyncEmergencySkillRevocation {
            event: valid_event.clone(),
            signatures: sign_revocation_quorum(
                &[keys[0].clone(), rogue_key],
                &env.block.chain_id,
                &valid_event,
            ),
        },
    )
    .unwrap_err();
    assert!(matches!(err, ContractError::UnauthorizedSigner {}));

    // 3. Rejeita timelock divergente da janela canônica de 48h.
    let bad_timelock_event = SkillRevocationEvent {
        timelock_until: revoked_at + 3_600,
        ..valid_event.clone()
    };
    let err = execute(
        deps.as_mut(),
        env.clone(),
        message_info(&relayer, &[]),
        ExecuteMsg::SyncEmergencySkillRevocation {
            signatures: sign_revocation_quorum(
                &keys[0..2],
                &env.block.chain_id,
                &bad_timelock_event,
            ),
            event: bad_timelock_event,
        },
    )
    .unwrap_err();
    assert!(err
        .to_string()
        .contains("REJECTED_INVALID_SKILL_REVOCATION"));

    // 4. Rejeita evm_tx_hash malformado.
    let bad_tx_event = SkillRevocationEvent {
        evm_tx_hash: "not-a-tx-hash".to_string(),
        ..valid_event.clone()
    };
    let err = execute(
        deps.as_mut(),
        env.clone(),
        message_info(&relayer, &[]),
        ExecuteMsg::SyncEmergencySkillRevocation {
            signatures: sign_revocation_quorum(&keys[0..2], &env.block.chain_id, &bad_tx_event),
            event: bad_tx_event,
        },
    )
    .unwrap_err();
    assert!(err
        .to_string()
        .contains("REJECTED_INVALID_SKILL_REVOCATION"));

    // 5. Aceita revogação válida e rejeita duplicata subsequente.
    let sigs = sign_revocation_quorum(&keys[0..2], &env.block.chain_id, &valid_event);
    execute(
        deps.as_mut(),
        env.clone(),
        message_info(&relayer, &[]),
        ExecuteMsg::SyncEmergencySkillRevocation {
            event: valid_event.clone(),
            signatures: sigs.clone(),
        },
    )
    .unwrap();

    let dup_err = execute(
        deps.as_mut(),
        env,
        message_info(&relayer, &[]),
        ExecuteMsg::SyncEmergencySkillRevocation {
            event: valid_event,
            signatures: sigs,
        },
    )
    .unwrap_err();
    assert!(dup_err.to_string().contains(REJECTED_REVOKED_SKILL));
}
