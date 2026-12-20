pub use arkhe_gate_fp_core::{
    compute_weights_hash_fp, is_forbidden_scope, recompute_l2_delta_fp as compute_l2_norm_fp,
};
use arkhe_gate_fp_core::{
    parse_hash32_hex, validate_gate_policy_thresholds, verify_l2_delta_with_commitments_fp,
};
#[cfg(not(feature = "library"))]
use cosmwasm_std::entry_point;
use cosmwasm_std::{
    to_json_binary, Api, Binary, Deps, DepsMut, Env, Event, MessageInfo, Response, StdError,
    StdResult, Storage,
};
use cw2::set_contract_version;
use sha2::{Digest, Sha256};

use crate::error::ContractError;
use crate::msg::{
    ConfigResponse, EvmGovernanceSnapshot, ExecuteMsg, GateDecisionMsg, GateLedgerEntry,
    GateLedgerEntryResponse, GatePolicyMsg, GatePolicyResponse, GateProposalMsg, GateStateResponse,
    GovernanceMandateMsg, InstantiateMsg, LedgerEntryResponse, LedgerLengthResponse,
    MandateResponse, MirrorLedgerEntry, QueryMsg, RevokedSkillResponse, SkillRevocationEvent,
    StateResponse, ValidatorSignature, EMERGENCY_REVOKE_TIMELOCK_SECS, FIXED_POINT_SCALE,
};
use crate::state::{
    Config, GateConfig, GateRuntimeState, MirrorState, APPROVED_TRANSITIONS, CONFIG,
    CONSUMED_PROPOSALS, GATE_CONFIG, GATE_LEDGER, GATE_STATE, LEDGER, MANDATES, MIRROR_STATE,
    REGISTERED_MODELS, REVOKED_SKILLS, SUPERSEDED_HASHES,
};

const CONTRACT_NAME: &str = "crates.io:metacognitive-gate";
const CONTRACT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Separador de domínio canônico para snapshots assinados emitidos pelo hub EVM.
pub const SNAPSHOT_DOMAIN_PREFIX: &str = "ARKHE-EVM-HUB-METACOGNITIVE-SNAPSHOT-V1";
/// Separador de domínio canônico para eventos de revogação emergencial de skill do hub EVM.
pub const SKILL_REVOCATION_DOMAIN_PREFIX: &str = "ARKHE-EVM-AEGIS-SKILL-REVOCATION-V1";

pub const AUTHORIZED_FOR_INTEGRATION: &str = "AUTHORIZED_FOR_INTEGRATION";
pub const REJECTED_INVALID_METRICS: &str = "REJECTED_INVALID_METRICS";
pub const REJECTED_AUTHORITY_VIOLATION: &str = "REJECTED_AUTHORITY_VIOLATION";
pub const REJECTED_APPROVAL_REPLAY: &str = "REJECTED_APPROVAL_REPLAY";
pub const REJECTED_FALSIFIED_METRICS: &str = "REJECTED_FALSIFIED_METRICS";
pub const REJECTED_STALE_PREDECESSOR: &str = "REJECTED_STALE_PREDECESSOR";
pub const REJECTED_DELTA_NORM_VIOLATION: &str = "REJECTED_DELTA_NORM_VIOLATION";
pub const REJECTED_CUMULATIVE_BUDGET_EXCEEDED: &str = "REJECTED_CUMULATIVE_BUDGET_EXCEEDED";
pub const REJECTED_BUDGET_EXHAUSTED: &str = "REJECTED_BUDGET_EXHAUSTED";
pub const REJECTED_CATASTROPHIC_FORGETTING_RISK: &str = "REJECTED_CATASTROPHIC_FORGETTING_RISK";
pub const REJECTED_NO_MANDATE: &str = "REJECTED_NO_MANDATE";
pub const REJECTED_REVOKED_SKILL: &str = "REJECTED_REVOKED_SKILL";

/// Normaliza um identificador de skill (`bytes32` em hex ou string de escopo) para chave canônica.
pub fn canonical_skill_key(skill_id: &str) -> String {
    let trimmed = skill_id.trim();
    if let Some(bytes) = parse_hash32_hex(trimmed) {
        format!("0x{}", hex_encode(&bytes))
    } else {
        trimmed.to_ascii_lowercase()
    }
}

/// Calcula o digest canônico separado por domínio de um `SkillRevocationEvent`
/// vinculado ao hub EVM e à cadeia CosmWasm destino.
pub fn compute_skill_revocation_digest(
    evm_hub_chain_id: u64,
    evm_hub_contract: &str,
    target_chain_id: &str,
    event: &SkillRevocationEvent,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(SKILL_REVOCATION_DOMAIN_PREFIX.as_bytes());
    hasher.update(b"|");
    hasher.update(evm_hub_chain_id.to_be_bytes());
    hasher.update(b"|");
    hasher.update(evm_hub_contract.trim().to_ascii_lowercase().as_bytes());
    hasher.update(b"|");
    hasher.update(target_chain_id.as_bytes());
    hasher.update(b"|");
    hasher.update(canonical_skill_key(&event.skill_id).as_bytes());
    hasher.update(b"|");
    hasher.update(event.revoked_at.to_be_bytes());
    hasher.update(b"|");
    hasher.update(event.timelock_until.to_be_bytes());
    hasher.update(b"|");
    hasher.update(event.evm_tx_hash.trim().to_ascii_lowercase().as_bytes());
    hasher.finalize().into()
}

fn canonical_hash_key(hash: &str) -> String {
    parse_hash32_hex(hash)
        .map(|bytes| hex_encode(&bytes))
        .unwrap_or_else(|| hash.trim().to_string())
}
fn compute_policy_hash(policy: &GatePolicyMsg) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"ARKHE-CW-GATE-POLICY-V1|");
    hasher.update(policy.max_delta_norm.to_be_bytes());
    hasher.update(policy.max_budget_ratio.to_be_bytes());
    hasher.update(policy.max_forgetting_tolerance.to_be_bytes());
    hasher.update(policy.max_cumulative_delta_norm.to_be_bytes());
    hasher.update(policy.delta_tolerance.to_be_bytes());
    for scope in &policy.allowed_scopes {
        hasher.update(b"|");
        hasher.update(scope.as_bytes());
    }
    hex_encode(&hasher.finalize())
}

fn compute_decision_proof_hash(
    policy_hash: &str,
    sequence: u64,
    proposal: &GateProposalMsg,
    recomputed_delta: Option<u64>,
    cumulative_after: u64,
    approved: bool,
    status: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"ARKHE-CW-GATE-DECISION-V1|");
    hasher.update(policy_hash.as_bytes());
    hasher.update(b"|");
    hasher.update(sequence.to_be_bytes());
    hasher.update(b"|");
    hasher.update(proposal.proposal_id.as_bytes());
    hasher.update(b"|");
    hasher.update(proposal.new_model_id.as_bytes());
    hasher.update(b"|");
    hasher.update(proposal.new_model_address.as_bytes());
    hasher.update(b"|");
    hasher.update(proposal.target_scope.as_bytes());
    hasher.update(b"|");
    hasher.update(proposal.model_hash_before.as_bytes());
    hasher.update(b"|");
    hasher.update(proposal.model_hash_after.as_bytes());
    hasher.update(b"|");
    match recomputed_delta {
        Some(v) => {
            hasher.update([1u8]);
            hasher.update(v.to_be_bytes());
        }
        None => {
            hasher.update([0u8]);
        }
    }
    hasher.update(b"|");
    hasher.update(cumulative_after.to_be_bytes());
    hasher.update(b"|");
    hasher.update([u8::from(approved)]);
    hasher.update(b"|");
    hasher.update(status.as_bytes());
    hex_encode(&hasher.finalize())
}

fn normalize_evm_address(addr: &str) -> Result<String, ContractError> {
    let trimmed = addr.trim();
    if trimmed.len() != 42 || !trimmed.starts_with("0x") {
        return Err(ContractError::InvalidEvmHub {
            reason: "endereço EVM deve possuir 42 caracteres iniciando com 0x".to_string(),
        });
    }
    if !trimmed[2..].bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ContractError::InvalidEvmHub {
            reason: "endereço EVM contém caracteres não hexadecimais".to_string(),
        });
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Calcula o digest canônico separado por domínio de um `EvmGovernanceSnapshot`.
pub fn compute_snapshot_digest(snapshot: &EvmGovernanceSnapshot) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(SNAPSHOT_DOMAIN_PREFIX.as_bytes());
    hasher.update(b"|");
    hasher.update(snapshot.evm_hub_chain_id.to_be_bytes());
    hasher.update(b"|");
    hasher.update(snapshot.evm_hub_contract.to_ascii_lowercase().as_bytes());
    hasher.update(b"|");
    hasher.update(snapshot.target_chain_id.as_bytes());
    hasher.update(b"|");
    hasher.update(snapshot.snapshot_nonce.to_be_bytes());
    hasher.update(b"|");
    hasher.update(snapshot.proposal_id.as_bytes());
    hasher.update(b"|");
    hasher.update(snapshot.model_name.as_bytes());
    hasher.update(b"|");
    hasher.update(snapshot.model_version.as_bytes());
    hasher.update(b"|");
    hasher.update(snapshot.active_model_id.as_bytes());
    hasher.update(b"|");
    hasher.update(
        snapshot
            .active_model_address
            .to_ascii_lowercase()
            .as_bytes(),
    );
    hasher.update(b"|");
    hasher.update(snapshot.active_model_hash.as_bytes());
    hasher.update(b"|");
    hasher.update(snapshot.proof_hash.as_bytes());
    hasher.update(b"|");
    hasher.update(snapshot.evm_block_number.to_be_bytes());
    hasher.update(b"|");
    hasher.update(snapshot.issued_at.to_be_bytes());
    hasher.update(b"|");
    hasher.update(snapshot.expires_at.to_be_bytes());
    hasher.finalize().into()
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn instantiate(
    deps: DepsMut,
    _env: Env,
    info: MessageInfo,
    msg: InstantiateMsg,
) -> Result<Response, ContractError> {
    if !info.funds.is_empty() {
        return Err(ContractError::UnexpectedFunds {});
    }
    if msg.evm_hub_chain_id == 0 {
        return Err(ContractError::InvalidEvmHub {
            reason: "evm_hub_chain_id deve ser maior que zero".to_string(),
        });
    }
    if msg.validator_pubkeys.len() < 2 {
        return Err(ContractError::InvalidQuorumConfig {
            reason: "validator_pubkeys deve conter ao menos 2 validadores distintos".to_string(),
        });
    }
    if msg.quorum_threshold < 2 || (msg.quorum_threshold as usize) > msg.validator_pubkeys.len() {
        return Err(ContractError::InvalidQuorumConfig {
            reason: format!(
                "quorum_threshold inválido ({}): deve estar entre 2 e {}",
                msg.quorum_threshold,
                msg.validator_pubkeys.len()
            ),
        });
    }
    for (idx, pk) in msg.validator_pubkeys.iter().enumerate() {
        if pk.len() != 32 {
            return Err(ContractError::InvalidSignerPubkey {});
        }
        if msg.validator_pubkeys[..idx]
            .iter()
            .any(|prev| prev.as_slice() == pk.as_slice())
        {
            return Err(ContractError::InvalidQuorumConfig {
                reason: "chaves públicas duplicadas em validator_pubkeys".to_string(),
            });
        }
    }
    let normalized_hub = normalize_evm_address(&msg.evm_hub_contract)?;
    let normalized_initial_model = normalize_evm_address(&msg.initial_model_address)?;

    set_contract_version(deps.storage, CONTRACT_NAME, CONTRACT_VERSION)?;

    CONFIG.save(
        deps.storage,
        &Config {
            evm_hub_chain_id: msg.evm_hub_chain_id,
            evm_hub_contract: normalized_hub.clone(),
            validator_pubkeys: msg.validator_pubkeys,
            quorum_threshold: msg.quorum_threshold,
        },
    )?;

    MIRROR_STATE.save(
        deps.storage,
        &MirrorState {
            active_model_id: msg.initial_model_id,
            active_model_address: normalized_initial_model,
            active_model_hash: msg.initial_model_hash.clone(),
            last_snapshot_nonce: 0,
            last_evm_block_number: 0,
            ledger_length: 0,
        },
    )?;

    let policy = msg.gate_policy.unwrap_or_else(|| GatePolicyMsg {
        max_delta_norm: 5 * FIXED_POINT_SCALE,
        max_budget_ratio: 800_000,
        max_forgetting_tolerance: 150_000,
        max_cumulative_delta_norm: 10 * FIXED_POINT_SCALE,
        delta_tolerance: 1,
        allowed_scopes: vec![
            "lifelong_projector.encoder".to_string(),
            "lifelong_projector.decoder".to_string(),
            "lifelong_projector.head".to_string(),
            "meta_controller.adaptation".to_string(),
            "plasticity.adapter".to_string(),
        ],
    });
    if let Err(reason) = validate_gate_policy_thresholds(
        policy.max_delta_norm,
        policy.max_budget_ratio,
        policy.max_forgetting_tolerance,
        policy.max_cumulative_delta_norm,
        policy.delta_tolerance,
    ) {
        return Err(ContractError::InvalidPolicy {
            reason: reason.to_string(),
        });
    }
    if policy.allowed_scopes.is_empty() {
        return Err(ContractError::EmptyAllowedScopes {});
    }
    for scope in &policy.allowed_scopes {
        if is_forbidden_scope(scope) {
            return Err(ContractError::ForbiddenScope {
                scope: scope.clone(),
            });
        }
    }
    let policy_hash = compute_policy_hash(&policy);

    let dao_dao_authority = msg
        .dao_dao_authority
        .as_deref()
        .map(|a| deps.api.addr_validate(a))
        .transpose()?;
    let agents_dao_authority = msg
        .agents_dao_authority
        .as_deref()
        .map(|a| deps.api.addr_validate(a))
        .transpose()?;
    match (&dao_dao_authority, &agents_dao_authority) {
        (Some(d), Some(a)) if d == a => return Err(ContractError::InvalidDaoAuthority {}),
        (Some(_), None) | (None, Some(_)) => return Err(ContractError::InvalidDaoAuthority {}),
        _ => {}
    }

    GATE_CONFIG.save(
        deps.storage,
        &GateConfig {
            policy,
            policy_hash,
            dao_dao_authority,
            agents_dao_authority,
            enforce_uni7_pilot: msg.enforce_uni7_pilot,
        },
    )?;

    GATE_STATE.save(
        deps.storage,
        &GateRuntimeState {
            active_model_hash: msg.initial_model_hash,
            cumulative_delta_norm: 0,
            gate_ledger_length: 0,
            bridge_nonce: 0,
        },
    )?;

    Ok(Response::new()
        .add_attribute("action", "instantiate_mirror_adapter")
        .add_attribute("evm_hub_chain_id", msg.evm_hub_chain_id.to_string())
        .add_attribute("evm_hub_contract", normalized_hub))
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn execute(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    msg: ExecuteMsg,
) -> Result<Response, ContractError> {
    if !info.funds.is_empty() {
        return Err(ContractError::UnexpectedFunds {});
    }

    match msg {
        ExecuteMsg::SyncEvmSnapshot {
            snapshot,
            signatures,
        } => execute_sync_evm_snapshot(deps, env, snapshot, signatures),
        ExecuteMsg::ApproveMandateByDaoDao {
            proposal_id,
            new_model_id,
            model_hash_after,
            expires_at,
        } => execute_approve_mandate(
            deps,
            env,
            info,
            proposal_id,
            new_model_id,
            model_hash_after,
            expires_at,
            true,
        ),
        ExecuteMsg::ApproveMandateByAgentsDao {
            proposal_id,
            new_model_id,
            model_hash_after,
            expires_at,
        } => execute_approve_mandate(
            deps,
            env,
            info,
            proposal_id,
            new_model_id,
            model_hash_after,
            expires_at,
            false,
        ),
        ExecuteMsg::RevokeMandate { proposal_id } => {
            execute_revoke_mandate(deps, info, proposal_id)
        }
        ExecuteMsg::SyncEmergencySkillRevocation { event, signatures } => {
            execute_sync_emergency_skill_revocation(deps, env, event, signatures)
        }
        ExecuteMsg::EvaluateAndPromote { proposal } => {
            execute_evaluate_and_promote(deps, env, proposal)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_approve_mandate(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    proposal_id: String,
    new_model_id: String,
    model_hash_after: String,
    expires_at: u64,
    is_dao_dao: bool,
) -> Result<Response, ContractError> {
    let cfg = GATE_CONFIG.load(deps.storage)?;
    let expected_auth = if is_dao_dao {
        cfg.dao_dao_authority.as_ref()
    } else {
        cfg.agents_dao_authority.as_ref()
    };
    match expected_auth {
        Some(auth) if *auth == info.sender => {}
        _ => return Err(ContractError::Unauthorized {}),
    }

    if proposal_id.trim().is_empty()
        || new_model_id.trim().is_empty()
        || model_hash_after.trim().is_empty()
    {
        return Err(ContractError::MandateMismatch {});
    }
    if expires_at <= env.block.time.seconds() {
        return Err(ContractError::MandateExpired {});
    }

    let mut mandate = match MANDATES.may_load(deps.storage, proposal_id.as_str())? {
        Some(existing) => {
            if existing.revoked || existing.consumed {
                return Err(ContractError::MandateAlreadyFinalized {});
            }
            if existing.new_model_id != new_model_id
                || existing.model_hash_after != model_hash_after
            {
                return Err(ContractError::MandateMismatch {});
            }
            GovernanceMandateMsg {
                expires_at: existing.expires_at.min(expires_at),
                ..existing
            }
        }
        None => GovernanceMandateMsg {
            proposal_id: proposal_id.clone(),
            new_model_id: new_model_id.clone(),
            model_hash_after: model_hash_after.clone(),
            expires_at,
            dao_dao_approved: false,
            agents_dao_approved: false,
            revoked: false,
            consumed: false,
        },
    };

    if is_dao_dao {
        mandate.dao_dao_approved = true;
    } else {
        mandate.agents_dao_approved = true;
    }
    MANDATES.save(deps.storage, proposal_id.as_str(), &mandate)?;

    Ok(Response::new()
        .add_attribute(
            "action",
            if is_dao_dao {
                "approve_mandate_by_daodao"
            } else {
                "approve_mandate_by_agents_dao"
            },
        )
        .add_attribute("proposal_id", proposal_id)
        .add_attribute("new_model_id", new_model_id)
        .add_attribute("expires_at", mandate.expires_at.to_string()))
}

fn execute_revoke_mandate(
    deps: DepsMut,
    info: MessageInfo,
    proposal_id: String,
) -> Result<Response, ContractError> {
    let cfg = GATE_CONFIG.load(deps.storage)?;
    let authorized = cfg.dao_dao_authority.as_ref() == Some(&info.sender)
        || cfg.agents_dao_authority.as_ref() == Some(&info.sender);
    if !authorized {
        return Err(ContractError::Unauthorized {});
    }

    let mut mandate = MANDATES
        .may_load(deps.storage, proposal_id.as_str())?
        .unwrap_or_else(|| GovernanceMandateMsg {
            proposal_id: proposal_id.clone(),
            new_model_id: String::new(),
            model_hash_after: String::new(),
            expires_at: 0,
            dao_dao_approved: false,
            agents_dao_approved: false,
            revoked: true,
            consumed: false,
        });
    mandate.revoked = true;
    MANDATES.save(deps.storage, proposal_id.as_str(), &mandate)?;

    Ok(Response::new()
        .add_attribute("action", "revoke_mandate")
        .add_attribute("proposal_id", proposal_id)
        .add_attribute("revoked_by", info.sender.into_string()))
}

#[allow(clippy::too_many_arguments)]
fn finalize_gate_decision(
    deps: DepsMut,
    env: &Env,
    cfg: &GateConfig,
    state: &mut GateRuntimeState,
    proposal: &GateProposalMsg,
    approved: bool,
    status: &str,
    recomputed_delta: Option<u64>,
) -> Result<Response, ContractError> {
    let sequence = state.gate_ledger_length;
    let cumulative_after = if approved {
        state
            .cumulative_delta_norm
            .saturating_add(recomputed_delta.unwrap_or(0))
    } else {
        state.cumulative_delta_norm
    };
    let effective_hash_after = if approved {
        proposal.model_hash_after.clone()
    } else {
        state.active_model_hash.clone()
    };
    let proof_hash = compute_decision_proof_hash(
        &cfg.policy_hash,
        sequence,
        proposal,
        recomputed_delta,
        cumulative_after,
        approved,
        status,
    );

    let entry = GateLedgerEntry {
        sequence,
        proposal_id: proposal.proposal_id.clone(),
        new_model_id: proposal.new_model_id.clone(),
        target_scope: proposal.target_scope.clone(),
        model_hash_before: proposal.model_hash_before.clone(),
        model_hash_after: proposal.model_hash_after.clone(),
        recomputed_delta_norm: recomputed_delta,
        approved,
        status: status.to_string(),
        proof_hash: proof_hash.clone(),
    };
    GATE_LEDGER.save(deps.storage, sequence, &entry)?;

    let mut response = Response::new()
        .add_attribute("action", "evaluate_and_promote")
        .add_attribute("sequence", sequence.to_string())
        .add_attribute("proposal_id", &proposal.proposal_id)
        .add_attribute("approved", approved.to_string())
        .add_attribute("status", status)
        .add_attribute("proof_hash", &proof_hash);

    if approved {
        state.cumulative_delta_norm = cumulative_after;
        state.active_model_hash = proposal.model_hash_after.clone();
        state.bridge_nonce = state.bridge_nonce.saturating_add(1);

        let before_key = canonical_hash_key(&proposal.model_hash_before);
        let after_key = canonical_hash_key(&proposal.model_hash_after);
        CONSUMED_PROPOSALS.save(deps.storage, proposal.proposal_id.as_str(), &true)?;
        REGISTERED_MODELS.save(deps.storage, proposal.new_model_id.as_str(), &true)?;
        APPROVED_TRANSITIONS.save(
            deps.storage,
            (before_key.as_str(), after_key.as_str()),
            &true,
        )?;
        if before_key != after_key {
            SUPERSEDED_HASHES.save(deps.storage, before_key.as_str(), &true)?;
        }

        if let Some(mut mandate) = MANDATES.may_load(deps.storage, proposal.proposal_id.as_str())? {
            mandate.consumed = true;
            MANDATES.save(deps.storage, proposal.proposal_id.as_str(), &mandate)?;
        }

        let promote_event = Event::new("arkhe_cross_chain_promote")
            .add_attribute("chain_id", &env.block.chain_id)
            .add_attribute("bridge_nonce", state.bridge_nonce.to_string())
            .add_attribute("proposal_id", &proposal.proposal_id)
            .add_attribute("new_model_id", &proposal.new_model_id)
            .add_attribute("new_model_address", &proposal.new_model_address)
            .add_attribute("model_hash_before", &proposal.model_hash_before)
            .add_attribute("model_hash_after", &proposal.model_hash_after)
            .add_attribute("proof_hash", &proof_hash);
        response = response.add_event(promote_event);
    }

    state.gate_ledger_length = sequence.saturating_add(1);
    GATE_STATE.save(deps.storage, state)?;

    let decision = GateDecisionMsg {
        approved,
        status: status.to_string(),
        recomputed_delta_norm: recomputed_delta,
        model_hash_after: effective_hash_after,
        proof_hash,
    };
    Ok(response.set_data(to_json_binary(&decision)?))
}

fn execute_evaluate_and_promote(
    deps: DepsMut,
    env: Env,
    proposal: GateProposalMsg,
) -> Result<Response, ContractError> {
    let cfg = GATE_CONFIG.load(deps.storage)?;
    if cfg.enforce_uni7_pilot && env.block.chain_id != "uni-7" {
        return Err(ContractError::WrongPilotChain {
            chain_id: env.block.chain_id,
        });
    }
    let mut state = GATE_STATE.load(deps.storage)?;

    // 1. MG-2: campos obrigatórios não vazios.
    if proposal.proposal_id.trim().is_empty()
        || proposal.new_model_id.trim().is_empty()
        || proposal.new_model_address.trim().is_empty()
        || proposal.model_hash_before.trim().is_empty()
        || proposal.model_hash_after.trim().is_empty()
        || proposal.target_scope.trim().is_empty()
    {
        return finalize_gate_decision(
            deps,
            &env,
            &cfg,
            &mut state,
            &proposal,
            false,
            REJECTED_INVALID_METRICS,
            None,
        );
    }

    // 1b. Paridade fail-closed com AegisPolicyRegistry.sol::emergencyRevokeSkill (timelock 48h):
    // qualquer ação referenciando skill revogada ou pendente de reconciliação dentro do timelock
    // é bloqueada deterministicamente com REJECTED_REVOKED_SKILL.
    if find_revoked_skill_for_proposal(deps.storage, &proposal)?.is_some() {
        return finalize_gate_decision(
            deps,
            &env,
            &cfg,
            &mut state,
            &proposal,
            false,
            REJECTED_REVOKED_SKILL,
            None,
        );
    }

    // 2. MG-6: validação de escopo permitido e bloqueio de tokens proibidos.
    if is_forbidden_scope(&proposal.target_scope)
        || !cfg
            .policy
            .allowed_scopes
            .iter()
            .any(|s| s == &proposal.target_scope)
    {
        return finalize_gate_decision(
            deps,
            &env,
            &cfg,
            &mut state,
            &proposal,
            false,
            REJECTED_AUTHORITY_VIOLATION,
            None,
        );
    }

    // 3. MG-5: anti-replay de proposal_id, predecessores superados, transições (incluindo delta zero) e model_id.
    let before_key = canonical_hash_key(&proposal.model_hash_before);
    let after_key = canonical_hash_key(&proposal.model_hash_after);
    if CONSUMED_PROPOSALS
        .may_load(deps.storage, proposal.proposal_id.as_str())?
        .unwrap_or(false)
        || SUPERSEDED_HASHES
            .may_load(deps.storage, before_key.as_str())?
            .unwrap_or(false)
        || APPROVED_TRANSITIONS
            .may_load(deps.storage, (before_key.as_str(), after_key.as_str()))?
            .unwrap_or(false)
        || REGISTERED_MODELS
            .may_load(deps.storage, proposal.new_model_id.as_str())?
            .unwrap_or(false)
    {
        return finalize_gate_decision(
            deps,
            &env,
            &cfg,
            &mut state,
            &proposal,
            false,
            REJECTED_APPROVAL_REPLAY,
            None,
        );
    }

    // 4. MG-1: vínculo criptográfico de pesos (`CompactHash32`) e recálculo determinístico da norma L2 em ponto fixo (escala 1e6).
    let (Some(declared_hash_before), Some(declared_hash_after)) = (
        parse_hash32_hex(&proposal.model_hash_before),
        parse_hash32_hex(&proposal.model_hash_after),
    ) else {
        return finalize_gate_decision(
            deps,
            &env,
            &cfg,
            &mut state,
            &proposal,
            false,
            REJECTED_FALSIFIED_METRICS,
            None,
        );
    };
    let Some(recomputed_delta) = verify_l2_delta_with_commitments_fp(
        &declared_hash_before,
        &declared_hash_after,
        &proposal.weights_before_fp,
        &proposal.weights_after_fp,
    ) else {
        return finalize_gate_decision(
            deps,
            &env,
            &cfg,
            &mut state,
            &proposal,
            false,
            REJECTED_FALSIFIED_METRICS,
            None,
        );
    };
    if recomputed_delta.abs_diff(proposal.delta_norm) > cfg.policy.delta_tolerance {
        return finalize_gate_decision(
            deps,
            &env,
            &cfg,
            &mut state,
            &proposal,
            false,
            REJECTED_FALSIFIED_METRICS,
            Some(recomputed_delta),
        );
    }

    // 5. MG-4: vínculo criptográfico ao predecessor ativo (`active_model_hash`).
    if !state.active_model_hash.is_empty() {
        let active_matches = match parse_hash32_hex(&state.active_model_hash) {
            Some(active_bytes) => active_bytes == declared_hash_before,
            None => proposal.model_hash_before == state.active_model_hash,
        };
        if !active_matches {
            return finalize_gate_decision(
                deps,
                &env,
                &cfg,
                &mut state,
                &proposal,
                false,
                REJECTED_STALE_PREDECESSOR,
                Some(recomputed_delta),
            );
        }
    }

    // 6. MG-3: contenção individual, cumulativa, budget_ratio recomputado e esquecimento.
    if recomputed_delta > cfg.policy.max_delta_norm {
        return finalize_gate_decision(
            deps,
            &env,
            &cfg,
            &mut state,
            &proposal,
            false,
            REJECTED_DELTA_NORM_VIOLATION,
            Some(recomputed_delta),
        );
    }
    let projected_cumulative = state.cumulative_delta_norm.saturating_add(recomputed_delta);
    if projected_cumulative > cfg.policy.max_cumulative_delta_norm {
        return finalize_gate_decision(
            deps,
            &env,
            &cfg,
            &mut state,
            &proposal,
            false,
            REJECTED_CUMULATIVE_BUDGET_EXCEEDED,
            Some(recomputed_delta),
        );
    }
    let computed_budget_ratio: u64 = if cfg.policy.max_cumulative_delta_norm == 0 {
        if projected_cumulative > 0 {
            u64::MAX
        } else {
            0
        }
    } else {
        let num = (projected_cumulative as u128).saturating_mul(FIXED_POINT_SCALE as u128);
        let den = cfg.policy.max_cumulative_delta_norm as u128;
        (num / den).min(u64::MAX as u128) as u64
    };
    let effective_budget_ratio = computed_budget_ratio.max(proposal.budget_ratio);
    if effective_budget_ratio > cfg.policy.max_budget_ratio {
        return finalize_gate_decision(
            deps,
            &env,
            &cfg,
            &mut state,
            &proposal,
            false,
            REJECTED_BUDGET_EXHAUSTED,
            Some(recomputed_delta),
        );
    }
    if proposal.forgetting_estimate > cfg.policy.max_forgetting_tolerance {
        return finalize_gate_decision(
            deps,
            &env,
            &cfg,
            &mut state,
            &proposal,
            false,
            REJECTED_CATASTROPHIC_FORGETTING_RISK,
            Some(recomputed_delta),
        );
    }

    // 7. Mandato conjunto obrigatório DAODAO + Agents DAO (fail-closed).
    let now = env.block.time.seconds();
    let mandate_ok = match MANDATES.may_load(deps.storage, proposal.proposal_id.as_str())? {
        Some(m) => {
            m.dao_dao_approved
                && m.agents_dao_approved
                && !m.revoked
                && !m.consumed
                && m.new_model_id == proposal.new_model_id
                && canonical_hash_key(&m.model_hash_after) == after_key
                && m.expires_at > 0
                && now <= m.expires_at
        }
        None => false,
    };
    if !mandate_ok {
        return finalize_gate_decision(
            deps,
            &env,
            &cfg,
            &mut state,
            &proposal,
            false,
            REJECTED_NO_MANDATE,
            Some(recomputed_delta),
        );
    }

    finalize_gate_decision(
        deps,
        &env,
        &cfg,
        &mut state,
        &proposal,
        true,
        AUTHORIZED_FOR_INTEGRATION,
        Some(recomputed_delta),
    )
}

fn verify_quorum_signatures(
    api: &dyn Api,
    config: &Config,
    digest: &[u8; 32],
    signatures: &[ValidatorSignature],
) -> Result<(), ContractError> {
    let mut seen_pubkeys: Vec<&[u8]> = Vec::with_capacity(signatures.len());
    let mut valid_count: u32 = 0;

    for sig in signatures {
        if sig.pubkey.len() != 32 {
            return Err(ContractError::InvalidSignerPubkey {});
        }
        let is_authorized = config
            .validator_pubkeys
            .iter()
            .any(|k| k.as_slice() == sig.pubkey.as_slice());
        if !is_authorized {
            return Err(ContractError::UnauthorizedSigner {});
        }
        if seen_pubkeys
            .iter()
            .any(|prev| *prev == sig.pubkey.as_slice())
        {
            return Err(ContractError::DuplicateSigner {});
        }
        if sig.signature.len() != 64 {
            return Err(ContractError::InvalidSignature {});
        }
        let verified = api
            .ed25519_verify(digest, sig.signature.as_slice(), sig.pubkey.as_slice())
            .unwrap_or(false);
        if !verified {
            return Err(ContractError::InvalidSignature {});
        }
        seen_pubkeys.push(sig.pubkey.as_slice());
        valid_count = valid_count.saturating_add(1);
    }

    if valid_count < config.quorum_threshold {
        return Err(ContractError::InsufficientQuorum {
            required: config.quorum_threshold,
            provided: valid_count,
        });
    }

    Ok(())
}

fn lookup_revoked_candidate(
    storage: &dyn Storage,
    raw: &str,
) -> StdResult<Option<SkillRevocationEvent>> {
    let key = canonical_skill_key(raw);
    if !key.is_empty() {
        if let Some(ev) = REVOKED_SKILLS.may_load(storage, key.as_str())? {
            return Ok(Some(ev));
        }
    }
    let trimmed = raw.trim();
    if trimmed
        .get(..6)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("skill:"))
    {
        let stripped_key = canonical_skill_key(&trimmed[6..]);
        if !stripped_key.is_empty() {
            return REVOKED_SKILLS.may_load(storage, stripped_key.as_str());
        }
    }
    Ok(None)
}

fn find_revoked_skill_for_proposal(
    storage: &dyn Storage,
    proposal: &GateProposalMsg,
) -> StdResult<Option<SkillRevocationEvent>> {
    if let Some(ev) = lookup_revoked_candidate(storage, &proposal.target_scope)? {
        return Ok(Some(ev));
    }
    lookup_revoked_candidate(storage, &proposal.new_model_id)
}

fn execute_sync_emergency_skill_revocation(
    deps: DepsMut,
    env: Env,
    event: SkillRevocationEvent,
    signatures: Vec<ValidatorSignature>,
) -> Result<Response, ContractError> {
    let config = CONFIG.load(deps.storage)?;

    let skill_key = canonical_skill_key(&event.skill_id);
    if skill_key.is_empty() {
        return Err(ContractError::Std(StdError::generic_err(
            "REJECTED_INVALID_SKILL_REVOCATION: skill_id não pode ser vazio",
        )));
    }

    let tx_trimmed = event.evm_tx_hash.trim();
    let Some(tx_hash_bytes) = (tx_trimmed.starts_with("0x") || tx_trimmed.starts_with("0X"))
        .then(|| parse_hash32_hex(tx_trimmed))
        .flatten()
    else {
        return Err(ContractError::Std(StdError::generic_err(
            "REJECTED_INVALID_SKILL_REVOCATION: evm_tx_hash deve ser hash hex de 32 bytes com prefixo 0x",
        )));
    };
    let normalized_tx_hash = format!("0x{}", hex_encode(&tx_hash_bytes));

    if event.revoked_at == 0
        || event.revoked_at.checked_add(EMERGENCY_REVOKE_TIMELOCK_SECS)
            != Some(event.timelock_until)
    {
        return Err(ContractError::Std(StdError::generic_err(
            "REJECTED_INVALID_SKILL_REVOCATION: timelock_until deve corresponder a revoked_at + 48h (172800s)",
        )));
    }

    let normalized_event = SkillRevocationEvent {
        skill_id: skill_key.clone(),
        revoked_at: event.revoked_at,
        timelock_until: event.timelock_until,
        evm_tx_hash: normalized_tx_hash.clone(),
    };

    let digest = compute_skill_revocation_digest(
        config.evm_hub_chain_id,
        &config.evm_hub_contract,
        &env.block.chain_id,
        &normalized_event,
    );
    verify_quorum_signatures(deps.api, &config, &digest, &signatures)?;

    if REVOKED_SKILLS
        .may_load(deps.storage, skill_key.as_str())?
        .is_some()
    {
        return Err(ContractError::Std(StdError::generic_err(
            "REJECTED_REVOKED_SKILL: revogação emergencial já registrada para esta skill",
        )));
    }

    REVOKED_SKILLS.save(deps.storage, skill_key.as_str(), &normalized_event)?;

    let digest_hex = format!("0x{}", hex_encode(&digest));
    let revoke_event = Event::new("arkhe_evm_skill_revoked")
        .add_attribute("skill_id", &skill_key)
        .add_attribute("revoked_at", normalized_event.revoked_at.to_string())
        .add_attribute(
            "timelock_until",
            normalized_event.timelock_until.to_string(),
        )
        .add_attribute("evm_tx_hash", &normalized_tx_hash)
        .add_attribute("revocation_digest", &digest_hex);

    Ok(Response::new()
        .add_attribute("action", "sync_emergency_skill_revocation")
        .add_attribute("skill_id", skill_key)
        .add_attribute("revoked_at", normalized_event.revoked_at.to_string())
        .add_attribute(
            "timelock_until",
            normalized_event.timelock_until.to_string(),
        )
        .add_attribute("evm_tx_hash", normalized_tx_hash)
        .add_attribute("revocation_digest", digest_hex)
        .add_event(revoke_event))
}

fn execute_sync_evm_snapshot(
    deps: DepsMut,
    env: Env,
    snapshot: EvmGovernanceSnapshot,
    signatures: Vec<ValidatorSignature>,
) -> Result<Response, ContractError> {
    let config = CONFIG.load(deps.storage)?;
    let mut state = MIRROR_STATE.load(deps.storage)?;

    // 1. Validação estrita de domínio (chainId do hub EVM, contrato hub e cadeia CosmWasm destino).
    if snapshot.evm_hub_chain_id != config.evm_hub_chain_id {
        return Err(ContractError::OutOfDomainSnapshot {
            reason: format!(
                "evm_hub_chain_id divergente: esperado {}, recebido {}",
                config.evm_hub_chain_id, snapshot.evm_hub_chain_id
            ),
        });
    }

    let snapshot_hub = normalize_evm_address(&snapshot.evm_hub_contract).map_err(|_| {
        ContractError::OutOfDomainSnapshot {
            reason: "endereço evm_hub_contract malformado".to_string(),
        }
    })?;
    if snapshot_hub != config.evm_hub_contract {
        return Err(ContractError::OutOfDomainSnapshot {
            reason: format!(
                "evm_hub_contract divergente: esperado {}, recebido {}",
                config.evm_hub_contract, snapshot_hub
            ),
        });
    }

    if snapshot.target_chain_id != env.block.chain_id {
        return Err(ContractError::OutOfDomainSnapshot {
            reason: format!(
                "target_chain_id divergente: esperado {}, recebido {}",
                env.block.chain_id, snapshot.target_chain_id
            ),
        });
    }

    // 2. Monotonicidade de nonce e janela de validade.
    if snapshot.snapshot_nonce <= state.last_snapshot_nonce {
        return Err(ContractError::StaleSnapshotNonce {
            last: state.last_snapshot_nonce,
            received: snapshot.snapshot_nonce,
        });
    }

    let now = env.block.time.seconds();
    if snapshot.expires_at <= now || snapshot.issued_at > snapshot.expires_at {
        return Err(ContractError::ExpiredSnapshot {
            expires_at: snapshot.expires_at,
            now,
        });
    }

    let normalized_model_addr = normalize_evm_address(&snapshot.active_model_address)?;

    // 3. Verificação criptográfica Ed25519 em quórum M-de-N sobre o digest canônico.
    let digest = compute_snapshot_digest(&snapshot);
    verify_quorum_signatures(deps.api, &config, &digest, &signatures)?;

    // 4. Atualiza estado espelhado e registra entrada append-only no ledger local.
    let seq = state.ledger_length;
    let digest_hex = format!("0x{}", hex_encode(&digest));
    let entry = MirrorLedgerEntry {
        sequence: seq,
        snapshot_nonce: snapshot.snapshot_nonce,
        proposal_id: snapshot.proposal_id.clone(),
        model_name: snapshot.model_name.clone(),
        model_version: snapshot.model_version.clone(),
        active_model_id: snapshot.active_model_id.clone(),
        active_model_address: normalized_model_addr.clone(),
        active_model_hash: snapshot.active_model_hash.clone(),
        proof_hash: snapshot.proof_hash.clone(),
        evm_block_number: snapshot.evm_block_number,
        snapshot_digest_hex: digest_hex.clone(),
    };
    LEDGER.save(deps.storage, seq, &entry)?;

    state.active_model_id = snapshot.active_model_id.clone();
    state.active_model_address = normalized_model_addr;
    state.active_model_hash = snapshot.active_model_hash;
    state.last_snapshot_nonce = snapshot.snapshot_nonce;
    state.last_evm_block_number = snapshot.evm_block_number;
    state.ledger_length = seq.saturating_add(1);
    MIRROR_STATE.save(deps.storage, &state)?;

    Ok(Response::new()
        .add_attribute("action", "sync_evm_snapshot")
        .add_attribute("snapshot_nonce", snapshot.snapshot_nonce.to_string())
        .add_attribute("active_model_id", snapshot.active_model_id)
        .add_attribute("snapshot_digest", digest_hex))
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn query(deps: Deps, env: Env, msg: QueryMsg) -> StdResult<Binary> {
    match msg {
        QueryMsg::GetConfig {} => {
            let cfg = CONFIG.load(deps.storage)?;
            to_json_binary(&ConfigResponse {
                evm_hub_chain_id: cfg.evm_hub_chain_id,
                evm_hub_contract: cfg.evm_hub_contract,
                validator_pubkeys: cfg.validator_pubkeys,
                quorum_threshold: cfg.quorum_threshold,
            })
        }
        QueryMsg::GetState {} => {
            let st = MIRROR_STATE.load(deps.storage)?;
            to_json_binary(&StateResponse {
                active_model_id: st.active_model_id,
                active_model_address: st.active_model_address,
                active_model_hash: st.active_model_hash,
                last_snapshot_nonce: st.last_snapshot_nonce,
                last_evm_block_number: st.last_evm_block_number,
                ledger_length: st.ledger_length,
            })
        }
        QueryMsg::GetLedgerLength {} => {
            let st = MIRROR_STATE.load(deps.storage)?;
            to_json_binary(&LedgerLengthResponse {
                length: st.ledger_length,
            })
        }
        QueryMsg::GetLedgerEntry { sequence } => {
            let entry = LEDGER.may_load(deps.storage, sequence)?;
            to_json_binary(&LedgerEntryResponse { entry })
        }
        QueryMsg::GetGatePolicy {} => {
            let cfg = GATE_CONFIG.load(deps.storage)?;
            to_json_binary(&GatePolicyResponse {
                policy: cfg.policy,
                policy_hash: cfg.policy_hash,
                dao_dao_authority: cfg.dao_dao_authority.map(|a| a.into_string()),
                agents_dao_authority: cfg.agents_dao_authority.map(|a| a.into_string()),
                enforce_uni7_pilot: cfg.enforce_uni7_pilot,
            })
        }
        QueryMsg::GetGateState {} => {
            let st = GATE_STATE.load(deps.storage)?;
            to_json_binary(&GateStateResponse {
                active_model_hash: st.active_model_hash,
                cumulative_delta_norm: st.cumulative_delta_norm,
                gate_ledger_length: st.gate_ledger_length,
                bridge_nonce: st.bridge_nonce,
            })
        }
        QueryMsg::GetGateLedgerEntry { sequence } => {
            let entry = GATE_LEDGER.may_load(deps.storage, sequence)?;
            to_json_binary(&GateLedgerEntryResponse { entry })
        }
        QueryMsg::GetMandate { proposal_id } => {
            let mandate = MANDATES.may_load(deps.storage, proposal_id.as_str())?;
            to_json_binary(&MandateResponse { mandate })
        }
        QueryMsg::GetRevokedSkill { skill_id } => {
            let key = canonical_skill_key(&skill_id);
            let revocation = REVOKED_SKILLS.may_load(deps.storage, key.as_str())?;
            let now = env.block.time.seconds();
            let (is_revoked, pending_reconciliation) = match &revocation {
                Some(ev) => (true, now < ev.timelock_until),
                None => (false, false),
            };
            to_json_binary(&RevokedSkillResponse {
                revocation,
                is_revoked,
                pending_reconciliation,
            })
        }
    }
}
