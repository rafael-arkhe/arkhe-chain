#[cfg(not(feature = "library"))]
use cosmwasm_std::entry_point;
use cosmwasm_std::{
    to_json_binary, Binary, Deps, DepsMut, Env, Event, MessageInfo, Response, StdResult,
};
use cw2::set_contract_version;
use sha2::{Digest, Sha256};

use crate::error::ContractError;
use crate::msg::{
    AgentGovernanceContextResponse, AgentRegistryQuery, AgentRegistryResponse, ConfigResponse,
    CrossChainPayloadResponse, CrossChainPromotionPayload, DaoMandateQuery, DaoMandateResponse,
    ExecuteMsg, GateDecision, InstantiateMsg, LedgerEntry, LedgerEntryResponse,
    LedgerLengthResponse, QueryMsg, StateResponse, TaskLedgerEscrowQuery, TaskLedgerEscrowResponse,
    TransitionProposal,
};
use crate::state::{
    Config, GateState, APPROVED_TRANSITIONS, BRIDGE_MESSAGES, CONFIG, CONSUMED_PROPOSALS,
    GATE_STATE, LEDGER, REGISTERED_MODEL_IDS, SUPERSEDED_HASHES,
};

const CONTRACT_NAME: &str = "crates.io:arkhe-metacognitive-gate";
const CONTRACT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Escala de ponto fixo em paridade exata com `MetacognitiveGate.sol` (`1e6`).
pub const FIXED_POINT_SCALE: u64 = 1_000_000;

/// Cadeia piloto permitida (rejeita `juno-1` e qualquer outra rede).
pub const PILOT_CHAIN_ID: &str = "uni-7";

/// `codeId` verificado do contrato `agent-registry` na testnet Juno `uni-7`.
pub const PILOT_AGENT_REGISTRY_CODE_ID: u64 = 69;

// Códigos canônicos de decisão em paridade com `ReasonCodes.sol`.
pub const STATUS_AUTHORIZED_FOR_INTEGRATION: &str = "AUTHORIZED_FOR_INTEGRATION";
pub const STATUS_REJECTED_NO_MANDATE: &str = "REJECTED_NO_MANDATE";
pub const STATUS_REJECTED_UNAUTHORIZED_SIGNER: &str = "REJECTED_UNAUTHORIZED_SIGNER";
pub const STATUS_REJECTED_INVALID_METRICS: &str = "REJECTED_INVALID_METRICS";
pub const STATUS_REJECTED_AUTHORITY_VIOLATION: &str = "REJECTED_AUTHORITY_VIOLATION";
pub const STATUS_REJECTED_APPROVAL_REPLAY: &str = "REJECTED_APPROVAL_REPLAY";
pub const STATUS_REJECTED_FALSIFIED_METRICS: &str = "REJECTED_FALSIFIED_METRICS";
pub const STATUS_REJECTED_STALE_PREDECESSOR: &str = "REJECTED_STALE_PREDECESSOR";
pub const STATUS_REJECTED_DELTA_NORM_VIOLATION: &str = "REJECTED_DELTA_NORM_VIOLATION";
pub const STATUS_REJECTED_BUDGET_EXHAUSTED: &str = "REJECTED_BUDGET_EXHAUSTED";
pub const STATUS_REJECTED_CATASTROPHIC_FORGETTING_RISK: &str =
    "REJECTED_CATASTROPHIC_FORGETTING_RISK";
pub const STATUS_REJECTED_CUMULATIVE_BUDGET_EXCEEDED: &str = "REJECTED_CUMULATIVE_BUDGET_EXCEEDED";

/// Tokens proibidos de automodificação (MG-6), em paridade exata com `MetacognitiveGate.sol:L206-L219`.
const FORBIDDEN_SCOPE_TOKENS: [&str; 7] = [
    "gate",
    "policy",
    "authority",
    "ethics",
    "ledger",
    "metacognitive",
    "self_model.limits",
];

/// Verifica se `scope` contém tokens proibidos de automodificação (MG-6).
pub fn is_forbidden_scope(scope: &str) -> bool {
    let lowered = scope.trim().to_ascii_lowercase();
    if lowered.is_empty() {
        return true;
    }
    FORBIDDEN_SCOPE_TOKENS
        .iter()
        .any(|token| lowered.contains(token))
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(66);
    out.push_str("0x");
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn is_valid_evm_address(addr: &str) -> bool {
    let stripped = addr
        .strip_prefix("0x")
        .or_else(|| addr.strip_prefix("0X"))
        .unwrap_or("");
    if stripped.len() != 40 || !stripped.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    // Rejeita endereço zero (0x000...000).
    stripped.bytes().any(|b| b != b'0')
}

fn is_non_zero_identifier(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some(hex_body) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        if hex_body.is_empty() || !hex_body.bytes().any(|b| b != b'0') {
            return false;
        }
    }
    true
}

fn enforce_configured_chain(chain_id: &str, env_chain_id: &str) -> Result<(), ContractError> {
    if chain_id.trim().is_empty() {
        return Err(ContractError::UnsupportedChain {
            chain_id: chain_id.to_string(),
        });
    }
    if !env_chain_id.trim().is_empty() && chain_id != env_chain_id {
        return Err(ContractError::UnsupportedChain {
            chain_id: chain_id.to_string(),
        });
    }
    Ok(())
}

fn verify_agent_registry_code_id(
    deps: Deps,
    agent_registry_addr: &str,
    expected_code_id: u64,
) -> Result<(), ContractError> {
    if expected_code_id == 0 {
        return Err(ContractError::UnverifiedAgentRegistryCodeId {
            expected: 1,
            actual: 0,
        });
    }
    let info = deps.querier.query_wasm_contract_info(agent_registry_addr)?;
    if info.code_id != expected_code_id {
        return Err(ContractError::UnverifiedAgentRegistryCodeId {
            expected: expected_code_id,
            actual: info.code_id,
        });
    }
    Ok(())
}

/// Calcula o digest canônico SHA-256 compartilhado entre Solidity, Stylus e CosmWasm
/// para validação dos vetores dourados cross-VM.
pub fn compute_cross_vm_decision_digest(
    proposal_id: &str,
    target_scope: &str,
    recomputed_delta_norm: u64,
    budget_ratio: u64,
    forgetting_estimate: u64,
    approved: bool,
    status: &str,
) -> String {
    let payload = format!(
        "ARKHE_CROSS_VM_GATE_DECISION_V1|{proposal_id}|{target_scope}|{recomputed_delta_norm}|{budget_ratio}|{forgetting_estimate}|{approved}|{status}"
    );
    sha256_hex(payload.as_bytes())
}

fn compute_policy_hash(msg: &InstantiateMsg) -> String {
    let payload = format!(
        "ARKHE_METACOGNITIVE_GATE_CW_V1|{}|{}|{}|{}|{}|{}|{}",
        msg.chain_id,
        msg.policy.max_delta_norm,
        msg.policy.max_budget_ratio,
        msg.policy.max_forgetting_tolerance,
        msg.policy.max_cumulative_delta_norm,
        msg.policy.delta_tolerance,
        msg.allowed_scopes.join(",")
    );
    sha256_hex(payload.as_bytes())
}

fn compute_proof_hash(
    policy_hash: &str,
    sequence: u64,
    proposal: &TransitionProposal,
    cumulative_delta_norm: u64,
    approved: bool,
    status: &str,
) -> String {
    let payload = format!(
        "{policy_hash}|{sequence}|{}|{}|{}|{}|{}|{}|{}|{cumulative_delta_norm}|{approved}|{status}",
        proposal.proposal_id,
        proposal.new_model_id,
        proposal.new_model_address,
        proposal.target_scope,
        proposal.model_hash_before,
        proposal.model_hash_after,
        proposal.recomputed_delta_norm,
    );
    sha256_hex(payload.as_bytes())
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn instantiate(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    msg: InstantiateMsg,
) -> Result<Response, ContractError> {
    if !info.funds.is_empty() {
        return Err(ContractError::UnexpectedFunds {});
    }

    // Guarda estrita de escopo piloto: aceita apenas `uni-7` (rejeita `juno-1` e quaisquer outras redes).
    enforce_configured_chain(&msg.chain_id, &env.block.chain_id)?;

    if msg.target_evm_chain_id == 0 {
        return Err(ContractError::InvalidBridgeTarget {
            reason: "target_evm_chain_id deve ser maior que zero".to_string(),
        });
    }
    if !is_valid_evm_address(&msg.target_evm_bridge_receiver) {
        return Err(ContractError::InvalidBridgeTarget {
            reason: "target_evm_bridge_receiver deve ser um endereço EVM de 20 bytes não nulo"
                .to_string(),
        });
    }
    if msg.allowed_scopes.is_empty() {
        return Err(ContractError::EmptyAllowedScopes {});
    }
    for scope in &msg.allowed_scopes {
        if is_forbidden_scope(scope) {
            return Err(ContractError::ForbiddenScope {
                scope: scope.clone(),
            });
        }
    }

    let daodao_addr = deps.api.addr_validate(&msg.daodao_addr)?;
    let agents_dao_addr = deps.api.addr_validate(&msg.agents_dao_addr)?;
    let agent_registry_addr = deps.api.addr_validate(&msg.agent_registry_addr)?;
    let task_ledger_escrow_addr = deps.api.addr_validate(&msg.task_ledger_escrow_addr)?;

    // Verifica que `agent-registry` está estritamente fixado em `codeId 69`.
    verify_agent_registry_code_id(
        deps.as_ref(),
        agent_registry_addr.as_str(),
        msg.agent_registry_code_id,
    )?;

    set_contract_version(deps.storage, CONTRACT_NAME, CONTRACT_VERSION)?;

    let policy_hash = compute_policy_hash(&msg);
    let config = Config {
        chain_id: msg.chain_id,
        daodao_addr,
        agents_dao_addr,
        agent_registry_addr,
        agent_registry_code_id: msg.agent_registry_code_id,
        task_ledger_escrow_addr,
        target_evm_chain_id: msg.target_evm_chain_id,
        target_evm_bridge_receiver: msg.target_evm_bridge_receiver,
        policy: msg.policy,
        allowed_scopes: msg.allowed_scopes,
        policy_hash,
        min_agent_trust_score: msg.min_agent_trust_score,
        min_escrow_amount: msg.min_escrow_amount,
    };

    let state = GateState {
        active_model_hash: msg.initial_model_hash,
        cumulative_delta_norm: 0,
        ledger_length: 0,
        last_bridge_nonce: 0,
    };

    CONFIG.save(deps.storage, &config)?;
    GATE_STATE.save(deps.storage, &state)?;

    Ok(Response::new()
        .add_attribute("action", "instantiate")
        .add_attribute("chain_id", &config.chain_id)
        .add_attribute(
            "agent_registry_code_id",
            config.agent_registry_code_id.to_string(),
        ))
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
        ExecuteMsg::EvaluateAndPromote { proposal } => {
            execute_evaluate_and_promote(deps, env, proposal)
        }
    }
}

fn query_dao_mandate(
    deps: Deps,
    dao_addr: &str,
    proposal_id: &str,
    model_hash_after: &str,
    now_secs: u64,
) -> Option<u64> {
    let resp: DaoMandateResponse = deps
        .querier
        .query_wasm_smart(
            dao_addr,
            &DaoMandateQuery::GetMandate {
                proposal_id: proposal_id.to_string(),
                model_hash_after: model_hash_after.to_string(),
            },
        )
        .ok()?;

    if !resp.active
        || resp.revoked
        || resp.expires_at <= now_secs
        || resp.proposal_id != proposal_id
        || resp.model_hash_after != model_hash_after
    {
        return None;
    }

    Some(resp.expires_at)
}

fn finalize_rejection(
    deps: DepsMut,
    config: &Config,
    state: &mut GateState,
    proposal: &TransitionProposal,
    status: &str,
) -> Result<Response, ContractError> {
    let sequence = state.ledger_length;
    let proof_hash = compute_proof_hash(
        &config.policy_hash,
        sequence,
        proposal,
        state.cumulative_delta_norm,
        false,
        status,
    );

    let entry = LedgerEntry {
        sequence,
        proposal_id: proposal.proposal_id.clone(),
        new_model_id: proposal.new_model_id.clone(),
        target_scope: proposal.target_scope.clone(),
        model_hash_before: proposal.model_hash_before.clone(),
        model_hash_after: proposal.model_hash_after.clone(),
        recomputed_delta_norm: proposal.recomputed_delta_norm,
        approved: false,
        status: status.to_string(),
        proof_hash: proof_hash.clone(),
    };
    LEDGER.save(deps.storage, sequence, &entry)?;
    state.ledger_length = sequence + 1;
    GATE_STATE.save(deps.storage, state)?;

    let decision = GateDecision {
        approved: false,
        status: status.to_string(),
        recomputed_delta_norm: proposal.recomputed_delta_norm,
        model_hash_after: proposal.model_hash_after.clone(),
        proof_hash: proof_hash.clone(),
        bridge_nonce: None,
    };

    Ok(Response::new()
        .set_data(to_json_binary(&decision)?)
        .add_attribute("action", "evaluate_and_promote")
        .add_attribute("approved", "false")
        .add_attribute("status", status)
        .add_attribute("proposal_id", &proposal.proposal_id)
        .add_attribute("proof_hash", &proof_hash))
}

fn execute_evaluate_and_promote(
    deps: DepsMut,
    env: Env,
    proposal: TransitionProposal,
) -> Result<Response, ContractError> {
    let config = CONFIG.load(deps.storage)?;
    let mut state = GATE_STATE.load(deps.storage)?;

    // 0. Guarda estrita de escopo piloto (`uni-7` e `agent-registry` `codeId 69`).
    enforce_configured_chain(&config.chain_id, &env.block.chain_id)?;
    verify_agent_registry_code_id(
        deps.as_ref(),
        config.agent_registry_addr.as_str(),
        config.agent_registry_code_id,
    )?;

    let now_secs = env.block.time.seconds();

    // 1. Consulta nativa on-chain de mandato duplo (DAODAO + Agents DAO) para `(proposal_id, model_hash_after)`.
    let daodao_expiry = query_dao_mandate(
        deps.as_ref(),
        config.daodao_addr.as_str(),
        &proposal.proposal_id,
        &proposal.model_hash_after,
        now_secs,
    );
    let agents_dao_expiry = query_dao_mandate(
        deps.as_ref(),
        config.agents_dao_addr.as_str(),
        &proposal.proposal_id,
        &proposal.model_hash_after,
        now_secs,
    );

    let mandate_expires_at = match (daodao_expiry, agents_dao_expiry) {
        (Some(d_exp), Some(a_exp)) => d_exp.min(a_exp),
        _ => {
            return finalize_rejection(
                deps,
                &config,
                &mut state,
                &proposal,
                STATUS_REJECTED_NO_MANDATE,
            );
        }
    };

    // 2. Consultas nativas ao `agent-registry` (`codeId 69`) e `task-ledger`/`escrow` na `uni-7`.
    if !is_non_zero_identifier(&proposal.agent_id) {
        return finalize_rejection(
            deps,
            &config,
            &mut state,
            &proposal,
            STATUS_REJECTED_UNAUTHORIZED_SIGNER,
        );
    }

    let agent_resp: Option<AgentRegistryResponse> = deps
        .querier
        .query_wasm_smart(
            config.agent_registry_addr.as_str(),
            &AgentRegistryQuery::GetAgent {
                agent_id: proposal.agent_id.clone(),
            },
        )
        .ok();
    match agent_resp {
        Some(agent)
            if agent.active
                && !agent.revoked
                && agent.agent_id == proposal.agent_id
                && agent.trust_score >= config.min_agent_trust_score => {}
        _ => {
            return finalize_rejection(
                deps,
                &config,
                &mut state,
                &proposal,
                STATUS_REJECTED_UNAUTHORIZED_SIGNER,
            );
        }
    }

    let escrow_resp: Option<TaskLedgerEscrowResponse> = deps
        .querier
        .query_wasm_smart(
            config.task_ledger_escrow_addr.as_str(),
            &TaskLedgerEscrowQuery::GetEscrowStatus {
                agent_id: proposal.agent_id.clone(),
                proposal_id: proposal.proposal_id.clone(),
            },
        )
        .ok();
    match escrow_resp {
        Some(escrow)
            if escrow.active
                && !escrow.disputed
                && !escrow.slashed
                && escrow.escrow_amount >= config.min_escrow_amount => {}
        _ => {
            return finalize_rejection(
                deps,
                &config,
                &mut state,
                &proposal,
                STATUS_REJECTED_BUDGET_EXHAUSTED,
            );
        }
    }

    // 3. MG-2: validação estrita de identificadores e endereços não nulos.
    if !is_non_zero_identifier(&proposal.proposal_id)
        || !is_non_zero_identifier(&proposal.new_model_id)
        || !is_valid_evm_address(&proposal.new_model_address)
        || !is_non_zero_identifier(&proposal.model_hash_before)
        || !is_non_zero_identifier(&proposal.model_hash_after)
        || proposal.target_scope.trim().is_empty()
        || proposal.model_name.trim().is_empty()
        || proposal.model_version.trim().is_empty()
    {
        return finalize_rejection(
            deps,
            &config,
            &mut state,
            &proposal,
            STATUS_REJECTED_INVALID_METRICS,
        );
    }

    // 4. MG-6: validação de escopo permitido e bloqueio de escopos proibidos.
    if is_forbidden_scope(&proposal.target_scope)
        || !config
            .allowed_scopes
            .iter()
            .any(|s| s == &proposal.target_scope)
    {
        return finalize_rejection(
            deps,
            &config,
            &mut state,
            &proposal,
            STATUS_REJECTED_AUTHORITY_VIOLATION,
        );
    }

    // 5. MG-5: anti-replay de proposal_id, predecessores superados, transições e model_id.
    if CONSUMED_PROPOSALS
        .may_load(deps.storage, &proposal.proposal_id)?
        .unwrap_or(false)
    {
        return finalize_rejection(
            deps,
            &config,
            &mut state,
            &proposal,
            STATUS_REJECTED_APPROVAL_REPLAY,
        );
    }
    if SUPERSEDED_HASHES
        .may_load(deps.storage, &proposal.model_hash_before)?
        .unwrap_or(false)
    {
        return finalize_rejection(
            deps,
            &config,
            &mut state,
            &proposal,
            STATUS_REJECTED_APPROVAL_REPLAY,
        );
    }
    if proposal.model_hash_before != proposal.model_hash_after
        && APPROVED_TRANSITIONS
            .may_load(
                deps.storage,
                (&proposal.model_hash_before, &proposal.model_hash_after),
            )?
            .unwrap_or(false)
    {
        return finalize_rejection(
            deps,
            &config,
            &mut state,
            &proposal,
            STATUS_REJECTED_APPROVAL_REPLAY,
        );
    }
    if REGISTERED_MODEL_IDS
        .may_load(deps.storage, &proposal.new_model_id)?
        .unwrap_or(false)
    {
        return finalize_rejection(
            deps,
            &config,
            &mut state,
            &proposal,
            STATUS_REJECTED_APPROVAL_REPLAY,
        );
    }

    // 6. MG-1: consistência entre delta_norm declarado e recomputado dentro da tolerância.
    let delta_diff = proposal.recomputed_delta_norm.abs_diff(proposal.delta_norm);
    if delta_diff > config.policy.delta_tolerance {
        return finalize_rejection(
            deps,
            &config,
            &mut state,
            &proposal,
            STATUS_REJECTED_FALSIFIED_METRICS,
        );
    }

    // 7. MG-4: vínculo criptográfico ao predecessor ativo (`active_model_hash`).
    if !state.active_model_hash.is_empty() && proposal.model_hash_before != state.active_model_hash
    {
        return finalize_rejection(
            deps,
            &config,
            &mut state,
            &proposal,
            STATUS_REJECTED_STALE_PREDECESSOR,
        );
    }

    // 8. MG-3: contenção individual e cumulativa de delta_norm, orçamento e esquecimento.
    if proposal.recomputed_delta_norm > config.policy.max_delta_norm {
        return finalize_rejection(
            deps,
            &config,
            &mut state,
            &proposal,
            STATUS_REJECTED_DELTA_NORM_VIOLATION,
        );
    }
    if proposal.budget_ratio > config.policy.max_budget_ratio {
        return finalize_rejection(
            deps,
            &config,
            &mut state,
            &proposal,
            STATUS_REJECTED_BUDGET_EXHAUSTED,
        );
    }
    if proposal.forgetting_estimate > config.policy.max_forgetting_tolerance {
        return finalize_rejection(
            deps,
            &config,
            &mut state,
            &proposal,
            STATUS_REJECTED_CATASTROPHIC_FORGETTING_RISK,
        );
    }
    if state
        .cumulative_delta_norm
        .saturating_add(proposal.recomputed_delta_norm)
        > config.policy.max_cumulative_delta_norm
    {
        return finalize_rejection(
            deps,
            &config,
            &mut state,
            &proposal,
            STATUS_REJECTED_CUMULATIVE_BUDGET_EXCEEDED,
        );
    }

    // 9. Aprovação (MG-7): atualiza estado anti-replay, grava ledger e emite payload cross-chain.
    state.cumulative_delta_norm = state
        .cumulative_delta_norm
        .saturating_add(proposal.recomputed_delta_norm);
    CONSUMED_PROPOSALS.save(deps.storage, &proposal.proposal_id, &true)?;
    if proposal.model_hash_before != proposal.model_hash_after {
        SUPERSEDED_HASHES.save(deps.storage, &proposal.model_hash_before, &true)?;
        APPROVED_TRANSITIONS.save(
            deps.storage,
            (&proposal.model_hash_before, &proposal.model_hash_after),
            &true,
        )?;
    }
    REGISTERED_MODEL_IDS.save(deps.storage, &proposal.new_model_id, &true)?;
    state.active_model_hash = proposal.model_hash_after.clone();

    let sequence = state.ledger_length;
    let bridge_nonce = state.last_bridge_nonce + 1;
    let proof_hash = compute_proof_hash(
        &config.policy_hash,
        sequence,
        &proposal,
        state.cumulative_delta_norm,
        true,
        STATUS_AUTHORIZED_FOR_INTEGRATION,
    );

    let entry = LedgerEntry {
        sequence,
        proposal_id: proposal.proposal_id.clone(),
        new_model_id: proposal.new_model_id.clone(),
        target_scope: proposal.target_scope.clone(),
        model_hash_before: proposal.model_hash_before.clone(),
        model_hash_after: proposal.model_hash_after.clone(),
        recomputed_delta_norm: proposal.recomputed_delta_norm,
        approved: true,
        status: STATUS_AUTHORIZED_FOR_INTEGRATION.to_string(),
        proof_hash: proof_hash.clone(),
    };
    LEDGER.save(deps.storage, sequence, &entry)?;

    let bridge_payload = CrossChainPromotionPayload {
        source_chain_id: config.chain_id.clone(),
        source_contract: env.contract.address.to_string(),
        target_evm_chain_id: config.target_evm_chain_id,
        target_evm_bridge_receiver: config.target_evm_bridge_receiver.clone(),
        bridge_nonce,
        proposal_id: proposal.proposal_id.clone(),
        model_name: proposal.model_name.clone(),
        model_version: proposal.model_version.clone(),
        new_model_id: proposal.new_model_id.clone(),
        new_model_address: proposal.new_model_address.clone(),
        model_hash_before: proposal.model_hash_before.clone(),
        model_hash_after: proposal.model_hash_after.clone(),
        proof_hash: proof_hash.clone(),
        mandate_expires_at,
        daodao_mandate_active: true,
        agents_dao_mandate_active: true,
        pin_version: proposal.pin_version,
    };
    BRIDGE_MESSAGES.save(deps.storage, bridge_nonce, &bridge_payload)?;

    state.ledger_length = sequence + 1;
    state.last_bridge_nonce = bridge_nonce;
    GATE_STATE.save(deps.storage, &state)?;

    let decision = GateDecision {
        approved: true,
        status: STATUS_AUTHORIZED_FOR_INTEGRATION.to_string(),
        recomputed_delta_norm: proposal.recomputed_delta_norm,
        model_hash_after: proposal.model_hash_after.clone(),
        proof_hash: proof_hash.clone(),
        bridge_nonce: Some(bridge_nonce),
    };

    let bridge_event = Event::new("arkhe_cross_chain_promote")
        .add_attribute("source_chain_id", &bridge_payload.source_chain_id)
        .add_attribute("source_contract", &bridge_payload.source_contract)
        .add_attribute(
            "target_evm_chain_id",
            bridge_payload.target_evm_chain_id.to_string(),
        )
        .add_attribute(
            "target_evm_bridge_receiver",
            &bridge_payload.target_evm_bridge_receiver,
        )
        .add_attribute("bridge_nonce", bridge_nonce.to_string())
        .add_attribute("proposal_id", &bridge_payload.proposal_id)
        .add_attribute("model_name", &bridge_payload.model_name)
        .add_attribute("model_version", &bridge_payload.model_version)
        .add_attribute("new_model_id", &bridge_payload.new_model_id)
        .add_attribute("new_model_address", &bridge_payload.new_model_address)
        .add_attribute("model_hash_after", &bridge_payload.model_hash_after)
        .add_attribute("proof_hash", &bridge_payload.proof_hash)
        .add_attribute("mandate_expires_at", mandate_expires_at.to_string());

    Ok(Response::new()
        .set_data(to_json_binary(&decision)?)
        .add_event(bridge_event)
        .add_attribute("action", "evaluate_and_promote")
        .add_attribute("approved", "true")
        .add_attribute("status", STATUS_AUTHORIZED_FOR_INTEGRATION)
        .add_attribute("proposal_id", &proposal.proposal_id)
        .add_attribute("bridge_nonce", bridge_nonce.to_string())
        .add_attribute("proof_hash", &proof_hash))
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn query(deps: Deps, _env: Env, msg: QueryMsg) -> StdResult<Binary> {
    match msg {
        QueryMsg::GetConfig {} => {
            let config = CONFIG.load(deps.storage)?;
            to_json_binary(&ConfigResponse {
                chain_id: config.chain_id,
                daodao_addr: config.daodao_addr.to_string(),
                agents_dao_addr: config.agents_dao_addr.to_string(),
                agent_registry_addr: config.agent_registry_addr.to_string(),
                agent_registry_code_id: config.agent_registry_code_id,
                task_ledger_escrow_addr: config.task_ledger_escrow_addr.to_string(),
                target_evm_chain_id: config.target_evm_chain_id,
                target_evm_bridge_receiver: config.target_evm_bridge_receiver,
                policy: config.policy,
                allowed_scopes: config.allowed_scopes,
                policy_hash: config.policy_hash,
                min_agent_trust_score: config.min_agent_trust_score,
                min_escrow_amount: config.min_escrow_amount,
            })
        }
        QueryMsg::GetState {} => {
            let state = GATE_STATE.load(deps.storage)?;
            to_json_binary(&StateResponse {
                active_model_hash: state.active_model_hash,
                cumulative_delta_norm: state.cumulative_delta_norm,
                ledger_length: state.ledger_length,
                last_bridge_nonce: state.last_bridge_nonce,
            })
        }
        QueryMsg::GetLedgerLength {} => {
            let state = GATE_STATE.load(deps.storage)?;
            to_json_binary(&LedgerLengthResponse {
                length: state.ledger_length,
            })
        }
        QueryMsg::GetLedgerEntry { sequence } => {
            let entry = LEDGER.may_load(deps.storage, sequence)?;
            to_json_binary(&LedgerEntryResponse { entry })
        }
        QueryMsg::GetCrossChainPayload { bridge_nonce } => {
            let payload = BRIDGE_MESSAGES.may_load(deps.storage, bridge_nonce)?;
            to_json_binary(&CrossChainPayloadResponse { payload })
        }
        QueryMsg::QueryAgentGovernanceContext {
            agent_id,
            proposal_id,
        } => {
            let config = CONFIG.load(deps.storage)?;
            let agent: AgentRegistryResponse = deps.querier.query_wasm_smart(
                config.agent_registry_addr.as_str(),
                &AgentRegistryQuery::GetAgent {
                    agent_id: agent_id.clone(),
                },
            )?;
            let escrow: TaskLedgerEscrowResponse = deps.querier.query_wasm_smart(
                config.task_ledger_escrow_addr.as_str(),
                &TaskLedgerEscrowQuery::GetEscrowStatus {
                    agent_id,
                    proposal_id,
                },
            )?;
            to_json_binary(&AgentGovernanceContextResponse { agent, escrow })
        }
    }
}
