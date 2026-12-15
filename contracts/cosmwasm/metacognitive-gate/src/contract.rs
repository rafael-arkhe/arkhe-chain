#[cfg(not(feature = "library"))]
use cosmwasm_std::entry_point;
use cosmwasm_std::{to_json_binary, Binary, Deps, DepsMut, Env, MessageInfo, Response, StdResult};
use cw2::set_contract_version;
use sha2::{Digest, Sha256};

use crate::error::ContractError;
use crate::msg::{
    ConfigResponse, EvmGovernanceSnapshot, ExecuteMsg, GateLedgerEntryResponse, GatePolicyMsg,
    GatePolicyResponse, GateStateResponse, InstantiateMsg, LedgerEntryResponse,
    LedgerLengthResponse, MandateResponse, MirrorLedgerEntry, QueryMsg, StateResponse,
    FIXED_POINT_SCALE,
};
use crate::state::{
    Config, GateConfig, GateRuntimeState, MirrorState, CONFIG, GATE_CONFIG, GATE_LEDGER,
    GATE_STATE, LEDGER, MANDATES, MIRROR_STATE,
};

const CONTRACT_NAME: &str = "crates.io:metacognitive-gate";
const CONTRACT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Separador de domínio canônico para snapshots assinados emitidos pelo hub EVM.
pub const SNAPSHOT_DOMAIN_PREFIX: &str = "ARKHE-EVM-HUB-METACOGNITIVE-SNAPSHOT-V1";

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
    if msg.hub_signer_pubkey.len() != 32 {
        return Err(ContractError::InvalidSignerPubkey {});
    }
    let normalized_hub = normalize_evm_address(&msg.evm_hub_contract)?;
    let normalized_initial_model = normalize_evm_address(&msg.initial_model_address)?;

    set_contract_version(deps.storage, CONTRACT_NAME, CONTRACT_VERSION)?;

    CONFIG.save(
        deps.storage,
        &Config {
            evm_hub_chain_id: msg.evm_hub_chain_id,
            evm_hub_contract: normalized_hub.clone(),
            hub_signer_pubkey: msg.hub_signer_pubkey,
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

    GATE_CONFIG.save(
        deps.storage,
        &GateConfig {
            policy,
            policy_hash: String::new(),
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
            signature,
        } => execute_sync_evm_snapshot(deps, env, snapshot, signature),
        ExecuteMsg::ApproveMandateByDaoDao { .. }
        | ExecuteMsg::ApproveMandateByAgentsDao { .. }
        | ExecuteMsg::RevokeMandate { .. }
        | ExecuteMsg::EvaluateAndPromote { .. } => Err(ContractError::Unauthorized {}),
    }
}

fn execute_sync_evm_snapshot(
    deps: DepsMut,
    env: Env,
    snapshot: EvmGovernanceSnapshot,
    signature: Binary,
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

    // 3. Verificação criptográfica Ed25519 do snapshot sobre o digest canônico.
    if signature.len() != 64 {
        return Err(ContractError::InvalidSignature {});
    }
    let digest = compute_snapshot_digest(&snapshot);
    let verified = deps
        .api
        .ed25519_verify(
            &digest,
            signature.as_slice(),
            config.hub_signer_pubkey.as_slice(),
        )
        .unwrap_or(false);
    if !verified {
        return Err(ContractError::InvalidSignature {});
    }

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
pub fn query(deps: Deps, _env: Env, msg: QueryMsg) -> StdResult<Binary> {
    match msg {
        QueryMsg::GetConfig {} => {
            let cfg = CONFIG.load(deps.storage)?;
            to_json_binary(&ConfigResponse {
                evm_hub_chain_id: cfg.evm_hub_chain_id,
                evm_hub_contract: cfg.evm_hub_contract,
                hub_signer_pubkey: cfg.hub_signer_pubkey,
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
    }
}
