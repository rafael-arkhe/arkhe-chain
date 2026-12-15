#[cfg(not(feature = "library"))]
use cosmwasm_std::entry_point;
use cosmwasm_std::{to_json_binary, Binary, Deps, DepsMut, Env, MessageInfo, Response, StdResult};
use cw2::set_contract_version;
use sha2::{Digest, Sha256};

use crate::error::ContractError;
use crate::msg::{
    ConfigResponse, EvmGovernanceSnapshot, ExecuteMsg, InstantiateMsg, LedgerEntryResponse,
    LedgerLengthResponse, MirrorLedgerEntry, QueryMsg, StateResponse, ValidatorSignature,
};
use crate::state::{Config, MirrorState, CONFIG, LEDGER, MIRROR_STATE};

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
            active_model_hash: msg.initial_model_hash,
            last_snapshot_nonce: 0,
            last_evm_block_number: 0,
            ledger_length: 0,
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
    }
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
    let mut seen_pubkeys: Vec<&[u8]> = Vec::with_capacity(signatures.len());
    let mut valid_count: u32 = 0;

    for sig in &signatures {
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
        let verified = deps
            .api
            .ed25519_verify(&digest, sig.signature.as_slice(), sig.pubkey.as_slice())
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
    }
}
