pub use arkhe_cw_secp256k1::{is_low_s, SECP256K1_HALF_N, SECP256K1_N};
use arkhe_cw_secp256k1::{validate_compact_low_s_signature, CompactSignatureError};
#[cfg(not(feature = "library"))]
use cosmwasm_std::entry_point;
use cosmwasm_std::{
    from_json, to_json_binary, Addr, Binary, Deps, DepsMut, Env, MessageInfo, Response, StdResult,
    Storage,
};
use cw2::set_contract_version;
use sha2::{Digest as Sha2Digest, Sha256};
use sha3::Keccak256;

use crate::error::ContractError;
use crate::msg::{
    AnchorStateResponse, AxelarGmpConfigMsg, AxelarReceiptPayload, ConfigResponse, ExecuteMsg,
    InstantiateMsg, IssuerRateLimitResponse, PreregCommitmentResponse, QueryMsg, ReceiptResponse,
    TrustDeclarationResponse,
};
use crate::state::{
    AnchorState, AnchoredReceipt, AxelarGmpConfig, AxelarTrustDeclaration, Config,
    FunctionalEvidenceRef, PreregCommitment, RateLimitConfig, ANCHOR_STATE, CONFIG,
    ISSUER_EPOCH_COUNTS, MMR_PEAKS, PREREG_COMMITMENTS, RECEIPTS, RECEIPTS_BY_SEQUENCE,
    REQUIRED_AXELAR_QUORUM_DENOMINATOR, REQUIRED_AXELAR_QUORUM_NUMERATOR,
    REQUIRED_AXELAR_VALIDATOR_SET_SIZE, REQUIRED_AXELAR_VOTING_MODEL,
};

const CONTRACT_NAME: &str = "crates.io:receipt-anchor";
const CONTRACT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Hash nulo de 32 bytes em hex com prefixo `0x`, compatível com `bytes32(0)` no Solidity.
pub const ZERO_BYTES32_HEX: &str =
    "0x0000000000000000000000000000000000000000000000000000000000000000";

/// Palavras-chave fenomenais proibidas em metadados de ancoragem (disciplina ACAL / `τ`).
const PHENOMENAL_CLAIM_KEYWORDS: &[&str] = &[
    "sentien",
    "sencien",
    "senciênc",
    "qualia",
    "phenomenal",
    "fenomenal",
    "conscious",
    "consciênc",
    "conscienc",
    "subjective_experience",
    "experiência subjetiva",
    "phi_claim",
    "integrated_information",
];

fn reject_phenomenal_metadata(field: &str, value: &str) -> Result<(), ContractError> {
    let lowered = value.to_lowercase();
    for keyword in PHENOMENAL_CLAIM_KEYWORDS {
        if lowered.contains(keyword) {
            return Err(ContractError::UnverifiedEvidence {
                reason: format!(
                    "alegação fenomenal proibida detectada no campo '{field}' (marcador '{keyword}')"
                ),
            });
        }
    }
    Ok(())
}

/// Valida em modo fail-closed a referência estruturada de evidência funcional ACAL e disciplina `τ`
/// (alinhada ao contrato `acal-ipc/v2` em `cognition/arkhe-cognition-bridge/src/acal.rs`).
pub fn validate_functional_evidence(evidence: &FunctionalEvidenceRef) -> Result<(), ContractError> {
    reject_phenomenal_metadata(
        "functional_evidence.evidence_digest",
        &evidence.evidence_digest,
    )?;
    reject_phenomenal_metadata("functional_evidence.provenance", &evidence.provenance)?;
    reject_phenomenal_metadata("functional_evidence.tau_label", &evidence.tau_label)?;
    reject_phenomenal_metadata("functional_evidence.prereg_id", &evidence.prereg_id)?;

    let provenance = evidence.provenance.trim();
    if provenance != "hardware_attested" && provenance != "in_memory_simulation" {
        return Err(ContractError::UnverifiedEvidence {
            reason: format!(
                "provenance inválida '{}'; esperado 'hardware_attested' ou 'in_memory_simulation'",
                evidence.provenance
            ),
        });
    }

    let tau_label = evidence.tau_label.trim();
    if !matches!(
        tau_label,
        "CONFIRMADO" | "REPORTADO" | "DERIVADO" | "HIPÓTESE" | "NÃO ENCONTRADO"
    ) {
        return Err(ContractError::UnverifiedEvidence {
            reason: format!("tau_label inválido '{}'", evidence.tau_label),
        });
    }

    let normalized_digest = normalize_hex(&evidence.evidence_digest);
    if normalized_digest.len() != 64 {
        return Err(ContractError::UnverifiedEvidence {
            reason: format!(
                "evidence_digest deve conter exatamente 32 bytes em hex (64 dígitos); obtido {}",
                normalized_digest.len()
            ),
        });
    }
    let decoded =
        decode_hex(&normalized_digest).map_err(|reason| ContractError::UnverifiedEvidence {
            reason: format!("evidence_digest hexadecimal inválido: {reason}"),
        })?;
    if decoded.len() != 32 || decoded.iter().all(|&b| b == 0) {
        return Err(ContractError::UnverifiedEvidence {
            reason: "evidence_digest não pode ser nulo (32 bytes zero)".to_string(),
        });
    }

    if tau_label == "CONFIRMADO" && provenance != "hardware_attested" {
        return Err(ContractError::UnverifiedEvidence {
            reason: format!(
                "tau_label 'CONFIRMADO' exige provenance 'hardware_attested'; obtido '{provenance}'"
            ),
        });
    }

    if provenance == "in_memory_simulation" && !matches!(tau_label, "DERIVADO" | "HIPÓTESE") {
        return Err(ContractError::UnverifiedEvidence {
            reason: format!(
                "provenance 'in_memory_simulation' permite apenas DERIVADO ou HIPÓTESE; obtido '{tau_label}'"
            ),
        });
    }

    Ok(())
}

/// Valida em modo fail-closed que o recibo de avaliação/benchmark ACAL referencia um compromisso
/// `CommitPrereg` previamente persistido on-chain e com monotonicidade temporal estrita
/// (`committed_at < receipt_timestamp`).
fn validate_prereg_commitment(
    storage: &dyn Storage,
    evidence: &FunctionalEvidenceRef,
    receipt_timestamp: u64,
) -> Result<PreregCommitment, ContractError> {
    let prereg_id = evidence.prereg_id.trim();
    if prereg_id.is_empty() {
        return Err(ContractError::MissingPreregCommitment {
            prereg_id: evidence.prereg_id.clone(),
            reason: "prereg_id não pode ser vazio".to_string(),
        });
    }

    let commitment = PREREG_COMMITMENTS
        .may_load(storage, prereg_id)?
        .ok_or_else(|| ContractError::MissingPreregCommitment {
            prereg_id: prereg_id.to_string(),
            reason: "compromisso CommitPrereg não encontrado on-chain".to_string(),
        })?;

    if commitment.committed_at >= receipt_timestamp {
        return Err(ContractError::MissingPreregCommitment {
            prereg_id: prereg_id.to_string(),
            reason: format!(
                "committed_at ({}) deve ser estritamente anterior a receipt_timestamp ({receipt_timestamp})",
                commitment.committed_at
            ),
        });
    }

    Ok(commitment)
}

struct AnchorReceiptInput {
    source_chain: String,
    receipt_hash: String,
    timestamp: u64,
    emitter_address: String,
    signature: Binary,
    model_id: Option<String>,
    chat_seed: Option<String>,
    axelar_source_address: Option<String>,
    functional_evidence: Option<FunctionalEvidenceRef>,
}

/// Normaliza uma representação textual hexadecimal removendo espaços, prefixo `0x`/`0X` opcional
/// e convertendo para minúsculas.
fn normalize_hex(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    stripped.to_ascii_lowercase()
}

fn encode_hex_0x(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodifica uma string hexadecimal (sem prefixo `0x`) em bytes.
fn decode_hex(hex_str: &str) -> Result<Vec<u8>, String> {
    if hex_str.is_empty() {
        return Err("string hexadecimal vazia".to_string());
    }
    if !hex_str.len().is_multiple_of(2) {
        return Err("comprimento hexadecimal ímpar".to_string());
    }

    let bytes = hex_str.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (pairs, _) = bytes.as_chunks::<2>();
    for chunk in pairs {
        let hi = decode_hex_nibble(chunk[0])?;
        let lo = decode_hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn decode_hex_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(format!(
            "caractere hexadecimal inválido: '{}'",
            byte as char
        )),
    }
}

/// Normaliza e valida uma chave pública secp256k1 em hex (comprimida de 33 bytes ou
/// não comprimida de 65 bytes, prefixo `0x` opcional), retornando `(hex_normalizado, pubkey_bytes)`.
fn decode_emitter_pubkey(raw: &str) -> Result<(String, Vec<u8>), String> {
    let normalized = normalize_hex(raw);
    let pubkey_bytes = decode_hex(&normalized)?;

    let is_compressed =
        pubkey_bytes.len() == 33 && (pubkey_bytes[0] == 0x02 || pubkey_bytes[0] == 0x03);
    let is_uncompressed = pubkey_bytes.len() == 65 && pubkey_bytes[0] == 0x04;

    if !(is_compressed || is_uncompressed) {
        return Err(format!(
            "esperada chave pública secp256k1 comprimida (33 bytes, prefixo 02/03) ou não comprimida (65 bytes, prefixo 04); obtidos {} bytes",
            pubkey_bytes.len()
        ));
    }

    Ok((normalized, pubkey_bytes))
}

/// Valida os limites da assinatura compacta `r || s` antes de `secp256k1_verify`,
/// delegando para a crate compartilhada `arkhe-cw-secp256k1`.
///
/// Retorna `ContractError::HighSSignature` (`REJECTED_HIGH_S_SIGNATURE`) quando `s > SECP256K1_HALF_N`
/// e `ContractError::InvalidSignature` para assinatura malformada ou `r`/`s` nulos.
fn validate_compact_signature_low_s(
    sig: &[u8],
    emitter_address: &str,
) -> Result<(), ContractError> {
    validate_compact_low_s_signature(sig).map_err(|err| match err {
        CompactSignatureError::HighS => ContractError::HighSSignature {
            emitter_address: emitter_address.to_string(),
        },
        other => ContractError::InvalidSignature {
            emitter_address: emitter_address.to_string(),
            reason: other.to_string(),
        },
    })
}

fn validate_rate_limit(cfg: &RateLimitConfig) -> Result<(), ContractError> {
    if cfg.max_receipts_per_epoch == 0 {
        return Err(ContractError::InvalidRateLimit {
            reason: "max_receipts_per_epoch deve ser >= 1".to_string(),
        });
    }
    if cfg.epoch_duration_secs == 0 {
        return Err(ContractError::InvalidRateLimit {
            reason: "epoch_duration_secs deve ser >= 1".to_string(),
        });
    }
    Ok(())
}

/// Valida em modo fail-closed a declaração explícita de confiança Axelar GMP:
/// exatamente 50 validadores, modelo `quadratic_voting` e quórum `2/3`.
pub fn validate_trust_declaration(decl: &AxelarTrustDeclaration) -> Result<(), ContractError> {
    if decl.validator_set_size != REQUIRED_AXELAR_VALIDATOR_SET_SIZE {
        return Err(ContractError::InvalidTrustDeclaration {
            reason: format!(
                "validator_set_size deve ser {REQUIRED_AXELAR_VALIDATOR_SET_SIZE}; obtido {}",
                decl.validator_set_size
            ),
        });
    }
    if decl.voting_model != REQUIRED_AXELAR_VOTING_MODEL {
        return Err(ContractError::InvalidTrustDeclaration {
            reason: format!(
                "voting_model deve ser '{REQUIRED_AXELAR_VOTING_MODEL}'; obtido '{}'",
                decl.voting_model
            ),
        });
    }
    if decl.quorum_numerator != REQUIRED_AXELAR_QUORUM_NUMERATOR
        || decl.quorum_denominator != REQUIRED_AXELAR_QUORUM_DENOMINATOR
    {
        return Err(ContractError::InvalidTrustDeclaration {
            reason: format!(
                "quorum deve ser {REQUIRED_AXELAR_QUORUM_NUMERATOR}/{REQUIRED_AXELAR_QUORUM_DENOMINATOR}; obtido {}/{}",
                decl.quorum_numerator, decl.quorum_denominator
            ),
        });
    }
    if decl.axelar_chain_id.trim().is_empty() {
        return Err(ContractError::InvalidTrustDeclaration {
            reason: "axelar_chain_id não pode ser vazio".to_string(),
        });
    }
    Ok(())
}

fn validate_axelar_config(
    deps: Deps,
    msg: AxelarGmpConfigMsg,
) -> Result<AxelarGmpConfig, ContractError> {
    let ibc_receiver = deps.api.addr_validate(&msg.ibc_receiver)?;
    validate_trust_declaration(&msg.trust_declaration)?;

    let mut allowed_source_chains: Vec<String> =
        Vec::with_capacity(msg.allowed_source_chains.len());
    for raw_chain in msg.allowed_source_chains {
        let normalized = raw_chain.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return Err(ContractError::EmptyField {
                field: "allowed_source_chains".to_string(),
            });
        }
        if !allowed_source_chains.contains(&normalized) {
            allowed_source_chains.push(normalized);
        }
    }
    if allowed_source_chains.is_empty() {
        return Err(ContractError::EmptyField {
            field: "allowed_source_chains".to_string(),
        });
    }

    let mut allowed_source_addresses: Vec<String> =
        Vec::with_capacity(msg.allowed_source_addresses.len());
    for raw_addr in msg.allowed_source_addresses {
        let normalized = normalize_hex(&raw_addr);
        if normalized.is_empty() {
            return Err(ContractError::EmptyField {
                field: "allowed_source_addresses".to_string(),
            });
        }
        if !allowed_source_addresses.contains(&normalized) {
            allowed_source_addresses.push(normalized);
        }
    }
    if allowed_source_addresses.is_empty() {
        return Err(ContractError::EmptyField {
            field: "allowed_source_addresses".to_string(),
        });
    }

    Ok(AxelarGmpConfig {
        ibc_receiver,
        allowed_source_chains,
        allowed_source_addresses,
        trust_declaration: msg.trust_declaration,
    })
}

fn keccak256(bytes: &[u8]) -> [u8; 32] {
    let digest = Keccak256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn keccak256_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(left);
    buf[32..].copy_from_slice(right);
    keccak256(&buf)
}

/// Converte `receipt_hash` em folha de 32 bytes para a MMR compatível com `WormGraphReceiptAnchor.sol`.
///
/// Quando `receipt_hash` representa exatamente 32 bytes em hex (`0x` opcional), usa os 32 bytes
/// diretamente para correspondência bit-a-bit com `bytes32 receiptHash` do contrato Solidity.
/// Para formatos textuais legados (ex.: `"sha256:..."`), aplica `keccak256(receipt_hash.as_bytes())`.
pub fn receipt_hash_to_leaf(receipt_hash: &str) -> [u8; 32] {
    let normalized = normalize_hex(receipt_hash);
    if normalized.len() == 64 {
        if let Ok(decoded) = decode_hex(&normalized) {
            if decoded.len() == 32 {
                let mut leaf = [0u8; 32];
                leaf.copy_from_slice(&decoded);
                return leaf;
            }
        }
    }
    keccak256(receipt_hash.as_bytes())
}

/// Anexa uma folha à MMR determinística usando exatamente o algoritmo de
/// `WormGraphReceiptAnchor.sol::_appendMmrLeaf`.
fn append_mmr_leaf(
    storage: &mut dyn Storage,
    leaf: [u8; 32],
    leaf_index: u64,
    max_peak_height: &mut u8,
) -> StdResult<[u8; 32]> {
    let mut node = leaf;
    let mut height: u8 = 0;
    let mut idx = leaf_index;

    while (idx & 1) == 1 {
        let left_vec = MMR_PEAKS.may_load(storage, height)?.unwrap_or_default();
        let mut left_peak = [0u8; 32];
        if left_vec.len() == 32 {
            left_peak.copy_from_slice(&left_vec);
        }
        MMR_PEAKS.remove(storage, height);
        node = keccak256_pair(&left_peak, &node);
        idx >>= 1;
        height = height.wrapping_add(1);
    }

    MMR_PEAKS.save(storage, height, &node.to_vec())?;
    if height > *max_peak_height {
        *max_peak_height = height;
    }

    let mut root = [0u8; 32];
    let mut has_root = false;
    let mut current = *max_peak_height;
    loop {
        if let Some(peak_vec) = MMR_PEAKS.may_load(storage, current)? {
            if peak_vec.len() == 32 {
                let mut peak = [0u8; 32];
                peak.copy_from_slice(&peak_vec);
                if peak != [0u8; 32] {
                    root = if !has_root {
                        has_root = true;
                        peak
                    } else {
                        keccak256_pair(&root, &peak)
                    };
                }
            }
        }
        if current == 0 {
            break;
        }
        current -= 1;
    }

    Ok(root)
}

fn validate_and_dedup_relayers(
    deps: Deps,
    raw_relayers: Vec<String>,
) -> Result<Vec<Addr>, ContractError> {
    if raw_relayers.is_empty() {
        return Err(ContractError::EmptyAllowlist {});
    }

    let mut allowed_relayers: Vec<Addr> = Vec::with_capacity(raw_relayers.len());
    for raw_relayer in raw_relayers {
        let validated = deps.api.addr_validate(&raw_relayer)?;
        if !allowed_relayers.contains(&validated) {
            allowed_relayers.push(validated);
        }
    }
    Ok(allowed_relayers)
}

fn validate_and_dedup_emitters(raw_emitters: Vec<String>) -> Result<Vec<String>, ContractError> {
    if raw_emitters.is_empty() {
        return Err(ContractError::EmptyEmitterAllowlist {});
    }

    let mut emitter_addresses: Vec<String> = Vec::with_capacity(raw_emitters.len());
    for raw_emitter in raw_emitters {
        let (normalized, _pubkey_bytes) =
            decode_emitter_pubkey(&raw_emitter).map_err(|reason| {
                ContractError::InvalidEmitterPubkey {
                    emitter_address: raw_emitter,
                    reason,
                }
            })?;
        if !emitter_addresses.contains(&normalized) {
            emitter_addresses.push(normalized);
        }
    }
    Ok(emitter_addresses)
}

/// Inicializa o contrato validando `admin`, `allowed_relayers`, `emitter_addresses`,
/// `rate_limit` e `axelar_gmp`.
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn instantiate(
    deps: DepsMut,
    _env: Env,
    _info: MessageInfo,
    msg: InstantiateMsg,
) -> Result<Response, ContractError> {
    set_contract_version(deps.storage, CONTRACT_NAME, CONTRACT_VERSION)?;

    let admin = deps.api.addr_validate(&msg.admin)?;
    let allowed_relayers = validate_and_dedup_relayers(deps.as_ref(), msg.allowed_relayers)?;
    let emitter_addresses = validate_and_dedup_emitters(msg.emitter_addresses)?;

    let rate_limit = msg.rate_limit.unwrap_or_default();
    validate_rate_limit(&rate_limit)?;

    let axelar_gmp = match msg.axelar_gmp {
        Some(axelar_msg) => Some(validate_axelar_config(deps.as_ref(), axelar_msg)?),
        None => None,
    };

    let config = Config {
        admin: admin.clone(),
        allowed_relayers: allowed_relayers.clone(),
        emitter_addresses: emitter_addresses.clone(),
        rate_limit,
        axelar_gmp,
    };
    CONFIG.save(deps.storage, &config)?;

    let initial_state = AnchorState {
        sequence: 0,
        latest_receipt_hash: ZERO_BYTES32_HEX.to_string(),
        mmr_root: ZERO_BYTES32_HEX.to_string(),
        max_peak_height: 0,
    };
    ANCHOR_STATE.save(deps.storage, &initial_state)?;

    Ok(Response::new()
        .add_attribute("action", "instantiate")
        .add_attribute("admin", admin)
        .add_attribute("allowed_relayers_count", allowed_relayers.len().to_string())
        .add_attribute(
            "emitter_addresses_count",
            emitter_addresses.len().to_string(),
        ))
}

/// Ponto de entrada de execução do contrato.
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn execute(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    msg: ExecuteMsg,
) -> Result<Response, ContractError> {
    match msg {
        ExecuteMsg::AnchorReceipt {
            source_chain,
            receipt_hash,
            timestamp,
            emitter_address,
            signature,
            model_id,
            chat_seed,
            functional_evidence,
        } => execute_anchor(
            deps,
            env,
            info,
            AnchorReceiptInput {
                source_chain,
                receipt_hash,
                timestamp,
                emitter_address,
                signature,
                model_id,
                chat_seed,
                axelar_source_address: None,
                functional_evidence,
            },
        ),
        ExecuteMsg::ExecuteAxelarGmp {
            source_chain,
            source_address,
            payload,
        } => execute_axelar_gmp(deps, env, info, source_chain, source_address, payload),
        ExecuteMsg::CommitPrereg {
            prereg_id,
            protocol_hash,
            seed_count,
        } => execute_commit_prereg(deps, env, info, prereg_id, protocol_hash, seed_count),
        ExecuteMsg::UpdateAllowedRelayers { allowed_relayers } => {
            execute_update_allowed_relayers(deps, info, allowed_relayers)
        }
        ExecuteMsg::UpdateEmitterAddresses { emitter_addresses } => {
            execute_update_emitter_addresses(deps, info, emitter_addresses)
        }
        ExecuteMsg::UpdateRateLimit { rate_limit } => {
            execute_update_rate_limit(deps, info, rate_limit)
        }
        ExecuteMsg::UpdateAxelarConfig { axelar_gmp } => {
            execute_update_axelar_config(deps, info, axelar_gmp)
        }
    }
}

fn ensure_admin(config: &Config, sender: &Addr) -> Result<(), ContractError> {
    if *sender != config.admin {
        return Err(ContractError::UnauthorizedAdmin {
            sender: sender.to_string(),
        });
    }
    Ok(())
}

/// Registra um compromisso imutável pré-registrado de protocolo ACAL (`CommitPrereg`).
///
/// Falha em modo fail-closed caso o remetente não seja `admin` nem relayer autorizado,
/// caso os parâmetros sejam inválidos ou caso `prereg_id` já tenha sido comprometido.
fn execute_commit_prereg(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    prereg_id: String,
    protocol_hash: String,
    seed_count: u32,
) -> Result<Response, ContractError> {
    let config = CONFIG.load(deps.storage)?;

    if info.sender != config.admin && !config.allowed_relayers.contains(&info.sender) {
        return Err(ContractError::UnauthorizedRelayer {
            sender: info.sender.into_string(),
        });
    }

    if !info.funds.is_empty() {
        return Err(ContractError::UnexpectedFunds {});
    }

    let prereg_id = prereg_id.trim().to_string();
    if prereg_id.is_empty() {
        return Err(ContractError::EmptyField {
            field: "prereg_id".to_string(),
        });
    }
    reject_phenomenal_metadata("prereg_id", &prereg_id)?;

    if protocol_hash.trim().is_empty() {
        return Err(ContractError::EmptyField {
            field: "protocol_hash".to_string(),
        });
    }
    reject_phenomenal_metadata("protocol_hash", &protocol_hash)?;

    let normalized_hash = normalize_hex(&protocol_hash);
    if normalized_hash.len() != 64 {
        return Err(ContractError::InvalidPreregCommitment {
            reason: format!(
                "protocol_hash deve conter exatamente 32 bytes em hex (64 dígitos); obtido {}",
                normalized_hash.len()
            ),
        });
    }
    let decoded_hash =
        decode_hex(&normalized_hash).map_err(|reason| ContractError::InvalidPreregCommitment {
            reason: format!("protocol_hash hexadecimal inválido: {reason}"),
        })?;
    if decoded_hash.len() != 32 || decoded_hash.iter().all(|&b| b == 0) {
        return Err(ContractError::InvalidPreregCommitment {
            reason: "protocol_hash não pode ser nulo (32 bytes zero)".to_string(),
        });
    }
    let canonical_protocol_hash = format!("0x{normalized_hash}");

    if seed_count == 0 {
        return Err(ContractError::InvalidPreregCommitment {
            reason: "seed_count deve ser >= 1".to_string(),
        });
    }

    if PREREG_COMMITMENTS.has(deps.storage, prereg_id.as_str()) {
        return Err(ContractError::DuplicatePreregCommitment { prereg_id });
    }

    let committed_at = env.block.time.seconds();
    let commitment = PreregCommitment {
        prereg_id: prereg_id.clone(),
        protocol_hash: canonical_protocol_hash.clone(),
        seed_count,
        committed_by: info.sender.clone(),
        committed_at,
    };
    PREREG_COMMITMENTS.save(deps.storage, prereg_id.as_str(), &commitment)?;

    Ok(Response::new()
        .add_attribute("action", "commit_prereg")
        .add_attribute("prereg_id", prereg_id)
        .add_attribute("protocol_hash", canonical_protocol_hash)
        .add_attribute("seed_count", seed_count.to_string())
        .add_attribute("committed_by", info.sender)
        .add_attribute("committed_at", committed_at.to_string()))
}

fn execute_update_allowed_relayers(
    deps: DepsMut,
    info: MessageInfo,
    allowed_relayers: Vec<String>,
) -> Result<Response, ContractError> {
    let mut config = CONFIG.load(deps.storage)?;
    ensure_admin(&config, &info.sender)?;

    let validated = validate_and_dedup_relayers(deps.as_ref(), allowed_relayers)?;
    let count = validated.len();
    config.allowed_relayers = validated;
    CONFIG.save(deps.storage, &config)?;

    Ok(Response::new()
        .add_attribute("action", "update_allowed_relayers")
        .add_attribute("allowed_relayers_count", count.to_string()))
}

fn execute_update_emitter_addresses(
    deps: DepsMut,
    info: MessageInfo,
    emitter_addresses: Vec<String>,
) -> Result<Response, ContractError> {
    let mut config = CONFIG.load(deps.storage)?;
    ensure_admin(&config, &info.sender)?;

    let validated = validate_and_dedup_emitters(emitter_addresses)?;
    let count = validated.len();
    config.emitter_addresses = validated;
    CONFIG.save(deps.storage, &config)?;

    Ok(Response::new()
        .add_attribute("action", "update_emitter_addresses")
        .add_attribute("emitter_addresses_count", count.to_string()))
}

fn execute_update_rate_limit(
    deps: DepsMut,
    info: MessageInfo,
    rate_limit: RateLimitConfig,
) -> Result<Response, ContractError> {
    let mut config = CONFIG.load(deps.storage)?;
    ensure_admin(&config, &info.sender)?;
    validate_rate_limit(&rate_limit)?;

    config.rate_limit = rate_limit.clone();
    CONFIG.save(deps.storage, &config)?;

    Ok(Response::new()
        .add_attribute("action", "update_rate_limit")
        .add_attribute(
            "max_receipts_per_epoch",
            rate_limit.max_receipts_per_epoch.to_string(),
        )
        .add_attribute(
            "epoch_duration_secs",
            rate_limit.epoch_duration_secs.to_string(),
        ))
}

fn execute_update_axelar_config(
    deps: DepsMut,
    info: MessageInfo,
    axelar_gmp: AxelarGmpConfigMsg,
) -> Result<Response, ContractError> {
    let mut config = CONFIG.load(deps.storage)?;
    ensure_admin(&config, &info.sender)?;

    let validated = validate_axelar_config(deps.as_ref(), axelar_gmp)?;
    let receiver = validated.ibc_receiver.to_string();
    config.axelar_gmp = Some(validated);
    CONFIG.save(deps.storage, &config)?;

    Ok(Response::new()
        .add_attribute("action", "update_axelar_config")
        .add_attribute("ibc_receiver", receiver))
}

fn execute_axelar_gmp(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    source_chain: String,
    source_address: String,
    payload: Binary,
) -> Result<Response, ContractError> {
    let config = CONFIG.load(deps.storage)?;

    // 1. Verificar allowlist de relayers (cobre receptor IBC do Axelar GMP).
    if !config.allowed_relayers.contains(&info.sender) {
        return Err(ContractError::UnauthorizedRelayer {
            sender: info.sender.into_string(),
        });
    }

    // 2. Exigir configuração Axelar GMP e declaração de confiança válida (fail-closed).
    let axelar = config
        .axelar_gmp
        .as_ref()
        .ok_or(ContractError::AxelarNotConfigured {})?;
    validate_trust_declaration(&axelar.trust_declaration)?;

    if info.sender != axelar.ibc_receiver {
        return Err(ContractError::UnauthorizedRelayer {
            sender: info.sender.into_string(),
        });
    }

    // 3. Validar cadeia e contrato de origem contra a allowlist Axelar GMP.
    let normalized_chain = source_chain.trim().to_ascii_lowercase();
    let normalized_source_addr = normalize_hex(&source_address);
    if normalized_chain.is_empty()
        || normalized_source_addr.is_empty()
        || !axelar.allowed_source_chains.contains(&normalized_chain)
        || !axelar
            .allowed_source_addresses
            .contains(&normalized_source_addr)
    {
        return Err(ContractError::UnauthorizedAxelarSource {
            source_chain,
            source_address,
        });
    }

    // 4. Decodificar payload JSON do recibo assinado.
    let decoded: AxelarReceiptPayload =
        from_json(&payload).map_err(|err| ContractError::InvalidAxelarPayload {
            reason: err.to_string(),
        })?;

    execute_anchor(
        deps,
        env,
        info,
        AnchorReceiptInput {
            source_chain: normalized_chain,
            receipt_hash: decoded.receipt_hash,
            timestamp: decoded.timestamp,
            emitter_address: decoded.emitter_address,
            signature: decoded.signature,
            model_id: decoded.model_id,
            chat_seed: decoded.chat_seed,
            axelar_source_address: Some(normalized_source_addr),
            functional_evidence: decoded.functional_evidence,
        },
    )
}

fn execute_anchor(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    input: AnchorReceiptInput,
) -> Result<Response, ContractError> {
    let config = CONFIG.load(deps.storage)?;

    // 1. Verificar se `info.sender` está em `allowed_relayers` (fail-closed).
    if !config.allowed_relayers.contains(&info.sender) {
        return Err(ContractError::UnauthorizedRelayer {
            sender: info.sender.into_string(),
        });
    }

    // 2. Verificar se `emitter_address` normalizado está em `emitter_addresses` (fail-closed).
    let normalized_emitter = normalize_hex(&input.emitter_address);
    if !config.emitter_addresses.contains(&normalized_emitter) {
        return Err(ContractError::UnknownEmitter {
            emitter_address: input.emitter_address,
        });
    }

    if !info.funds.is_empty() {
        return Err(ContractError::UnexpectedFunds {});
    }

    if input.source_chain.trim().is_empty() {
        return Err(ContractError::EmptyField {
            field: "source_chain".to_string(),
        });
    }

    if input.receipt_hash.trim().is_empty() {
        return Err(ContractError::EmptyField {
            field: "receipt_hash".to_string(),
        });
    }

    // 2b. Disciplina epistêmica `τ` e bloqueio fail-closed de alegações fenomenais e evidência ACAL inválida.
    if let Some(ref model_id) = input.model_id {
        reject_phenomenal_metadata("model_id", model_id)?;
    }
    if let Some(ref chat_seed) = input.chat_seed {
        reject_phenomenal_metadata("chat_seed", chat_seed)?;
    }
    if let Some(ref evidence) = input.functional_evidence {
        validate_functional_evidence(evidence)?;
        validate_prereg_commitment(deps.storage, evidence, input.timestamp)?;
    }

    // 3. Verificar limite de taxa por emissor na época atual (fail-closed).
    let anchored_at = env.block.time.seconds();
    let epoch = anchored_at / config.rate_limit.epoch_duration_secs;
    let current_epoch_count = ISSUER_EPOCH_COUNTS
        .may_load(deps.storage, (normalized_emitter.as_str(), epoch))?
        .unwrap_or(0);
    if current_epoch_count >= config.rate_limit.max_receipts_per_epoch {
        return Err(ContractError::RateLimitExceeded {
            emitter_address: normalized_emitter,
            limit: config.rate_limit.max_receipts_per_epoch,
            epoch,
        });
    }

    // 4. Impor verificação explícita `is_low_s` ESTRITAMENTE ANTES de `deps.api.secp256k1_verify`.
    // Rejeita assinaturas high-s com `REJECTED_HIGH_S_SIGNATURE`.
    validate_compact_signature_low_s(input.signature.as_slice(), &normalized_emitter)?;

    let (_canonical_hex, pubkey_bytes) =
        decode_emitter_pubkey(&normalized_emitter).map_err(|reason| {
            ContractError::InvalidSignature {
                emitter_address: normalized_emitter.clone(),
                reason,
            }
        })?;

    let canonical_payload = format!(
        "{}:{}:{}",
        input.source_chain, input.receipt_hash, input.timestamp
    );
    let msg_hash = Sha256::digest(canonical_payload.as_bytes());

    match deps.api.secp256k1_verify(
        &msg_hash,
        input.signature.as_slice(),
        pubkey_bytes.as_slice(),
    ) {
        Ok(true) => {}
        Ok(false) => {
            return Err(ContractError::InvalidSignature {
                emitter_address: normalized_emitter,
                reason: "verificação secp256k1 retornou falso".to_string(),
            });
        }
        Err(err) => {
            return Err(ContractError::InvalidSignature {
                emitter_address: normalized_emitter,
                reason: err.to_string(),
            });
        }
    }

    // 5. Rejeitar duplicatas (imutabilidade WORM).
    if RECEIPTS.has(deps.storage, input.receipt_hash.as_str()) {
        return Err(ContractError::DuplicateReceipt {
            receipt_hash: input.receipt_hash,
        });
    }

    // 6. Atualizar sequência monotônica, parent_hash e raiz MMR determinística.
    let mut anchor_state = ANCHOR_STATE.load(deps.storage)?;
    let parent_hash = anchor_state.latest_receipt_hash.clone();
    let leaf_index = anchor_state.sequence;
    let next_sequence = leaf_index.checked_add(1).ok_or_else(|| {
        ContractError::Std(cosmwasm_std::StdError::generic_err(
            "overflow na sequência monotônica de recibos",
        ))
    })?;

    let leaf = receipt_hash_to_leaf(&input.receipt_hash);
    let mut max_peak_height = anchor_state.max_peak_height;
    let new_mmr_root_bytes = append_mmr_leaf(deps.storage, leaf, leaf_index, &mut max_peak_height)?;
    let new_mmr_root = encode_hex_0x(&new_mmr_root_bytes);

    anchor_state.sequence = next_sequence;
    anchor_state.latest_receipt_hash = input.receipt_hash.clone();
    anchor_state.mmr_root = new_mmr_root.clone();
    anchor_state.max_peak_height = max_peak_height;
    ANCHOR_STATE.save(deps.storage, &anchor_state)?;

    // 7. Persistir recibo por hash e por sequência, e incrementar contador da época.
    let record = AnchoredReceipt {
        source_chain: input.source_chain.clone(),
        receipt_hash: input.receipt_hash.clone(),
        parent_hash: parent_hash.clone(),
        sequence: next_sequence,
        mmr_root: new_mmr_root.clone(),
        emitter_address: normalized_emitter.clone(),
        timestamp: input.timestamp,
        anchored_at,
        signature: input.signature,
        model_id: input.model_id,
        chat_seed: input.chat_seed,
        axelar_source_address: input.axelar_source_address.clone(),
        functional_evidence: input.functional_evidence.clone(),
    };

    RECEIPTS.save(deps.storage, input.receipt_hash.as_str(), &record)?;
    RECEIPTS_BY_SEQUENCE.save(deps.storage, next_sequence, &record)?;
    ISSUER_EPOCH_COUNTS.save(
        deps.storage,
        (normalized_emitter.as_str(), epoch),
        &(current_epoch_count + 1),
    )?;

    let mut resp = Response::new()
        .add_attribute("action", "anchor_receipt")
        .add_attribute("source_chain", input.source_chain)
        .add_attribute("receipt_hash", input.receipt_hash)
        .add_attribute("parent_hash", parent_hash)
        .add_attribute("sequence", next_sequence.to_string())
        .add_attribute("mmr_root", new_mmr_root)
        .add_attribute("emitter_address", normalized_emitter)
        .add_attribute("timestamp", input.timestamp.to_string())
        .add_attribute("anchored_at", anchored_at.to_string())
        .add_attribute("relayer", info.sender);

    if let Some(axelar_src) = input.axelar_source_address {
        resp = resp.add_attribute("axelar_source_address", axelar_src);
    }
    if let Some(evidence) = input.functional_evidence {
        resp = resp
            .add_attribute("evidence_digest", normalize_hex(&evidence.evidence_digest))
            .add_attribute("evidence_provenance", evidence.provenance)
            .add_attribute("tau_label", evidence.tau_label)
            .add_attribute("prereg_id", evidence.prereg_id.trim());
    }

    Ok(resp)
}

/// Ponto de entrada de consultas somente leitura.
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn query(deps: Deps, env: Env, msg: QueryMsg) -> StdResult<Binary> {
    match msg {
        QueryMsg::GetReceipt { receipt_hash } => {
            to_json_binary(&query_get_receipt(deps, receipt_hash)?)
        }
        QueryMsg::GetReceiptBySequence { sequence } => {
            to_json_binary(&query_get_receipt_by_sequence(deps, sequence)?)
        }
        QueryMsg::GetAnchorState {} => to_json_binary(&query_get_anchor_state(deps)?),
        QueryMsg::GetConfig {} => to_json_binary(&query_get_config(deps)?),
        QueryMsg::GetIssuerRateLimit {
            emitter_address,
            epoch,
        } => to_json_binary(&query_get_issuer_rate_limit(
            deps,
            env,
            emitter_address,
            epoch,
        )?),
        QueryMsg::GetTrustDeclaration {} => to_json_binary(&query_get_trust_declaration(deps)?),
        QueryMsg::PreregCommitment { prereg_id } => {
            to_json_binary(&query_prereg_commitment(deps, prereg_id)?)
        }
    }
}

fn query_get_receipt(deps: Deps, receipt_hash: String) -> StdResult<ReceiptResponse> {
    let receipt = RECEIPTS.may_load(deps.storage, receipt_hash.as_str())?;
    Ok(ReceiptResponse { receipt })
}

fn query_get_receipt_by_sequence(deps: Deps, sequence: u64) -> StdResult<ReceiptResponse> {
    let receipt = RECEIPTS_BY_SEQUENCE.may_load(deps.storage, sequence)?;
    Ok(ReceiptResponse { receipt })
}

fn query_get_anchor_state(deps: Deps) -> StdResult<AnchorStateResponse> {
    let state = ANCHOR_STATE.load(deps.storage)?;
    Ok(AnchorStateResponse {
        sequence: state.sequence,
        latest_receipt_hash: state.latest_receipt_hash,
        mmr_root: state.mmr_root,
        max_peak_height: state.max_peak_height,
    })
}

fn query_get_config(deps: Deps) -> StdResult<ConfigResponse> {
    let config = CONFIG.load(deps.storage)?;
    Ok(ConfigResponse {
        admin: config.admin,
        allowed_relayers: config.allowed_relayers,
        emitter_addresses: config.emitter_addresses,
        rate_limit: config.rate_limit,
        axelar_gmp: config.axelar_gmp,
    })
}

fn query_get_issuer_rate_limit(
    deps: Deps,
    env: Env,
    emitter_address: String,
    epoch: Option<u64>,
) -> StdResult<IssuerRateLimitResponse> {
    let config = CONFIG.load(deps.storage)?;
    let normalized = normalize_hex(&emitter_address);
    let target_epoch =
        epoch.unwrap_or_else(|| env.block.time.seconds() / config.rate_limit.epoch_duration_secs);
    let used = ISSUER_EPOCH_COUNTS
        .may_load(deps.storage, (normalized.as_str(), target_epoch))?
        .unwrap_or(0);
    let limit = config.rate_limit.max_receipts_per_epoch;
    let remaining = limit.saturating_sub(used);

    Ok(IssuerRateLimitResponse {
        emitter_address: normalized,
        epoch: target_epoch,
        used,
        limit,
        remaining,
    })
}

fn query_get_trust_declaration(deps: Deps) -> StdResult<TrustDeclarationResponse> {
    let config = CONFIG.load(deps.storage)?;
    Ok(TrustDeclarationResponse {
        trust_declaration: config.axelar_gmp.map(|cfg| cfg.trust_declaration),
    })
}

fn query_prereg_commitment(deps: Deps, prereg_id: String) -> StdResult<PreregCommitmentResponse> {
    let commitment = PREREG_COMMITMENTS.may_load(deps.storage, prereg_id.trim())?;
    Ok(PreregCommitmentResponse { commitment })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cosmwasm_std::testing::{message_info, mock_dependencies, mock_env, MockApi, MockQuerier};
    use cosmwasm_std::{
        coins, from_json, Api, CanonicalAddr, MemoryStorage, OwnedDeps, RecoverPubkeyError,
        VerificationError,
    };
    use cw_multi_test::{App, ContractWrapper, Executor};
    use k256::ecdsa::signature::hazmat::PrehashSigner;
    use k256::ecdsa::{Signature, SigningKey};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn encode_hex_lower(bytes: &[u8]) -> String {
        const LUT: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(LUT[(b >> 4) as usize] as char);
            out.push(LUT[(b & 0x0f) as usize] as char);
        }
        out
    }

    fn emitter_pubkey_hex(secret_seed: u8, compressed: bool) -> String {
        let mut secret_bytes = [0u8; 32];
        secret_bytes[31] = secret_seed;
        let signing_key = SigningKey::from_bytes(&secret_bytes.into())
            .expect("semente determinística deve formar chave privada secp256k1 válida");
        let pubkey_bytes = signing_key
            .verifying_key()
            .to_sec1_point(compressed)
            .as_bytes()
            .to_vec();
        encode_hex_lower(&pubkey_bytes)
    }

    fn sign_canonical_payload(
        secret_seed: u8,
        source_chain: &str,
        receipt_hash: &str,
        timestamp: u64,
    ) -> (String, Binary) {
        let mut secret_bytes = [0u8; 32];
        secret_bytes[31] = secret_seed;
        let signing_key = SigningKey::from_bytes(&secret_bytes.into())
            .expect("semente determinística deve formar chave privada secp256k1 válida");
        let pubkey_hex =
            encode_hex_lower(signing_key.verifying_key().to_sec1_point(true).as_bytes());

        let payload = format!("{source_chain}:{receipt_hash}:{timestamp}");
        let digest = Sha256::digest(payload.as_bytes());
        let signature: Signature = signing_key
            .sign_prehash(&digest)
            .expect("assinatura prehash secp256k1 deve ter sucesso");
        let normalized = signature.normalize_s();

        (pubkey_hex, Binary::from(normalized.to_bytes().to_vec()))
    }

    /// Converte uma assinatura low-`s` (`r || s`) na sua assinatura maleável high-`s` (`r || (n - s)`).
    fn to_high_s_signature(low_s_sig: &Binary) -> Binary {
        let mut out = low_s_sig.to_vec();
        assert_eq!(out.len(), 64);

        let mut borrow: u16 = 0;
        for i in (0..32).rev() {
            let n_byte = u16::from(SECP256K1_N[i]);
            let s_byte = u16::from(out[32 + i]) + borrow;
            if n_byte >= s_byte {
                out[32 + i] = (n_byte - s_byte) as u8;
                borrow = 0;
            } else {
                out[32 + i] = (n_byte + 256 - s_byte) as u8;
                borrow = 1;
            }
        }
        assert_eq!(borrow, 0);
        assert!(&out[32..] > SECP256K1_HALF_N.as_slice());
        Binary::from(out)
    }

    fn valid_trust_declaration() -> AxelarTrustDeclaration {
        AxelarTrustDeclaration {
            validator_set_size: 50,
            voting_model: "quadratic_voting".to_string(),
            quorum_numerator: 2,
            quorum_denominator: 3,
            axelar_chain_id: "axelar-dojo-1".to_string(),
        }
    }

    /// Spy `Api` que conta invocações a `secp256k1_verify` para provar que `is_low_s`
    /// bloqueia assinaturas high-`s` estritamente antes da verificação criptográfica.
    struct CountingSecp256k1Api {
        inner: MockApi,
        verify_calls: Arc<AtomicUsize>,
    }

    impl Api for CountingSecp256k1Api {
        fn addr_validate(&self, input: &str) -> StdResult<Addr> {
            self.inner.addr_validate(input)
        }
        fn addr_canonicalize(&self, input: &str) -> StdResult<CanonicalAddr> {
            self.inner.addr_canonicalize(input)
        }
        fn addr_humanize(&self, canonical: &CanonicalAddr) -> StdResult<Addr> {
            self.inner.addr_humanize(canonical)
        }
        fn secp256k1_verify(
            &self,
            message_hash: &[u8],
            signature: &[u8],
            public_key: &[u8],
        ) -> Result<bool, VerificationError> {
            self.verify_calls.fetch_add(1, Ordering::SeqCst);
            self.inner
                .secp256k1_verify(message_hash, signature, public_key)
        }
        fn secp256k1_recover_pubkey(
            &self,
            message_hash: &[u8],
            signature: &[u8],
            recovery_param: u8,
        ) -> Result<Vec<u8>, RecoverPubkeyError> {
            self.inner
                .secp256k1_recover_pubkey(message_hash, signature, recovery_param)
        }
        fn secp256r1_verify(
            &self,
            message_hash: &[u8],
            signature: &[u8],
            public_key: &[u8],
        ) -> Result<bool, VerificationError> {
            self.inner
                .secp256r1_verify(message_hash, signature, public_key)
        }
        fn secp256r1_recover_pubkey(
            &self,
            message_hash: &[u8],
            signature: &[u8],
            recovery_param: u8,
        ) -> Result<Vec<u8>, RecoverPubkeyError> {
            self.inner
                .secp256r1_recover_pubkey(message_hash, signature, recovery_param)
        }
        fn bls12_381_aggregate_g1(&self, g1s: &[u8]) -> Result<[u8; 48], VerificationError> {
            self.inner.bls12_381_aggregate_g1(g1s)
        }
        fn bls12_381_aggregate_g2(&self, g2s: &[u8]) -> Result<[u8; 96], VerificationError> {
            self.inner.bls12_381_aggregate_g2(g2s)
        }
        fn bls12_381_pairing_equality(
            &self,
            ps: &[u8],
            qs: &[u8],
            r: &[u8],
            s: &[u8],
        ) -> Result<bool, VerificationError> {
            self.inner.bls12_381_pairing_equality(ps, qs, r, s)
        }
        fn bls12_381_hash_to_g1(
            &self,
            hash_function: cosmwasm_std::HashFunction,
            msg: &[u8],
            dst: &[u8],
        ) -> Result<[u8; 48], VerificationError> {
            self.inner.bls12_381_hash_to_g1(hash_function, msg, dst)
        }
        fn bls12_381_hash_to_g2(
            &self,
            hash_function: cosmwasm_std::HashFunction,
            msg: &[u8],
            dst: &[u8],
        ) -> Result<[u8; 96], VerificationError> {
            self.inner.bls12_381_hash_to_g2(hash_function, msg, dst)
        }
        fn ed25519_verify(
            &self,
            message: &[u8],
            signature: &[u8],
            public_key: &[u8],
        ) -> Result<bool, VerificationError> {
            self.inner.ed25519_verify(message, signature, public_key)
        }
        fn ed25519_batch_verify(
            &self,
            messages: &[&[u8]],
            signatures: &[&[u8]],
            public_keys: &[&[u8]],
        ) -> Result<bool, VerificationError> {
            self.inner
                .ed25519_batch_verify(messages, signatures, public_keys)
        }
        fn debug(&self, message: &str) {
            self.inner.debug(message)
        }
    }

    #[test]
    fn high_s_signature_is_rejected_strictly_before_secp256k1_verify() {
        let verify_calls = Arc::new(AtomicUsize::new(0));
        let spy_api = CountingSecp256k1Api {
            inner: MockApi::default(),
            verify_calls: Arc::clone(&verify_calls),
        };
        let mut deps: OwnedDeps<MemoryStorage, CountingSecp256k1Api, MockQuerier> = OwnedDeps {
            storage: MemoryStorage::default(),
            api: spy_api,
            querier: MockQuerier::default(),
            custom_query_type: std::marker::PhantomData,
        };

        let admin = deps.api.inner.addr_make("admin");
        let relayer = deps.api.inner.addr_make("relayer");
        let env = mock_env();

        let source_chain = "arkhe-mainnet".to_string();
        let receipt_hash =
            "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
        let timestamp = 1_765_000_010u64;
        let (emitter_hex, valid_sig) =
            sign_canonical_payload(11, &source_chain, &receipt_hash, timestamp);
        let high_s_sig = to_high_s_signature(&valid_sig);

        assert!(is_low_s(valid_sig.as_slice()));
        assert!(!is_low_s(high_s_sig.as_slice()));

        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: admin.to_string(),
                allowed_relayers: vec![relayer.to_string()],
                emitter_addresses: vec![emitter_hex.clone()],
                rate_limit: None,
                axelar_gmp: None,
            },
        )
        .unwrap();

        let err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: source_chain.clone(),
                receipt_hash: receipt_hash.clone(),
                timestamp,
                emitter_address: emitter_hex.clone(),
                signature: high_s_sig,
                model_id: None,
                chat_seed: None,
                functional_evidence: None,
            },
        )
        .unwrap_err();

        assert!(
            err.to_string().contains("REJECTED_HIGH_S_SIGNATURE"),
            "erro esperado REJECTED_HIGH_S_SIGNATURE, obtido: {err}"
        );
        assert_eq!(
            verify_calls.load(Ordering::SeqCst),
            0,
            "deps.api.secp256k1_verify NÃO pode ser chamado para assinatura high-s"
        );

        // Assinatura low-s válida chama secp256k1_verify exatamente 1 vez.
        execute(
            deps.as_mut(),
            env,
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain,
                receipt_hash,
                timestamp,
                emitter_address: emitter_hex,
                signature: valid_sig,
                model_id: None,
                chat_seed: None,
                functional_evidence: None,
            },
        )
        .unwrap();
        assert_eq!(verify_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn instantiate_deduplicates_allowlists_and_normalizes_emitters() {
        let mut deps = mock_dependencies();
        let admin = deps.api.addr_make("admin");
        let relayer_a = deps.api.addr_make("relayer_a");
        let relayer_b = deps.api.addr_make("relayer_b");

        let emitter_compressed = emitter_pubkey_hex(7, true);
        let emitter_uncompressed = emitter_pubkey_hex(9, false);

        let msg = InstantiateMsg {
            admin: admin.to_string(),
            allowed_relayers: vec![
                relayer_a.to_string(),
                relayer_b.to_string(),
                relayer_a.to_string(),
            ],
            emitter_addresses: vec![
                format!("0x{}", emitter_compressed.to_ascii_uppercase()),
                emitter_compressed.clone(),
                format!("0X{emitter_uncompressed}"),
            ],
            rate_limit: None,
            axelar_gmp: None,
        };

        let info = message_info(&admin, &[]);
        let res = instantiate(deps.as_mut(), mock_env(), info, msg).unwrap();
        assert_eq!(res.attributes.len(), 4);

        let raw = query(deps.as_ref(), mock_env(), QueryMsg::GetConfig {}).unwrap();
        let cfg: ConfigResponse = from_json(raw).unwrap();
        assert_eq!(cfg.admin, admin);
        assert_eq!(cfg.allowed_relayers, vec![relayer_a, relayer_b]);
        assert_eq!(
            cfg.emitter_addresses,
            vec![emitter_compressed, emitter_uncompressed]
        );
        assert_eq!(cfg.rate_limit, RateLimitConfig::default());
        assert_eq!(cfg.axelar_gmp, None);
    }

    #[test]
    fn instantiate_rejects_empty_or_invalid_allowlists() {
        let mut deps = mock_dependencies();
        let admin = deps.api.addr_make("admin");
        let relayer = deps.api.addr_make("relayer");
        let emitter = emitter_pubkey_hex(7, true);

        let err = instantiate(
            deps.as_mut(),
            mock_env(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: admin.to_string(),
                allowed_relayers: vec![],
                emitter_addresses: vec![emitter],
                rate_limit: None,
                axelar_gmp: None,
            },
        )
        .unwrap_err();
        assert_eq!(err, ContractError::EmptyAllowlist {});

        let empty_emitters_err = instantiate(
            deps.as_mut(),
            mock_env(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: admin.to_string(),
                allowed_relayers: vec![relayer.to_string()],
                emitter_addresses: vec![],
                rate_limit: None,
                axelar_gmp: None,
            },
        )
        .unwrap_err();
        assert_eq!(empty_emitters_err, ContractError::EmptyEmitterAllowlist {});

        let invalid_emitter_err = instantiate(
            deps.as_mut(),
            mock_env(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: admin.to_string(),
                allowed_relayers: vec![relayer.to_string()],
                emitter_addresses: vec!["0xdeadbeef".to_string()],
                rate_limit: None,
                axelar_gmp: None,
            },
        )
        .unwrap_err();
        assert!(invalid_emitter_err
            .to_string()
            .contains("REJECTED_INVALID_EMITTER_PUBKEY"));
    }

    #[test]
    fn monotonic_sequence_parent_hash_and_mmr_root_match_wormgraph_receipt_anchor() {
        let mut deps = mock_dependencies();
        let admin = deps.api.addr_make("admin");
        let relayer = deps.api.addr_make("relayer");
        let env = mock_env();

        let source_chain = "arkhe-mainnet".to_string();
        let h1 = "0x1111111111111111111111111111111111111111111111111111111111111111".to_string();
        let h2 = "0x2222222222222222222222222222222222222222222222222222222222222222".to_string();
        let h3 = "0x3333333333333333333333333333333333333333333333333333333333333333".to_string();

        let (emitter_hex, sig1) = sign_canonical_payload(7, &source_chain, &h1, 100);
        let (_, sig2) = sign_canonical_payload(7, &source_chain, &h2, 101);
        let (_, sig3) = sign_canonical_payload(7, &source_chain, &h3, 102);

        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: admin.to_string(),
                allowed_relayers: vec![relayer.to_string()],
                emitter_addresses: vec![emitter_hex.clone()],
                rate_limit: None,
                axelar_gmp: None,
            },
        )
        .unwrap();

        // Recibo 1: leaf_index = 0 -> mmr_root == h1
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: source_chain.clone(),
                receipt_hash: h1.clone(),
                timestamp: 100,
                emitter_address: emitter_hex.clone(),
                signature: sig1,
                model_id: Some("0x".to_string() + &"aa".repeat(32)),
                chat_seed: Some("0x".to_string() + &"bb".repeat(32)),
                functional_evidence: None,
            },
        )
        .unwrap();

        let state1: AnchorStateResponse =
            from_json(query(deps.as_ref(), env.clone(), QueryMsg::GetAnchorState {}).unwrap())
                .unwrap();
        assert_eq!(state1.sequence, 1);
        assert_eq!(state1.latest_receipt_hash, h1);
        assert_eq!(state1.mmr_root, h1);

        let r1: ReceiptResponse = from_json(
            query(
                deps.as_ref(),
                env.clone(),
                QueryMsg::GetReceiptBySequence { sequence: 1 },
            )
            .unwrap(),
        )
        .unwrap();
        let r1 = r1.receipt.unwrap();
        assert_eq!(r1.parent_hash, ZERO_BYTES32_HEX);
        assert_eq!(r1.sequence, 1);

        // Recibo 2: leaf_index = 1 -> peaks[1] = keccak256(h1 || h2)
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: source_chain.clone(),
                receipt_hash: h2.clone(),
                timestamp: 101,
                emitter_address: emitter_hex.clone(),
                signature: sig2,
                model_id: None,
                chat_seed: None,
                functional_evidence: None,
            },
        )
        .unwrap();

        let expected_p1 = keccak256_pair(&[0x11u8; 32], &[0x22u8; 32]);
        let state2: AnchorStateResponse =
            from_json(query(deps.as_ref(), env.clone(), QueryMsg::GetAnchorState {}).unwrap())
                .unwrap();
        assert_eq!(state2.sequence, 2);
        assert_eq!(state2.latest_receipt_hash, h2);
        assert_eq!(state2.mmr_root, encode_hex_0x(&expected_p1));
        assert_eq!(state2.max_peak_height, 1);

        // Recibo 3: leaf_index = 2 -> peaks[1] = keccak256(h1||h2), peaks[0] = h3
        // bagging do maior pico para o menor: keccak256(peaks[1] || peaks[0])
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain,
                receipt_hash: h3.clone(),
                timestamp: 102,
                emitter_address: emitter_hex,
                signature: sig3,
                model_id: None,
                chat_seed: None,
                functional_evidence: None,
            },
        )
        .unwrap();

        let expected_root3 = keccak256_pair(&expected_p1, &[0x33u8; 32]);
        let state3: AnchorStateResponse =
            from_json(query(deps.as_ref(), env.clone(), QueryMsg::GetAnchorState {}).unwrap())
                .unwrap();
        assert_eq!(state3.sequence, 3);
        assert_eq!(state3.latest_receipt_hash, h3);
        assert_eq!(state3.mmr_root, encode_hex_0x(&expected_root3));

        let r3: ReceiptResponse = from_json(
            query(
                deps.as_ref(),
                env,
                QueryMsg::GetReceiptBySequence { sequence: 3 },
            )
            .unwrap(),
        )
        .unwrap();
        let r3 = r3.receipt.unwrap();
        assert_eq!(r3.parent_hash, h2);
        assert_eq!(r3.mmr_root, encode_hex_0x(&expected_root3));
    }

    #[test]
    fn per_issuer_rate_limit_enforces_quota_and_resets_on_next_epoch() {
        let mut deps = mock_dependencies();
        let admin = deps.api.addr_make("admin");
        let relayer = deps.api.addr_make("relayer");
        let mut env = mock_env();
        env.block.time = cosmwasm_std::Timestamp::from_seconds(7200);

        let emitter_a = emitter_pubkey_hex(7, true);
        let emitter_b = emitter_pubkey_hex(9, true);

        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: admin.to_string(),
                allowed_relayers: vec![relayer.to_string()],
                emitter_addresses: vec![emitter_a.clone(), emitter_b.clone()],
                rate_limit: Some(RateLimitConfig {
                    max_receipts_per_epoch: 2,
                    epoch_duration_secs: 600,
                }),
                axelar_gmp: None,
            },
        )
        .unwrap();

        for i in 1..=2u64 {
            let hash = format!("0x{:064x}", i);
            let (_, sig) = sign_canonical_payload(7, "arkhe-mainnet", &hash, 1000 + i);
            execute(
                deps.as_mut(),
                env.clone(),
                message_info(&relayer, &[]),
                ExecuteMsg::AnchorReceipt {
                    source_chain: "arkhe-mainnet".to_string(),
                    receipt_hash: hash,
                    timestamp: 1000 + i,
                    emitter_address: emitter_a.clone(),
                    signature: sig,
                    model_id: None,
                    chat_seed: None,
                    functional_evidence: None,
                },
            )
            .unwrap();
        }

        // Terceiro recibo do mesmo emissor na mesma época -> REJECTED_RATE_LIMIT_EXCEEDED.
        let hash_3 = format!("0x{:064x}", 3u64);
        let (_, sig_3) = sign_canonical_payload(7, "arkhe-mainnet", &hash_3, 1003);
        let rate_err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: "arkhe-mainnet".to_string(),
                receipt_hash: hash_3.clone(),
                timestamp: 1003,
                emitter_address: emitter_a.clone(),
                signature: sig_3.clone(),
                model_id: None,
                chat_seed: None,
                functional_evidence: None,
            },
        )
        .unwrap_err();
        assert!(
            rate_err
                .to_string()
                .contains("REJECTED_RATE_LIMIT_EXCEEDED"),
            "erro esperado REJECTED_RATE_LIMIT_EXCEEDED, obtido: {rate_err}"
        );

        // Outro emissor ainda possui cota independente na mesma época.
        let hash_b = format!("0x{:064x}", 99u64);
        let (_, sig_b) = sign_canonical_payload(9, "arkhe-mainnet", &hash_b, 1004);
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: "arkhe-mainnet".to_string(),
                receipt_hash: hash_b,
                timestamp: 1004,
                emitter_address: emitter_b,
                signature: sig_b,
                model_id: None,
                chat_seed: None,
                functional_evidence: None,
            },
        )
        .unwrap();

        // Avança para a próxima época -> emissor A volta a ter cota disponível.
        env.block.time = cosmwasm_std::Timestamp::from_seconds(7800);
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: "arkhe-mainnet".to_string(),
                receipt_hash: hash_3,
                timestamp: 1003,
                emitter_address: emitter_a.clone(),
                signature: sig_3,
                model_id: None,
                chat_seed: None,
                functional_evidence: None,
            },
        )
        .unwrap();

        let quota: IssuerRateLimitResponse = from_json(
            query(
                deps.as_ref(),
                env,
                QueryMsg::GetIssuerRateLimit {
                    emitter_address: emitter_a,
                    epoch: None,
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(quota.used, 1);
        assert_eq!(quota.remaining, 1);
    }

    #[test]
    fn governance_updates_require_admin_and_validate_inputs() {
        let mut deps = mock_dependencies();
        let admin = deps.api.addr_make("admin");
        let relayer = deps.api.addr_make("relayer");
        let relayer_2 = deps.api.addr_make("relayer_2");
        let outsider = deps.api.addr_make("outsider");
        let env = mock_env();

        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: admin.to_string(),
                allowed_relayers: vec![relayer.to_string()],
                emitter_addresses: vec![emitter_pubkey_hex(7, true)],
                rate_limit: None,
                axelar_gmp: None,
            },
        )
        .unwrap();

        // Não-admin é rejeitado.
        let unauth = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&outsider, &[]),
            ExecuteMsg::UpdateAllowedRelayers {
                allowed_relayers: vec![relayer_2.to_string()],
            },
        )
        .unwrap_err();
        assert!(unauth.to_string().contains("REJECTED_UNAUTHORIZED_ADMIN"));

        // Admin atualiza allowlist de relayers.
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            ExecuteMsg::UpdateAllowedRelayers {
                allowed_relayers: vec![relayer.to_string(), relayer_2.to_string()],
            },
        )
        .unwrap();

        let cfg: ConfigResponse =
            from_json(query(deps.as_ref(), env, QueryMsg::GetConfig {}).unwrap()).unwrap();
        assert_eq!(cfg.allowed_relayers, vec![relayer, relayer_2]);
    }

    #[test]
    fn axelar_gmp_validates_trust_declaration_source_allowlist_and_reverts_atomically() {
        let mut deps = mock_dependencies();
        let admin = deps.api.addr_make("admin");
        let ibc_receiver = deps.api.addr_make("axelar_ibc_receiver");
        let outsider = deps.api.addr_make("outsider");
        let env = mock_env();

        let source_chain = "arbitrum".to_string();
        let action_gate_addr = "0x1234567890abcdef1234567890abcdef12345678".to_string();
        let receipt_hash =
            "0x9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08".to_string();
        let timestamp = 1_765_555_000u64;
        let (emitter_hex, valid_sig) =
            sign_canonical_payload(21, &source_chain, &receipt_hash, timestamp);

        // Declaração de confiança inválida (ex.: 49 validadores) falha na instanciação.
        let mut bad_trust = valid_trust_declaration();
        bad_trust.validator_set_size = 49;
        let bad_trust_err = instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: admin.to_string(),
                allowed_relayers: vec![ibc_receiver.to_string()],
                emitter_addresses: vec![emitter_hex.clone()],
                rate_limit: None,
                axelar_gmp: Some(AxelarGmpConfigMsg {
                    ibc_receiver: ibc_receiver.to_string(),
                    allowed_source_chains: vec![source_chain.clone()],
                    allowed_source_addresses: vec![action_gate_addr.clone()],
                    trust_declaration: bad_trust,
                }),
            },
        )
        .unwrap_err();
        assert!(bad_trust_err
            .to_string()
            .contains("REJECTED_INVALID_TRUST_DECLARATION"));

        // Instanciação válida com 50 validadores, quadratic_voting e quórum 2/3.
        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: admin.to_string(),
                allowed_relayers: vec![ibc_receiver.to_string()],
                emitter_addresses: vec![emitter_hex.clone()],
                rate_limit: None,
                axelar_gmp: Some(AxelarGmpConfigMsg {
                    ibc_receiver: ibc_receiver.to_string(),
                    allowed_source_chains: vec![source_chain.clone()],
                    allowed_source_addresses: vec![action_gate_addr.clone()],
                    trust_declaration: valid_trust_declaration(),
                }),
            },
        )
        .unwrap();

        let payload = to_json_binary(&AxelarReceiptPayload {
            receipt_hash: receipt_hash.clone(),
            timestamp,
            emitter_address: emitter_hex.clone(),
            signature: valid_sig.clone(),
            model_id: None,
            chat_seed: None,
            functional_evidence: None,
        })
        .unwrap();

        // 1. Spoofing de cadeia de origem -> REJECTED_UNAUTHORIZED_AXELAR_SOURCE.
        let bad_chain = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&ibc_receiver, &[]),
            ExecuteMsg::ExecuteAxelarGmp {
                source_chain: "evil-chain".to_string(),
                source_address: action_gate_addr.clone(),
                payload: payload.clone(),
            },
        )
        .unwrap_err();
        assert!(bad_chain
            .to_string()
            .contains("REJECTED_UNAUTHORIZED_AXELAR_SOURCE"));

        // 2. Spoofing de endereço de contrato de origem -> REJECTED_UNAUTHORIZED_AXELAR_SOURCE.
        let bad_src_addr = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&ibc_receiver, &[]),
            ExecuteMsg::ExecuteAxelarGmp {
                source_chain: source_chain.clone(),
                source_address: "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef".to_string(),
                payload: payload.clone(),
            },
        )
        .unwrap_err();
        assert!(bad_src_addr
            .to_string()
            .contains("REJECTED_UNAUTHORIZED_AXELAR_SOURCE"));

        // 3. Remetente não autorizado -> REJECTED_UNAUTHORIZED_RELAYER.
        let bad_sender = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&outsider, &[]),
            ExecuteMsg::ExecuteAxelarGmp {
                source_chain: source_chain.clone(),
                source_address: action_gate_addr.clone(),
                payload: payload.clone(),
            },
        )
        .unwrap_err();
        assert!(bad_sender
            .to_string()
            .contains("REJECTED_UNAUTHORIZED_RELAYER"));

        // Estado permanece intacto após todas as rejeições.
        let state_before: AnchorStateResponse =
            from_json(query(deps.as_ref(), env.clone(), QueryMsg::GetAnchorState {}).unwrap())
                .unwrap();
        assert_eq!(state_before.sequence, 0);
        assert_eq!(state_before.latest_receipt_hash, ZERO_BYTES32_HEX);
        assert_eq!(state_before.mmr_root, ZERO_BYTES32_HEX);

        // 4. Entrega válida via Axelar GMP -> sucesso e atualização de sequência/MMR.
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&ibc_receiver, &[]),
            ExecuteMsg::ExecuteAxelarGmp {
                source_chain: source_chain.clone(),
                source_address: action_gate_addr.clone(),
                payload: payload.clone(),
            },
        )
        .unwrap();

        let state_after: AnchorStateResponse =
            from_json(query(deps.as_ref(), env.clone(), QueryMsg::GetAnchorState {}).unwrap())
                .unwrap();
        assert_eq!(state_after.sequence, 1);
        assert_eq!(state_after.latest_receipt_hash, receipt_hash);
        assert_eq!(state_after.mmr_root, receipt_hash);

        // 5. Replay do mesmo recibo -> REJECTED_DUPLICATE_RECEIPT sem alterar estado.
        let replay = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&ibc_receiver, &[]),
            ExecuteMsg::ExecuteAxelarGmp {
                source_chain,
                source_address: action_gate_addr,
                payload,
            },
        )
        .unwrap_err();
        assert!(replay.to_string().contains("REJECTED_DUPLICATE_RECEIPT"));

        let state_post_replay: AnchorStateResponse =
            from_json(query(deps.as_ref(), env.clone(), QueryMsg::GetAnchorState {}).unwrap())
                .unwrap();
        assert_eq!(state_post_replay, state_after);

        // 6. Consulta GetTrustDeclaration retorna os parâmetros verificáveis.
        let trust_resp: TrustDeclarationResponse =
            from_json(query(deps.as_ref(), env, QueryMsg::GetTrustDeclaration {}).unwrap())
                .unwrap();
        let decl = trust_resp.trust_declaration.unwrap();
        assert_eq!(decl.validator_set_size, 50);
        assert_eq!(decl.voting_model, "quadratic_voting");
        assert_eq!(decl.quorum_numerator, 2);
        assert_eq!(decl.quorum_denominator, 3);
    }

    #[test]
    fn duplicate_receipt_empty_fields_and_unexpected_funds_are_rejected() {
        let mut deps = mock_dependencies();
        let admin = deps.api.addr_make("admin");
        let relayer = deps.api.addr_make("relayer");
        let env = mock_env();

        let (emitter_hex, signature) = sign_canonical_payload(5, "arkhe-mainnet", "0xabc", 10);

        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: admin.to_string(),
                allowed_relayers: vec![relayer.to_string()],
                emitter_addresses: vec![emitter_hex.clone()],
                rate_limit: None,
                axelar_gmp: None,
            },
        )
        .unwrap();

        let funds_err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &coins(100, "ujuno")),
            ExecuteMsg::AnchorReceipt {
                source_chain: "arkhe-mainnet".to_string(),
                receipt_hash: "0xabc".to_string(),
                timestamp: 10,
                emitter_address: emitter_hex.clone(),
                signature: signature.clone(),
                model_id: None,
                chat_seed: None,
                functional_evidence: None,
            },
        )
        .unwrap_err();
        assert_eq!(funds_err, ContractError::UnexpectedFunds {});

        let empty_chain_err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: "   ".to_string(),
                receipt_hash: "0xabc".to_string(),
                timestamp: 10,
                emitter_address: emitter_hex.clone(),
                signature: signature.clone(),
                model_id: None,
                chat_seed: None,
                functional_evidence: None,
            },
        )
        .unwrap_err();
        assert_eq!(
            empty_chain_err,
            ContractError::EmptyField {
                field: "source_chain".to_string()
            }
        );

        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: "arkhe-mainnet".to_string(),
                receipt_hash: "0xabc".to_string(),
                timestamp: 10,
                emitter_address: emitter_hex.clone(),
                signature,
                model_id: None,
                chat_seed: None,
                functional_evidence: None,
            },
        )
        .unwrap();

        let (_, sig_dup) = sign_canonical_payload(5, "arkhe-mainnet", "0xabc", 11);
        let dup_err = execute(
            deps.as_mut(),
            env,
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: "arkhe-mainnet".to_string(),
                receipt_hash: "0xabc".to_string(),
                timestamp: 11,
                emitter_address: emitter_hex,
                signature: sig_dup,
                model_id: None,
                chat_seed: None,
                functional_evidence: None,
            },
        )
        .unwrap_err();
        assert_eq!(
            dup_err,
            ContractError::DuplicateReceipt {
                receipt_hash: "0xabc".to_string()
            }
        );
    }

    #[test]
    fn cw_multi_test_end_to_end_anchor_reject_rate_limit_and_axelar_gmp() {
        let mut app = App::default();
        let admin = app.api().addr_make("admin");
        let relayer = app.api().addr_make("relayer");
        let ibc_receiver = app.api().addr_make("axelar_ibc");
        let outsider = app.api().addr_make("outsider");

        let source_chain = "arbitrum".to_string();
        let action_gate_addr = "0xabcdefabcdefabcdefabcdefabcdefabcdefabcd".to_string();
        let receipt_hash =
            "0x6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b".to_string();
        let timestamp = 1_765_123_456u64;
        let (emitter_hex, signature) =
            sign_canonical_payload(42, &source_chain, &receipt_hash, timestamp);

        let code = ContractWrapper::new(execute, instantiate, query);
        let code_id = app.store_code(Box::new(code));

        let contract_addr = app
            .instantiate_contract(
                code_id,
                admin.clone(),
                &InstantiateMsg {
                    admin: admin.to_string(),
                    allowed_relayers: vec![relayer.to_string(), ibc_receiver.to_string()],
                    emitter_addresses: vec![format!("0x{emitter_hex}")],
                    rate_limit: Some(RateLimitConfig {
                        max_receipts_per_epoch: 2,
                        epoch_duration_secs: 3600,
                    }),
                    axelar_gmp: Some(AxelarGmpConfigMsg {
                        ibc_receiver: ibc_receiver.to_string(),
                        allowed_source_chains: vec![source_chain.clone()],
                        allowed_source_addresses: vec![action_gate_addr.clone()],
                        trust_declaration: valid_trust_declaration(),
                    }),
                },
                &[],
                "arkhe-receipt-anchor",
                Some(admin.to_string()),
            )
            .unwrap();

        // 1. Relayer autorizado + assinatura low-s válida -> sucesso (sequence = 1).
        app.execute_contract(
            relayer.clone(),
            contract_addr.clone(),
            &ExecuteMsg::AnchorReceipt {
                source_chain: source_chain.clone(),
                receipt_hash: receipt_hash.clone(),
                timestamp,
                emitter_address: emitter_hex.clone(),
                signature: signature.clone(),
                model_id: None,
                chat_seed: None,
                functional_evidence: None,
            },
            &[],
        )
        .unwrap();

        let stored: ReceiptResponse = app
            .wrap()
            .query_wasm_smart(
                contract_addr.clone(),
                &QueryMsg::GetReceipt {
                    receipt_hash: receipt_hash.clone(),
                },
            )
            .unwrap();
        let receipt = stored.receipt.expect("recibo ancorado deve ser retornado");
        assert_eq!(receipt.sequence, 1);
        assert_eq!(receipt.parent_hash, ZERO_BYTES32_HEX);
        assert_eq!(receipt.mmr_root, receipt_hash);

        // 2. Assinatura high-s -> REJECTED_HIGH_S_SIGNATURE.
        let hash_high_s =
            "0x2222222222222222222222222222222222222222222222222222222222222222".to_string();
        let (_, valid_sig_2) =
            sign_canonical_payload(42, &source_chain, &hash_high_s, 1_765_123_459);
        let high_s_err = app
            .execute_contract(
                relayer.clone(),
                contract_addr.clone(),
                &ExecuteMsg::AnchorReceipt {
                    source_chain: source_chain.clone(),
                    receipt_hash: hash_high_s,
                    timestamp: 1_765_123_459,
                    emitter_address: emitter_hex.clone(),
                    signature: to_high_s_signature(&valid_sig_2),
                    model_id: None,
                    chat_seed: None,
                    functional_evidence: None,
                },
                &[],
            )
            .unwrap_err();
        assert!(
            high_s_err
                .root_cause()
                .to_string()
                .contains("REJECTED_HIGH_S_SIGNATURE"),
            "erro esperado REJECTED_HIGH_S_SIGNATURE, obtido: {high_s_err:?}"
        );

        // 3. Remetente não listado -> REJECTED_UNAUTHORIZED_RELAYER.
        let unauth_hash =
            "0x3333333333333333333333333333333333333333333333333333333333333333".to_string();
        let (_, unauth_sig) =
            sign_canonical_payload(42, &source_chain, &unauth_hash, 1_765_123_457);
        let unauth_err = app
            .execute_contract(
                outsider,
                contract_addr.clone(),
                &ExecuteMsg::AnchorReceipt {
                    source_chain: source_chain.clone(),
                    receipt_hash: unauth_hash,
                    timestamp: 1_765_123_457,
                    emitter_address: emitter_hex.clone(),
                    signature: unauth_sig,
                    model_id: None,
                    chat_seed: None,
                    functional_evidence: None,
                },
                &[],
            )
            .unwrap_err();
        assert!(
            unauth_err
                .root_cause()
                .to_string()
                .contains("REJECTED_UNAUTHORIZED_RELAYER"),
            "erro esperado REJECTED_UNAUTHORIZED_RELAYER, obtido: {unauth_err:?}"
        );

        // 4. Segundo recibo via Axelar GMP -> sucesso (sequence = 2, cota 2/2 esgotada).
        let hash_gmp =
            "0x4444444444444444444444444444444444444444444444444444444444444444".to_string();
        let (_, sig_gmp) = sign_canonical_payload(42, &source_chain, &hash_gmp, 1_765_123_460);
        let gmp_payload = to_json_binary(&AxelarReceiptPayload {
            receipt_hash: hash_gmp.clone(),
            timestamp: 1_765_123_460,
            emitter_address: emitter_hex.clone(),
            signature: sig_gmp,
            model_id: None,
            chat_seed: None,
            functional_evidence: None,
        })
        .unwrap();
        app.execute_contract(
            ibc_receiver,
            contract_addr.clone(),
            &ExecuteMsg::ExecuteAxelarGmp {
                source_chain: source_chain.clone(),
                source_address: action_gate_addr,
                payload: gmp_payload,
            },
            &[],
        )
        .unwrap();

        // 5. Terceiro recibo do mesmo emissor -> REJECTED_RATE_LIMIT_EXCEEDED.
        let hash_over_limit =
            "0x5555555555555555555555555555555555555555555555555555555555555555".to_string();
        let (_, sig_over_limit) =
            sign_canonical_payload(42, &source_chain, &hash_over_limit, 1_765_123_461);
        let rate_err = app
            .execute_contract(
                relayer,
                contract_addr.clone(),
                &ExecuteMsg::AnchorReceipt {
                    source_chain,
                    receipt_hash: hash_over_limit,
                    timestamp: 1_765_123_461,
                    emitter_address: emitter_hex,
                    signature: sig_over_limit,
                    model_id: None,
                    chat_seed: None,
                    functional_evidence: None,
                },
                &[],
            )
            .unwrap_err();
        assert!(
            rate_err
                .root_cause()
                .to_string()
                .contains("REJECTED_RATE_LIMIT_EXCEEDED"),
            "erro esperado REJECTED_RATE_LIMIT_EXCEEDED, obtido: {rate_err:?}"
        );

        let state: AnchorStateResponse = app
            .wrap()
            .query_wasm_smart(contract_addr, &QueryMsg::GetAnchorState {})
            .unwrap();
        assert_eq!(state.sequence, 2);
        assert_eq!(state.latest_receipt_hash, hash_gmp);
    }

    fn unescape_bash_printf_q(escaped: &str) -> String {
        let mut out = String::with_capacity(escaped.len());
        let mut chars = escaped.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else {
                out.push(ch);
            }
        }
        out
    }

    #[test]
    fn deploy_script_dry_run_instantiate_msg_deserializes() {
        #[derive(cosmwasm_schema::serde::Deserialize)]
        #[serde(crate = "cosmwasm_schema::serde")]
        struct TrustManifestView {
            axelar_gmp_profile: TrustManifestProfile,
            reason_codes: Vec<String>,
        }

        #[derive(cosmwasm_schema::serde::Deserialize)]
        #[serde(crate = "cosmwasm_schema::serde")]
        struct TrustManifestProfile {
            activation_procedure: Vec<String>,
        }

        let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let script_path = manifest_dir.join("scripts/deploy_juno_feepay.sh");

        let output = std::process::Command::new("bash")
            .arg(&script_path)
            .arg("--dry-run")
            .output()
            .expect("falha ao executar deploy_juno_feepay.sh --dry-run");
        assert!(
            output.status.success(),
            "deploy_juno_feepay.sh --dry-run falhou: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let stdout = String::from_utf8(output.stdout).expect("saída UTF-8 inválida");
        let instantiate_line = stdout
            .lines()
            .find(|line| line.starts_with("[dry-run] junod tx wasm instantiate "))
            .expect("linha de instantiate não encontrada na saída do --dry-run");

        let tokens: Vec<&str> = instantiate_line.split_whitespace().collect();
        // [dry-run] junod tx wasm instantiate <code_id> <INIT_MSG> --from ...
        assert!(
            tokens.len() > 6,
            "formato inesperado da linha instantiate: {instantiate_line}"
        );
        let init_msg_json = unescape_bash_printf_q(tokens[6]);
        let parsed: InstantiateMsg = from_json(init_msg_json.as_bytes()).unwrap_or_else(|err| {
            panic!("INIT_MSG emitido pelo script não desserializa em InstantiateMsg: {err}\nJSON: {init_msg_json}")
        });
        assert_eq!(
            parsed.rate_limit,
            Some(RateLimitConfig {
                max_receipts_per_epoch: 100,
                epoch_duration_secs: 3600,
            })
        );
        assert!(!parsed.allowed_relayers.is_empty());
        assert!(!parsed.emitter_addresses.is_empty());

        let trust_manifest_raw =
            std::fs::read_to_string(manifest_dir.join("axelar-trust-declaration.v1.json"))
                .expect("falha ao ler axelar-trust-declaration.v1.json");
        let trust_schema_raw =
            std::fs::read_to_string(manifest_dir.join("axelar-trust-declaration.schema.json"))
                .expect("falha ao ler axelar-trust-declaration.schema.json");

        for stale in [
            "AddAllowedRelayer",
            "ConfigureGmpReceiver",
            "REJECTED_GMP_INACTIVE",
        ] {
            assert!(
                !trust_manifest_raw.contains(stale),
                "axelar-trust-declaration.v1.json ainda contém identificador obsoleto: {stale}"
            );
            assert!(
                !trust_schema_raw.contains(stale),
                "axelar-trust-declaration.schema.json ainda contém identificador obsoleto: {stale}"
            );
        }

        let manifest: TrustManifestView = from_json(trust_manifest_raw.as_bytes())
            .expect("falha ao desserializar axelar-trust-declaration.v1.json");
        let procedure_joined = manifest.axelar_gmp_profile.activation_procedure.join("\n");
        assert!(procedure_joined.contains("UpdateAllowedRelayers"));
        assert!(procedure_joined.contains("UpdateAxelarConfig"));

        let contract_error_prefixes = [
            ContractError::HighSSignature {
                emitter_address: "e".to_string(),
            }
            .to_string(),
            ContractError::RateLimitExceeded {
                emitter_address: "e".to_string(),
                limit: 1,
                epoch: 0,
            }
            .to_string(),
            ContractError::UnauthorizedRelayer {
                sender: "s".to_string(),
            }
            .to_string(),
            ContractError::AxelarNotConfigured {}.to_string(),
        ];

        assert!(manifest
            .reason_codes
            .iter()
            .any(|code| code == "REJECTED_AXELAR_NOT_CONFIGURED"));
        for code in &manifest.reason_codes {
            let matches_contract_error = contract_error_prefixes
                .iter()
                .any(|err_str| err_str.starts_with(code.as_str()));
            let is_operational_feepay_code = code == "REJECTED_SPONSOR_EXHAUSTED";
            assert!(
                matches_contract_error || is_operational_feepay_code,
                "reason_code '{code}' em axelar-trust-declaration.v1.json não corresponde a ContractError nem a REJECTED_SPONSOR_EXHAUSTED"
            );
        }
    }

    #[test]
    fn deploy_script_dry_run_matches_cosmwasm_schema() {
        use std::path::Path;
        use std::process::Command;

        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let schema_path = manifest_dir.join("schema").join("receipt-anchor.json");
        let schema_raw = std::fs::read_to_string(&schema_path).expect(
            "schema/receipt-anchor.json deve existir e ser gerado via cargo run --bin schema",
        );

        // Confirma que o schema versionado coincide exatamente com a API atual gerada por cosmwasm-schema.
        let expected_api = cosmwasm_schema::generate_api! {
            instantiate: InstantiateMsg,
            execute: ExecuteMsg,
            query: QueryMsg,
        }
        .render();
        let expected_json = expected_api
            .to_string()
            .expect("API gerada deve serializar em JSON");
        assert_eq!(
            schema_raw.trim(),
            expected_json.trim(),
            "schema/receipt-anchor.json divergiu dos tipos Rust; execute `cargo run --bin schema`"
        );

        let instantiate_schema = cosmwasm_schema::schema_for!(InstantiateMsg);
        let instantiate_obj = instantiate_schema
            .schema
            .object
            .as_ref()
            .expect("subschema instantiate deve ser um objeto JSON Schema");
        assert!(
            matches!(
                instantiate_obj.additional_properties.as_deref(),
                Some(cosmwasm_schema::schemars::schema::Schema::Bool(false))
            ),
            "InstantiateMsg deve impor additionalProperties=false"
        );
        assert!(instantiate_obj.properties.contains_key("rate_limit"));
        assert!(!instantiate_obj
            .properties
            .contains_key("rate_limit_max_receipts"));
        assert!(!instantiate_obj
            .properties
            .contains_key("rate_limit_window_secs"));

        // Executa deploy_juno_feepay.sh --dry-run e extrai o JSON passado a `junod tx wasm instantiate`.
        let script_path = manifest_dir.join("scripts").join("deploy_juno_feepay.sh");
        let output = Command::new("bash")
            .arg(&script_path)
            .arg("--dry-run")
            .output()
            .expect("falha ao executar scripts/deploy_juno_feepay.sh --dry-run");
        assert!(
            output.status.success(),
            "deploy_juno_feepay.sh --dry-run falhou: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).expect("stdout deve ser UTF-8 válido");
        let instantiate_line = stdout
            .lines()
            .find(|line| line.contains("junod tx wasm instantiate"))
            .expect("dry-run deve emitir comando `junod tx wasm instantiate`");

        let json_start = instantiate_line
            .find('{')
            .expect("linha instantiate deve conter payload JSON");
        let json_end = instantiate_line
            .rfind('}')
            .expect("linha instantiate deve conter fechamento do JSON");
        let raw_init_msg = &instantiate_line[json_start..=json_end];
        let unescaped_init_msg = raw_init_msg
            .replace("\\\"", "\"")
            .replace("\\{", "{")
            .replace("\\}", "}")
            .replace("\\[", "[")
            .replace("\\]", "]")
            .replace("\\:", ":")
            .replace("\\,", ",");

        // Deserialização estrita com #[cw_serde] (deny_unknown_fields) contra InstantiateMsg.
        let parsed: InstantiateMsg = from_json(unescaped_init_msg.as_bytes()).unwrap_or_else(|e| {
            panic!("INIT_MSG do deploy_juno_feepay.sh divergiu de InstantiateMsg ({e}): {unescaped_init_msg}")
        });
        assert_eq!(parsed.rate_limit, Some(RateLimitConfig::default()));
        assert!(!parsed.allowed_relayers.is_empty());
        assert!(!parsed.emitter_addresses.is_empty());

        // Valida axelar-trust-declaration.v1.json contra nomes canônicos do contrato e error.rs.
        let manifest_raw =
            std::fs::read_to_string(manifest_dir.join("axelar-trust-declaration.v1.json"))
                .expect("axelar-trust-declaration.v1.json deve existir");
        assert!(
            !manifest_raw.contains("AddAllowedRelayer")
                && !manifest_raw.contains("ConfigureGmpReceiver")
                && !manifest_raw.contains("REJECTED_GMP_INACTIVE"),
            "axelar-trust-declaration.v1.json não pode conter nomes obsoletos"
        );
        assert!(manifest_raw.contains("ExecuteMsg::UpdateAllowedRelayers"));
        assert!(manifest_raw.contains("ExecuteMsg::UpdateAxelarConfig"));
        assert!(manifest_raw.contains("REJECTED_AXELAR_NOT_CONFIGURED"));

        let trust_schema_raw =
            std::fs::read_to_string(manifest_dir.join("axelar-trust-declaration.schema.json"))
                .expect("axelar-trust-declaration.schema.json deve existir");
        assert!(!trust_schema_raw.contains("REJECTED_GMP_INACTIVE"));
        assert!(trust_schema_raw.contains("REJECTED_AXELAR_NOT_CONFIGURED"));
    }

    #[test]
    fn test_anchor_rejects_confirmado_without_hardware_attestation() {
        let mut deps = mock_dependencies();
        let admin = deps.api.addr_make("admin");
        let relayer = deps.api.addr_make("relayer");
        let env = mock_env();

        let source_chain = "arbitrum".to_string();
        let receipt_hash =
            "0x1111111111111111111111111111111111111111111111111111111111111111".to_string();
        let timestamp = 1_765_100_000u64;
        let (emitter_hex, sig) =
            sign_canonical_payload(21, &source_chain, &receipt_hash, timestamp);

        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: admin.to_string(),
                allowed_relayers: vec![relayer.to_string()],
                emitter_addresses: vec![emitter_hex.clone()],
                rate_limit: None,
                axelar_gmp: None,
            },
        )
        .unwrap();

        let valid_digest =
            "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();

        // 1. CONFIRMADO com in_memory_simulation deve falhar fechado com REJECTED_UNVERIFIED_EVIDENCE.
        let err_sim = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: source_chain.clone(),
                receipt_hash: receipt_hash.clone(),
                timestamp,
                emitter_address: emitter_hex.clone(),
                signature: sig.clone(),
                model_id: Some("arkhe-model-v1".to_string()),
                chat_seed: None,
                functional_evidence: Some(FunctionalEvidenceRef {
                    evidence_digest: valid_digest.clone(),
                    provenance: "in_memory_simulation".to_string(),
                    tau_label: "CONFIRMADO".to_string(),
                    prereg_id: "prereg-acal-v1".to_string(),
                }),
            },
        )
        .unwrap_err();
        assert!(
            err_sim.to_string().contains("REJECTED_UNVERIFIED_EVIDENCE"),
            "esperado REJECTED_UNVERIFIED_EVIDENCE, obtido: {err_sim}"
        );

        // 2. CONFIRMADO com evidence_digest nulo (32 bytes zero) deve falhar fechado.
        let err_zero = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: source_chain.clone(),
                receipt_hash: receipt_hash.clone(),
                timestamp,
                emitter_address: emitter_hex.clone(),
                signature: sig.clone(),
                model_id: Some("arkhe-model-v1".to_string()),
                chat_seed: None,
                functional_evidence: Some(FunctionalEvidenceRef {
                    evidence_digest: ZERO_BYTES32_HEX.to_string(),
                    provenance: "hardware_attested".to_string(),
                    tau_label: "CONFIRMADO".to_string(),
                    prereg_id: "prereg-acal-v1".to_string(),
                }),
            },
        )
        .unwrap_err();
        assert!(err_zero
            .to_string()
            .contains("REJECTED_UNVERIFIED_EVIDENCE"));

        // 3. Alegação fenomenal em metadados deve falhar fechado com REJECTED_UNVERIFIED_EVIDENCE.
        let err_phenom = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: source_chain.clone(),
                receipt_hash: receipt_hash.clone(),
                timestamp,
                emitter_address: emitter_hex.clone(),
                signature: sig.clone(),
                model_id: Some("sentient-qualia-model".to_string()),
                chat_seed: None,
                functional_evidence: Some(FunctionalEvidenceRef {
                    evidence_digest: valid_digest.clone(),
                    provenance: "hardware_attested".to_string(),
                    tau_label: "CONFIRMADO".to_string(),
                    prereg_id: "prereg-acal-v1".to_string(),
                }),
            },
        )
        .unwrap_err();
        assert!(err_phenom
            .to_string()
            .contains("REJECTED_UNVERIFIED_EVIDENCE"));

        // 4. CONFIRMADO com hardware_attested, digest 32 bytes não nulo e CommitPrereg prévio deve ancorar e persistir.
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::CommitPrereg {
                prereg_id: "prereg-acal-v1".to_string(),
                protocol_hash: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                    .to_string(),
                seed_count: 5,
            },
        )
        .unwrap();

        let ok_resp = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain,
                receipt_hash: receipt_hash.clone(),
                timestamp,
                emitter_address: emitter_hex,
                signature: sig,
                model_id: Some("arkhe-model-v1".to_string()),
                chat_seed: None,
                functional_evidence: Some(FunctionalEvidenceRef {
                    evidence_digest: valid_digest.clone(),
                    provenance: "hardware_attested".to_string(),
                    tau_label: "CONFIRMADO".to_string(),
                    prereg_id: "prereg-acal-v1".to_string(),
                }),
            },
        )
        .unwrap();
        assert!(ok_resp
            .attributes
            .iter()
            .any(|a| a.key == "tau_label" && a.value == "CONFIRMADO"));

        let stored = query_get_receipt(deps.as_ref(), receipt_hash)
            .unwrap()
            .receipt
            .expect("recibo ancorado deve existir");
        assert_eq!(
            stored.functional_evidence,
            Some(FunctionalEvidenceRef {
                evidence_digest: valid_digest,
                provenance: "hardware_attested".to_string(),
                tau_label: "CONFIRMADO".to_string(),
                prereg_id: "prereg-acal-v1".to_string(),
            })
        );
    }

    #[test]
    fn test_rejects_eval_receipt_without_prior_prereg_commitment() {
        let mut deps = mock_dependencies();
        let admin = deps.api.addr_make("admin");
        let relayer = deps.api.addr_make("relayer");
        let ibc_receiver = deps.api.addr_make("axelar_ibc_receiver");
        let outsider = deps.api.addr_make("outsider");
        let mut env = mock_env();
        env.block.time = cosmwasm_std::Timestamp::from_seconds(1_765_000_000);

        let source_chain = "arbitrum".to_string();
        let action_gate_addr = "0x1234567890abcdef1234567890abcdef12345678".to_string();
        let receipt_hash =
            "0x2222222222222222222222222222222222222222222222222222222222222222".to_string();
        let evidence_digest =
            "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".to_string();
        let protocol_hash =
            "0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_string();
        let prereg_id = "acal-ablation-2026-01".to_string();

        let receipt_ts_valid = 1_765_000_100u64;
        let (emitter_hex, sig_valid) =
            sign_canonical_payload(31, &source_chain, &receipt_hash, receipt_ts_valid);

        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: admin.to_string(),
                allowed_relayers: vec![relayer.to_string(), ibc_receiver.to_string()],
                emitter_addresses: vec![emitter_hex.clone()],
                rate_limit: None,
                axelar_gmp: Some(AxelarGmpConfigMsg {
                    ibc_receiver: ibc_receiver.to_string(),
                    allowed_source_chains: vec![source_chain.clone()],
                    allowed_source_addresses: vec![action_gate_addr.clone()],
                    trust_declaration: valid_trust_declaration(),
                }),
            },
        )
        .unwrap();

        // 1. Ancoragem de recibo de avaliação sem CommitPrereg prévio -> REJECTED_MISSING_PREREG_COMMITMENT.
        let missing_err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: source_chain.clone(),
                receipt_hash: receipt_hash.clone(),
                timestamp: receipt_ts_valid,
                emitter_address: emitter_hex.clone(),
                signature: sig_valid.clone(),
                model_id: Some("arkhe-acal-eval-v1".to_string()),
                chat_seed: None,
                functional_evidence: Some(FunctionalEvidenceRef {
                    evidence_digest: evidence_digest.clone(),
                    provenance: "hardware_attested".to_string(),
                    tau_label: "CONFIRMADO".to_string(),
                    prereg_id: prereg_id.clone(),
                }),
            },
        )
        .unwrap_err();
        assert!(
            missing_err
                .to_string()
                .contains("REJECTED_MISSING_PREREG_COMMITMENT"),
            "erro esperado REJECTED_MISSING_PREREG_COMMITMENT, obtido: {missing_err}"
        );

        // 2. Recibo com prereg_id vazio -> REJECTED_MISSING_PREREG_COMMITMENT.
        let empty_prereg_err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: source_chain.clone(),
                receipt_hash: receipt_hash.clone(),
                timestamp: receipt_ts_valid,
                emitter_address: emitter_hex.clone(),
                signature: sig_valid.clone(),
                model_id: Some("arkhe-acal-eval-v1".to_string()),
                chat_seed: None,
                functional_evidence: Some(FunctionalEvidenceRef {
                    evidence_digest: evidence_digest.clone(),
                    provenance: "hardware_attested".to_string(),
                    tau_label: "CONFIRMADO".to_string(),
                    prereg_id: "   ".to_string(),
                }),
            },
        )
        .unwrap_err();
        assert!(
            empty_prereg_err
                .to_string()
                .contains("REJECTED_MISSING_PREREG_COMMITMENT"),
            "erro esperado REJECTED_MISSING_PREREG_COMMITMENT, obtido: {empty_prereg_err}"
        );

        // 3. Via Axelar GMP também exige CommitPrereg prévio (sem rota de contorno).
        let gmp_payload = to_json_binary(&AxelarReceiptPayload {
            receipt_hash: receipt_hash.clone(),
            timestamp: receipt_ts_valid,
            emitter_address: emitter_hex.clone(),
            signature: sig_valid.clone(),
            model_id: Some("arkhe-acal-eval-v1".to_string()),
            chat_seed: None,
            functional_evidence: Some(FunctionalEvidenceRef {
                evidence_digest: evidence_digest.clone(),
                provenance: "hardware_attested".to_string(),
                tau_label: "CONFIRMADO".to_string(),
                prereg_id: prereg_id.clone(),
            }),
        })
        .unwrap();
        let gmp_missing_err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&ibc_receiver, &[]),
            ExecuteMsg::ExecuteAxelarGmp {
                source_chain: source_chain.clone(),
                source_address: action_gate_addr,
                payload: gmp_payload,
            },
        )
        .unwrap_err();
        assert!(
            gmp_missing_err
                .to_string()
                .contains("REJECTED_MISSING_PREREG_COMMITMENT"),
            "erro esperado REJECTED_MISSING_PREREG_COMMITMENT via Axelar GMP, obtido: {gmp_missing_err}"
        );

        // Estado on-chain não sofreu mutação após rejeições.
        let state_before: AnchorStateResponse =
            from_json(query(deps.as_ref(), env.clone(), QueryMsg::GetAnchorState {}).unwrap())
                .unwrap();
        assert_eq!(state_before.sequence, 0);

        // 4. Remetente não autorizado e parâmetros inválidos são rejeitados em CommitPrereg.
        let unauth_commit_err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&outsider, &[]),
            ExecuteMsg::CommitPrereg {
                prereg_id: prereg_id.clone(),
                protocol_hash: protocol_hash.clone(),
                seed_count: 5,
            },
        )
        .unwrap_err();
        assert!(unauth_commit_err
            .to_string()
            .contains("REJECTED_UNAUTHORIZED_RELAYER"));

        let zero_seeds_err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::CommitPrereg {
                prereg_id: prereg_id.clone(),
                protocol_hash: protocol_hash.clone(),
                seed_count: 0,
            },
        )
        .unwrap_err();
        assert!(zero_seeds_err
            .to_string()
            .contains("REJECTED_INVALID_PREREG_COMMITMENT"));

        // 5. CommitPrereg válido persiste compromisso imutável e pode ser consultado via QueryMsg::PreregCommitment.
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::CommitPrereg {
                prereg_id: prereg_id.clone(),
                protocol_hash: protocol_hash.clone(),
                seed_count: 5,
            },
        )
        .unwrap();

        let queried: PreregCommitmentResponse = from_json(
            query(
                deps.as_ref(),
                env.clone(),
                QueryMsg::PreregCommitment {
                    prereg_id: prereg_id.clone(),
                },
            )
            .unwrap(),
        )
        .unwrap();
        let commitment = queried
            .commitment
            .expect("compromisso CommitPrereg deve estar persistido");
        assert_eq!(commitment.prereg_id, prereg_id);
        assert_eq!(commitment.protocol_hash, protocol_hash);
        assert_eq!(commitment.seed_count, 5);
        assert_eq!(commitment.committed_by, relayer);
        assert_eq!(commitment.committed_at, 1_765_000_000);

        // 6. Imutabilidade WORM: tentativa de sobrescrever prereg_id já comprometido falha fechado.
        let dup_commit_err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            ExecuteMsg::CommitPrereg {
                prereg_id: prereg_id.clone(),
                protocol_hash: "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
                    .to_string(),
                seed_count: 10,
            },
        )
        .unwrap_err();
        assert!(dup_commit_err
            .to_string()
            .contains("REJECTED_DUPLICATE_PREREG_COMMITMENT"));

        // 7. Monotonicidade temporal estrita (committed_at < receipt_timestamp):
        //    timestamp == committed_at e timestamp < committed_at devem falhar fechado.
        for bad_ts in [1_765_000_000u64, 1_764_999_999u64] {
            let bad_hash = format!("0x{:064x}", bad_ts);
            let (_, bad_sig) = sign_canonical_payload(31, &source_chain, &bad_hash, bad_ts);
            let ts_err = execute(
                deps.as_mut(),
                env.clone(),
                message_info(&relayer, &[]),
                ExecuteMsg::AnchorReceipt {
                    source_chain: source_chain.clone(),
                    receipt_hash: bad_hash,
                    timestamp: bad_ts,
                    emitter_address: emitter_hex.clone(),
                    signature: bad_sig,
                    model_id: Some("arkhe-acal-eval-v1".to_string()),
                    chat_seed: None,
                    functional_evidence: Some(FunctionalEvidenceRef {
                        evidence_digest: evidence_digest.clone(),
                        provenance: "hardware_attested".to_string(),
                        tau_label: "CONFIRMADO".to_string(),
                        prereg_id: prereg_id.clone(),
                    }),
                },
            )
            .unwrap_err();
            assert!(
                ts_err
                    .to_string()
                    .contains("REJECTED_MISSING_PREREG_COMMITMENT"),
                "timestamp {bad_ts} <= committed_at deve falhar com REJECTED_MISSING_PREREG_COMMITMENT, obtido: {ts_err}"
            );
        }

        // 8. Recibo de avaliação com CommitPrereg prévio e committed_at < receipt_timestamp ancora com sucesso.
        let ok_resp = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain,
                receipt_hash: receipt_hash.clone(),
                timestamp: receipt_ts_valid,
                emitter_address: emitter_hex,
                signature: sig_valid,
                model_id: Some("arkhe-acal-eval-v1".to_string()),
                chat_seed: None,
                functional_evidence: Some(FunctionalEvidenceRef {
                    evidence_digest: evidence_digest.clone(),
                    provenance: "hardware_attested".to_string(),
                    tau_label: "CONFIRMADO".to_string(),
                    prereg_id: prereg_id.clone(),
                }),
            },
        )
        .unwrap();
        assert!(ok_resp
            .attributes
            .iter()
            .any(|a| a.key == "prereg_id" && a.value == prereg_id));

        let stored = query_get_receipt(deps.as_ref(), receipt_hash)
            .unwrap()
            .receipt
            .expect("recibo de avaliação ancorado deve existir");
        assert_eq!(stored.sequence, 1);
        assert_eq!(
            stored.functional_evidence,
            Some(FunctionalEvidenceRef {
                evidence_digest,
                provenance: "hardware_attested".to_string(),
                tau_label: "CONFIRMADO".to_string(),
                prereg_id,
            })
        );
    }
}
