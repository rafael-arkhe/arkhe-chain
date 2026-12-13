#[cfg(not(feature = "library"))]
use cosmwasm_std::entry_point;
use cosmwasm_std::{
    from_json, to_json_binary, Addr, Binary, Deps, DepsMut, Env, MessageInfo, Response, StdResult,
    Storage,
};
use cw2::set_contract_version;
use sha2::{Digest, Sha256};
use sha3::Keccak256;

use crate::error::ContractError;
use crate::msg::{
    AnchorStateResponse, AxelarGmpConfigMsg, AxelarReceiptPayload, ConfigResponse, ExecuteMsg,
    InstantiateMsg, IssuerRateLimitResponse, QueryMsg, ReceiptResponse, TrustDeclarationResponse,
};
use crate::state::{
    AnchorState, AnchoredReceipt, AxelarGmpConfig, AxelarTrustDeclaration, Config, RateLimitConfig,
    ANCHOR_STATE, CONFIG, EMITTER_BLOCK_COUNTS, EMITTER_DAY_COUNTS, ISSUER_EPOCH_COUNTS, MMR_PEAKS,
    RECEIPTS, RECEIPTS_BY_SEQUENCE, REQUIRED_AXELAR_QUORUM_DENOMINATOR,
    REQUIRED_AXELAR_QUORUM_NUMERATOR, REQUIRED_AXELAR_VALIDATOR_SET_SIZE,
    REQUIRED_AXELAR_VOTING_MODEL,
};

const CONTRACT_NAME: &str = "crates.io:receipt-anchor";
const CONTRACT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Hash nulo de 32 bytes em hex com prefixo `0x`, compatível com `bytes32(0)` no Solidity.
pub const ZERO_BYTES32_HEX: &str =
    "0x0000000000000000000000000000000000000000000000000000000000000000";

/// Limite padrão de ancoragens por emissor em um mesmo bloco.
pub const DEFAULT_MAX_ANCHORS_PER_BLOCK: u64 = 10;

/// Limite padrão de ancoragens por emissor em um mesmo dia UTC.
pub const DEFAULT_MAX_ANCHORS_PER_DAY: u64 = 1_000;

/// Quantidade de segundos em um dia UTC.
const SECONDS_PER_DAY: u64 = 86_400;

/// Ordem do subgrupo secp256k1 (`n`) em big-endian de 32 bytes.
pub const SECP256K1_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// Metade da ordem secp256k1 (`floor(n / 2)`) para imposição estrita de normalização low-`s`.
pub const SECP256K1_HALF_N: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

struct AnchorReceiptInput {
    source_chain: String,
    receipt_hash: String,
    timestamp: u64,
    emitter_address: String,
    signature: Binary,
    model_id: Option<String>,
    chat_seed: Option<String>,
    axelar_source_address: Option<String>,
}

/// Verifica explicitamente se o componente `s` de uma assinatura compacta secp256k1 (`r || s`)
/// satisfaz a invariante canônica low-`s` (`1 <= s <= SECP256K1_HALF_N`).
///
/// DEVE ser executada estritamente antes de `deps.api.secp256k1_verify`, pois o runtime
/// CosmWasm não rejeita assinaturas high-`s` maleáveis por conta própria.
pub fn is_low_s(sig: &[u8]) -> bool {
    if sig.len() != 64 {
        return false;
    }
    let s = &sig[32..];
    let zero = [0u8; 32];
    s != zero && s <= SECP256K1_HALF_N.as_slice()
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

/// Codifica bytes em hexadecimal minúsculo com prefixo `0x`.
fn encode_bytes32_hex(bytes: &[u8; 32]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(66);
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

/// Converte `receipt_hash` em folha MMR de 32 bytes.
///
/// Se `receipt_hash` for um valor `bytes32` hexadecimal válido (64 dígitos hex com ou sem `0x`),
/// usa os 32 bytes diretamente para paridade exata com `WormGraphReceiptAnchor.sol`; caso contrário,
/// aplica `Keccak256(receipt_hash.as_bytes())`.
fn receipt_hash_to_mmr_leaf(receipt_hash: &str) -> [u8; 32] {
    let normalized = normalize_hex(receipt_hash);
    if normalized.len() == 64 {
        if let Ok(bytes) = decode_hex(&normalized) {
            if bytes.len() == 32 {
                let mut leaf = [0u8; 32];
                leaf.copy_from_slice(&bytes);
                return leaf;
            }
        }
    }
    let digest = Keccak256::digest(receipt_hash.as_bytes());
    let mut leaf = [0u8; 32];
    leaf.copy_from_slice(&digest);
    leaf
}

/// Calcula `keccak256(left || right)`, espelhando `keccak256(abi.encodePacked(left, right))`.
fn keccak256_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(left);
    hasher.update(right);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Anexa uma folha ao MMR persistido em `PEAKS` e retorna `(nova_raiz_mmr, max_peak_height)`.
///
/// Mantém paridade determinística com `_appendMmrLeaf` em `contracts/agievm/src/WormGraphReceiptAnchor.sol`.
fn append_mmr_leaf(
    storage: &mut dyn Storage,
    leaf: [u8; 32],
    leaf_index: u64,
    current_max_peak_height: u8,
) -> StdResult<([u8; 32], u8)> {
    let mut node = leaf;
    let mut height: u8 = 0;
    let mut idx = leaf_index;
    let zero = [0u8; 32];

    while (idx & 1) == 1 {
        let left_peak = PEAKS.may_load(storage, height)?.unwrap_or(zero);
        PEAKS.save(storage, height, &zero)?;
        node = keccak256_pair(&left_peak, &node);
        idx >>= 1;
        height = height.wrapping_add(1);
    }

    PEAKS.save(storage, height, &node)?;
    let max_peak_height = current_max_peak_height.max(height);

    let mut root = zero;
    let mut current = max_peak_height;
    loop {
        let peak = PEAKS.may_load(storage, current)?.unwrap_or(zero);
        if peak != zero {
            root = if root == zero {
                peak
            } else {
                keccak256_pair(&root, &peak)
            };
        }
        if current == 0 {
            break;
        }
        current -= 1;
    }

    Ok((root, max_peak_height))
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

/// Valida os limites da assinatura compacta `r || s` antes de `secp256k1_verify`.
///
/// Retorna `ContractError::HighSSignature` (`REJECTED_HIGH_S_SIGNATURE`) quando `s > SECP256K1_HALF_N`
/// e `ContractError::InvalidSignature` para assinatura malformada ou `r`/`s` nulos.
fn validate_compact_signature_low_s(
    sig: &[u8],
    emitter_address: &str,
) -> Result<(), ContractError> {
    if sig.len() != 64 {
        return Err(ContractError::InvalidSignature {
            emitter_address: emitter_address.to_string(),
            reason: format!(
                "assinatura compacta deve ter exatamente 64 bytes; obtidos {} bytes",
                sig.len()
            ),
        });
    }

    let r = &sig[..32];
    let s = &sig[32..];
    let zero = [0u8; 32];

    if r == zero || r >= SECP256K1_N.as_slice() {
        return Err(ContractError::InvalidSignature {
            emitter_address: emitter_address.to_string(),
            reason: "componente r fora do intervalo [1, n - 1]".to_string(),
        });
    }

    if s == zero {
        return Err(ContractError::InvalidSignature {
            emitter_address: emitter_address.to_string(),
            reason: "componente s igual a zero".to_string(),
        });
    }

    if !is_low_s(sig) {
        return Err(ContractError::HighSSignature {
            emitter_address: emitter_address.to_string(),
        });
    }

    Ok(())
}

/// Verifica os limites de taxa por emissor (por bloco e por dia UTC) sem mutar estado.
fn check_rate_limit(
    storage: &dyn Storage,
    config: &Config,
    emitter_address: &str,
    env: &Env,
) -> Result<(u64, u64, u64, u64), ContractError> {
    let block_height = env.block.height;
    let utc_day = env.block.time.seconds() / SECONDS_PER_DAY;

    let block_count = EMITTER_BLOCK_COUNTS
        .may_load(storage, (emitter_address, block_height))?
        .unwrap_or(0);
    if block_count >= config.max_anchors_per_block {
        return Err(ContractError::RateLimitExceeded {
            emitter_address: emitter_address.to_string(),
            window: "bloco".to_string(),
            limit: config.max_anchors_per_block,
        });
    }

    let day_count = EMITTER_DAY_COUNTS
        .may_load(storage, (emitter_address, utc_day))?
        .unwrap_or(0);
    if day_count >= config.max_anchors_per_day {
        return Err(ContractError::RateLimitExceeded {
            emitter_address: emitter_address.to_string(),
            window: "dia UTC".to_string(),
            limit: config.max_anchors_per_day,
        });
    }

    Ok((block_height, block_count, utc_day, day_count))
}

/// Inicializa o contrato validando `admin`, `allowed_relayers`, `emitter_addresses`,
/// limites de rate limit e o receptor Axelar GMP opcional (inicialmente inativo).
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn instantiate(
    deps: DepsMut,
    _env: Env,
    _info: MessageInfo,
    msg: InstantiateMsg,
) -> Result<Response, ContractError> {
    set_contract_version(deps.storage, CONTRACT_NAME, CONTRACT_VERSION)?;

/// Valida em modo fail-closed a declaração explícita de confiança Axelar GMP:
/// exatamente 50 validadores, modelo `quadratic_voting`, quórum `2/3` e `cw_hooks` desabilitado.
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
    if decl.cw_hooks_enabled {
        return Err(ContractError::InvalidTrustDeclaration {
            reason: "cw_hooks_enabled deve ser false (neutralizado pela Proposta 380 da Juno)"
                .to_string(),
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

    let max_anchors_per_block = msg
        .max_anchors_per_block
        .unwrap_or(DEFAULT_MAX_ANCHORS_PER_BLOCK);
    let max_anchors_per_day = msg
        .max_anchors_per_day
        .unwrap_or(DEFAULT_MAX_ANCHORS_PER_DAY);

    let config = Config {
        admin: admin.clone(),
        allowed_relayers: allowed_relayers.clone(),
        emitter_addresses: emitter_addresses.clone(),
        rate_limit,
        max_anchors_per_block,
        max_anchors_per_day,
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
        )
        .add_attribute("max_anchors_per_block", max_anchors_per_block.to_string())
        .add_attribute("max_anchors_per_day", max_anchors_per_day.to_string()))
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
            },
            "direct_relayer",
        ),
        ExecuteMsg::ReceiveGmpReceipt {
            source_chain,
            source_address,
            receipt_hash,
            timestamp,
            emitter_address,
            signature,
        } => execute_receive_gmp_receipt(
            deps,
            env,
            info,
            source_address,
            AnchorReceiptInput {
                source_chain,
                receipt_hash,
                timestamp,
                emitter_address,
                signature,
            },
        ),
        ExecuteMsg::ExecuteAxelarGmp {
            source_chain,
            source_address,
            payload,
        } => execute_axelar_gmp(deps, env, info, source_chain, source_address, payload),
        ExecuteMsg::UpdateAllowedRelayers { allowed_relayers } => {
            execute_update_allowed_relayers(deps, info, allowed_relayers)
        }
        ExecuteMsg::UpdateEmitterAddresses { emitter_addresses } => {
            execute_update_emitter_addresses(deps, info, emitter_addresses)
        }
        ExecuteMsg::UpdateRateLimit { rate_limit } => {
            execute_update_rate_limit(deps, info, rate_limit)
        }
        ExecuteMsg::UpdateRateLimits {
            max_anchors_per_block,
            max_anchors_per_day,
        } => execute_update_rate_limits(deps, info, max_anchors_per_block, max_anchors_per_day),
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

fn execute_update_rate_limits(
    deps: DepsMut,
    info: MessageInfo,
    max_anchors_per_block: u64,
    max_anchors_per_day: u64,
) -> Result<Response, ContractError> {
    let mut config = CONFIG.load(deps.storage)?;
    ensure_admin(&config, &info.sender)?;

    if !info.funds.is_empty() {
        return Err(ContractError::UnexpectedFunds {});
    }

    config.max_anchors_per_block = max_anchors_per_block;
    config.max_anchors_per_day = max_anchors_per_day;
    CONFIG.save(deps.storage, &config)?;

    Ok(Response::new()
        .add_attribute("action", "update_rate_limits")
        .add_attribute("admin", info.sender)
        .add_attribute("max_anchors_per_block", max_anchors_per_block.to_string())
        .add_attribute("max_anchors_per_day", max_anchors_per_day.to_string()))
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
        },
    )
}

fn execute_anchor(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    input: AnchorReceiptInput,
    transport_mode: &str,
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

    // 3. Impor verificação explícita `is_low_s` ESTRITAMENTE ANTES de `deps.api.secp256k1_verify`.
    // Rejeita assinaturas high-s com `REJECTED_HIGH_S_SIGNATURE`.
    validate_compact_signature_low_s(input.signature.as_slice(), &normalized_emitter)?;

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

    // 4. Verificar `SHA-256("{source_chain}:{receipt_hash}:{timestamp}")` contra `pubkey_bytes`
    // decodificado de `emitter_address` via `deps.api.secp256k1_verify`.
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

    // 5. Verificar limites de taxa por emissor (por época, por bloco e por dia UTC).
    let anchored_at = env.block.time.seconds();
    let epoch = anchored_at / config.rate_limit.epoch_duration_secs;
    let current_epoch_count = ISSUER_EPOCH_COUNTS
        .may_load(deps.storage, (normalized_emitter.as_str(), epoch))?
        .unwrap_or(0);
    if current_epoch_count >= config.rate_limit.max_receipts_per_epoch {
        return Err(ContractError::RateLimitExceeded {
            emitter_address: normalized_emitter,
            window: format!("época {epoch}"),
            limit: config.rate_limit.max_receipts_per_epoch,
        });
    }
    let (block_height, block_count, utc_day, day_count) =
        check_rate_limit(deps.storage, &config, &normalized_emitter, &env)?;

    // 6. Rejeitar duplicatas (imutabilidade WORM).
    if RECEIPTS.has(deps.storage, input.receipt_hash.as_str()) {
        return Err(ContractError::DuplicateReceipt {
            receipt_hash: input.receipt_hash,
        });
    }

    // 7. Atualizar sequência monotônica, parent_hash e raiz MMR determinística.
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

    // 8. Persistir recibo por hash e por sequência, e incrementar contadores de rate limit.
    let record = AnchoredReceipt {
        source_chain: input.source_chain.clone(),
        receipt_hash: input.receipt_hash.clone(),
        parent_hash: parent_hash.clone(),
        sequence: seq,
        mmr_root: mmr_root.clone(),
        emitter_address: normalized_emitter.clone(),
        timestamp: input.timestamp,
        anchored_at: now,
        signature: input.signature,
        model_id: input.model_id,
        chat_seed: input.chat_seed,
        axelar_source_address: input.axelar_source_address.clone(),
    };

    RECEIPTS.save(deps.storage, input.receipt_hash.as_str(), &record)?;
    RECEIPTS_BY_SEQUENCE.save(deps.storage, next_sequence, &record)?;
    ISSUER_EPOCH_COUNTS.save(
        deps.storage,
        (normalized_emitter.as_str(), epoch),
        &current_epoch_count.saturating_add(1),
    )?;
    EMITTER_BLOCK_COUNTS.save(
        deps.storage,
        (normalized_emitter.as_str(), block_height),
        &block_count.saturating_add(1),
    )?;
    EMITTER_DAY_COUNTS.save(
        deps.storage,
        (normalized_emitter.as_str(), utc_day),
        &day_count.saturating_add(1),
    )?;

    let mut resp = Response::new()
        .add_attribute("action", "anchor_receipt")
        .add_attribute("transport_mode", transport_mode)
        .add_attribute("source_chain", input.source_chain)
        .add_attribute("receipt_hash", input.receipt_hash)
        .add_attribute("parent_hash", parent_hash)
        .add_attribute("sequence", seq.to_string())
        .add_attribute("mmr_root", mmr_root)
        .add_attribute("emitter_address", normalized_emitter)
        .add_attribute("timestamp", input.timestamp.to_string())
        .add_attribute("anchored_at", now.to_string())
        .add_attribute("relayer", info.sender))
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
        QueryMsg::GetIssuerRateLimit { emitter_address } => {
            to_json_binary(&query_get_issuer_rate_limit(deps, emitter_address)?)
        }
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
    }
}

fn query_get_receipt(deps: Deps, receipt_hash: String) -> StdResult<ReceiptResponse> {
    let receipt = RECEIPTS.may_load(deps.storage, receipt_hash.as_str())?;
    Ok(ReceiptResponse { receipt })
}

fn query_get_receipt_by_sequence(deps: Deps, sequence: u64) -> StdResult<ReceiptResponse> {
    let receipt = match RECEIPT_HASH_BY_SEQUENCE.may_load(deps.storage, sequence)? {
        Some(hash) => RECEIPTS.may_load(deps.storage, hash.as_str())?,
        None => None,
    };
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

fn query_get_issuer_rate_limit(
    deps: Deps,
    emitter_address: String,
) -> StdResult<IssuerRateLimitResponse> {
    let normalized = normalize_hex(&emitter_address);
    let state = ISSUER_RATE_LIMITS.may_load(deps.storage, normalized.as_str())?;
    Ok(IssuerRateLimitResponse {
        emitter_address: normalized,
        state,
    })
}

fn query_get_config(deps: Deps) -> StdResult<ConfigResponse> {
    let config = CONFIG.load(deps.storage)?;
    Ok(ConfigResponse {
        admin: config.admin,
        allowed_relayers: config.allowed_relayers,
        emitter_addresses: config.emitter_addresses,
        rate_limit: config.rate_limit,
        max_anchors_per_block: config.max_anchors_per_block,
        max_anchors_per_day: config.max_anchors_per_day,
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

    /// API espiã para comprovar que `secp256k1_verify` nunca é invocado quando `is_low_s` falha.
    struct SpySecp256k1Api {
        inner: MockApi,
        verify_calls: Arc<AtomicUsize>,
    }

    impl Api for SpySecp256k1Api {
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
            self.inner.debug(message);
        }
    }

    fn spy_dependencies() -> (
        OwnedDeps<MockStorage, SpySecp256k1Api, MockQuerier>,
        Arc<AtomicUsize>,
    ) {
        let counter = Arc::new(AtomicUsize::new(0));
        let deps = OwnedDeps {
            storage: MockStorage::default(),
            api: SpySecp256k1Api {
                inner: MockApi::default(),
                verify_calls: Arc::clone(&counter),
            },
            querier: MockQuerier::default(),
            custom_query_type: std::marker::PhantomData,
        };
        (deps, counter)
    }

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
            .to_encoded_point(compressed)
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
        let pubkey_hex = encode_hex_lower(
            signing_key
                .verifying_key()
                .to_encoded_point(true)
                .as_bytes(),
        );

        let payload = format!("{source_chain}:{receipt_hash}:{timestamp}");
        let digest = Sha256::digest(payload.as_bytes());
        let signature: Signature = signing_key
            .sign_prehash(&digest)
            .expect("assinatura prehash secp256k1 deve ter sucesso");
        let normalized = signature.normalize_s().unwrap_or(signature);

        (pubkey_hex, Binary::from(normalized.to_bytes().to_vec()))
    }

    /// Ordem do subgrupo secp256k1 (`n`) em big-endian de 32 bytes (usada nos testes de maleabilidade).
    const SECP256K1_N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36,
        0x41, 0x41,
    ];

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
            cw_hooks_enabled: false,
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
                max_anchors_per_block: None,
                max_anchors_per_day: None,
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
            max_anchors_per_block: None,
            max_anchors_per_day: None,
            axelar_gmp: None,
        };

        let info = message_info(&admin, &[]);
        let res = instantiate(deps.as_mut(), mock_env(), info, msg).unwrap();
        assert_eq!(res.attributes.len(), 6);

        let raw = query(deps.as_ref(), mock_env(), QueryMsg::GetConfig {}).unwrap();
        let cfg: ConfigResponse = from_json(raw).unwrap();
        assert_eq!(cfg.admin, admin);
        assert_eq!(cfg.allowed_relayers, vec![relayer_a, relayer_b]);
        assert_eq!(
            cfg.emitter_addresses,
            vec![emitter_compressed, emitter_uncompressed]
        );
        assert_eq!(cfg.rate_limit, RateLimitConfig::default());
        assert_eq!(cfg.max_anchors_per_block, DEFAULT_MAX_ANCHORS_PER_BLOCK);
        assert_eq!(cfg.max_anchors_per_day, DEFAULT_MAX_ANCHORS_PER_DAY);
        assert_eq!(cfg.axelar_gmp, None);
    }

        assert!(is_low_s(valid_low_s.as_slice()));
        assert!(!is_low_s(high_s.as_slice()));

        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: admin.to_string(),
                allowed_relayers: vec![],
                emitter_addresses: vec![emitter],
                rate_limit: None,
                max_anchors_per_block: None,
                max_anchors_per_day: None,
                axelar_gmp: None,
            },
        )
        .unwrap();

        let err = execute(
            deps.as_mut(),
            mock_env(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: admin.to_string(),
                allowed_relayers: vec![relayer.to_string()],
                emitter_addresses: vec![],
                rate_limit: None,
                max_anchors_per_block: None,
                max_anchors_per_day: None,
                axelar_gmp: None,
            },
        )
        .unwrap_err();

        assert_eq!(
            err,
            ContractError::HighSSignature {
                emitter_address: emitter_hex.clone(),
            }
        );
        assert!(
            err.to_string().contains("REJECTED_HIGH_S_SIGNATURE"),
            "erro esperado REJECTED_HIGH_S_SIGNATURE, obtido: {err}"
        );
        assert_eq!(
            verify_calls.load(Ordering::SeqCst),
            0,
            "deps.api.secp256k1_verify nunca deve ser chamado para assinaturas high-s"
        );

        // Agora envia a versão low-s válida e confirma que secp256k1_verify é invocado exatamente 1 vez.
        execute(
            deps.as_mut(),
            mock_env(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: admin.to_string(),
                allowed_relayers: vec![relayer.to_string()],
                emitter_addresses: vec!["0xdeadbeef".to_string()],
                rate_limit: None,
                max_anchors_per_block: None,
                max_anchors_per_day: None,
                axelar_gmp: None,
            },
        )
        .unwrap();
        assert_eq!(verify_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn per_issuer_rate_limit_enforces_quota_and_resets_after_window() {
        let mut deps = mock_dependencies();
        let admin = deps.api.addr_make("admin");
        let relayer = deps.api.addr_make("relayer");
        let mut env = mock_env();

        let emitter_a = emitter_pubkey_hex(7, true);
        let emitter_b = emitter_pubkey_hex(9, true);

        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: admin.to_string(),
                allowed_relayers: vec![relayer.to_string()],
                emitter_addresses: vec![emitter_hex.clone()],
                rate_limit: None,
                max_anchors_per_block: None,
                max_anchors_per_day: None,
                axelar_gmp: None,
            },
        )
        .unwrap();

        // Emissor A ancora 2 recibos dentro da janela -> sucesso.
        for i in 1..=2u64 {
            let hash = format!("0x{:064x}", i);
            let (_, sig) = sign_canonical_payload(7, "arkhe-mainnet", &hash, 1_765_000_000 + i);
            execute(
                deps.as_mut(),
                env.clone(),
                message_info(&relayer, &[]),
                ExecuteMsg::AnchorReceipt {
                    source_chain: "arkhe-mainnet".to_string(),
                    receipt_hash: hash,
                    timestamp: 1_765_000_000 + i,
                    emitter_address: emitter_a.clone(),
                    signature: sig,
                },
            )
            .unwrap();
        }

        // 3º recibo do emissor A na mesma janela -> REJECTED_RATE_LIMIT_EXCEEDED.
        let hash_3 = format!("0x{:064x}", 3u64);
        let (_, sig_3) = sign_canonical_payload(7, "arkhe-mainnet", &hash_3, 1_765_000_003);
        let err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: "arkhe-mainnet".to_string(),
                receipt_hash: hash_3.clone(),
                timestamp: 1_765_000_003,
                emitter_address: emitter_a.clone(),
                signature: sig_3.clone(),
            },
        )
        .unwrap_err();
        assert_eq!(
            err,
            ContractError::RateLimitExceeded {
                emitter_address: emitter_a.clone(),
                limit: 2,
                window_secs: 60,
            }
        );
        assert!(err.to_string().contains("REJECTED_RATE_LIMIT_EXCEEDED"));

        // Emissor B possui cota independente e consegue ancorar normalmente.
        let hash_b = format!("0x{:064x}", 100u64);
        let (_, sig_b) = sign_canonical_payload(9, "arkhe-mainnet", &hash_b, 1_765_000_004);
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: "arkhe-mainnet".to_string(),
                receipt_hash: hash_b,
                timestamp: 1_765_000_004,
                emitter_address: emitter_b,
                signature: sig_b,
            },
        )
        .unwrap();

        // Avança o relógio além de 60s -> janela do emissor A é reiniciada e o 3º recibo passa.
        env.block.time = env.block.time.plus_seconds(60);
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: "arkhe-mainnet".to_string(),
                receipt_hash: hash_3,
                timestamp: 1_765_000_003,
                emitter_address: emitter_a.clone(),
                signature: sig_3,
            },
        )
        .unwrap();

        let rl_raw = query(
            deps.as_ref(),
            env,
            QueryMsg::GetIssuerRateLimit {
                emitter_address: emitter_a,
            },
        )
        .unwrap();
        let rl_resp: IssuerRateLimitResponse = from_json(rl_raw).unwrap();
        assert_eq!(rl_resp.state.unwrap().count, 1);
    }

    #[test]
    fn monotonic_sequence_parent_hash_chaining_and_mmr_root_match_wormgraph() {
        let mut deps = mock_dependencies();
        let admin = deps.api.addr_make("admin");
        let relayer = deps.api.addr_make("relayer");
        let env = mock_env();

        let emitter = emitter_pubkey_hex(7, true);
        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: admin.to_string(),
                allowed_relayers: vec![relayer.to_string()],
                emitter_addresses: vec![emitter_hex.clone()],
                max_anchors_per_block: None,
                max_anchors_per_day: None,
            },
        )
        .unwrap();

        let h1 = "0x1111111111111111111111111111111111111111111111111111111111111111".to_string();
        let h2 = "0x2222222222222222222222222222222222222222222222222222222222222222".to_string();
        let h3 = "0x3333333333333333333333333333333333333333333333333333333333333333".to_string();

        let b1 = [0x11u8; 32];
        let b2 = [0x22u8; 32];
        let b3 = [0x33u8; 32];

        // MMR esperado idêntico a `WormGraphReceiptAnchor._appendMmrLeaf`:
        // folha 1 -> root = b1
        let expected_root_1 = encode_bytes32_hex(&b1);
        // folha 2 -> peak[1] = keccak256(b1 || b2), root = peak[1]
        let peak_1 = keccak256_pair(&b1, &b2);
        let expected_root_2 = encode_bytes32_hex(&peak_1);
        // folha 3 -> peak[0] = b3, root = keccak256(peak[1] || peak[0])
        let expected_root_3 = encode_bytes32_hex(&keccak256_pair(&peak_1, &b3));

        for (idx, (hash, expected_parent, expected_root)) in [
            (&h1, ZERO_BYTES32_HEX, &expected_root_1),
            (&h2, h1.as_str(), &expected_root_2),
            (&h3, h2.as_str(), &expected_root_3),
        ]
        .into_iter()
        .enumerate()
        {
            let seq = (idx as u64) + 1;
            let (_, sig) = sign_canonical_payload(7, "arkhe-mainnet", hash, 1_765_000_000 + seq);
            execute(
                deps.as_mut(),
                env.clone(),
                message_info(&relayer, &[]),
                ExecuteMsg::AnchorReceipt {
                    source_chain: "arkhe-mainnet".to_string(),
                    receipt_hash: hash.clone(),
                    timestamp: 1_765_000_000 + seq,
                    emitter_address: emitter.clone(),
                    signature: sig,
                },
            )
            .unwrap();

            let by_seq_raw = query(
                deps.as_ref(),
                env.clone(),
                QueryMsg::GetReceiptBySequence { sequence: seq },
            )
            .unwrap();
            let by_seq: ReceiptResponse = from_json(by_seq_raw).unwrap();
            let rec = by_seq.receipt.expect("recibo por sequência deve existir");
            assert_eq!(rec.sequence, seq);
            assert_eq!(rec.receipt_hash, *hash);
            assert_eq!(rec.parent_hash, expected_parent);
            assert_eq!(rec.mmr_root, *expected_root);
        }

        let state_raw = query(deps.as_ref(), env, QueryMsg::GetAnchorState {}).unwrap();
        let state: AnchorStateResponse = from_json(state_raw).unwrap();
        assert_eq!(state.sequence, 3);
        assert_eq!(state.latest_receipt_hash, h3);
        assert_eq!(state.mmr_root, expected_root_3);
        assert_eq!(state.max_peak_height, 1);
    }

    #[test]
    fn unknown_emitter_is_rejected_with_explicit_error() {
        let mut deps = mock_dependencies();
        let admin = deps.api.addr_make("admin");
        let relayer = deps.api.addr_make("relayer");
        let env = mock_env();

        let known_emitter = emitter_pubkey_hex(7, true);
        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: admin.to_string(),
                allowed_relayers: vec![relayer.to_string()],
                emitter_addresses: vec![known_emitter],
                max_anchors_per_block: None,
                max_anchors_per_day: None,
            },
        )
        .unwrap();
        let r1 = r1.receipt.unwrap();
        assert_eq!(r1.parent_hash, ZERO_BYTES32_HEX);
        assert_eq!(r1.sequence, 1);

        let emitter_hex = emitter_pubkey_hex(42, true);
        let code = ContractWrapper::new(execute, instantiate, query);
        let code_id = app.store_code(Box::new(code));

        let contract_addr = app
            .instantiate_contract(
                code_id,
                admin.clone(),
                &InstantiateMsg {
                    admin: admin.to_string(),
                    allowed_relayers: vec![direct_relayer.to_string()],
                    emitter_addresses: vec![format!("0x{emitter_hex}")],
                    rate_limit_max_receipts: Some(100),
                    rate_limit_window_secs: Some(3600),
                    gmp_receiver: None,
                },
                &[],
                "arkhe-receipt-anchor",
                Some(admin.to_string()),
            )
            .unwrap();

        // 1. Ancora recibo inicial via relayer direto.
        let hash_1 =
            "0x1010101010101010101010101010101010101010101010101010101010101010".to_string();
        let (_, sig_1) = sign_canonical_payload(42, "arbitrum-one", &hash_1, 1_765_100_001);
        app.execute_contract(
            direct_relayer,
            contract_addr.clone(),
            &ExecuteMsg::AnchorReceipt {
                source_chain: "arbitrum-one".to_string(),
                receipt_hash: hash_1.clone(),
                timestamp: 1_765_100_001,
                emitter_address: emitter_hex.clone(),
                signature: sig_1,
            },
            &[],
        )
        .unwrap();

        // 2. Antes da governança, o hook GMP rejeita com REJECTED_GMP_INACTIVE.
        let hash_2 =
            "0x2020202020202020202020202020202020202020202020202020202020202020".to_string();
        let (_, sig_2) = sign_canonical_payload(42, "arbitrum-one", &hash_2, 1_765_100_002);
        let inactive_err = app
            .execute_contract(
                mock_axelar_gmp.clone(),
                contract_addr.clone(),
                &ExecuteMsg::ReceiveGmpReceipt {
                    source_chain: "arbitrum-one".to_string(),
                    source_address: "0xActionGate".to_string(),
                    receipt_hash: hash_2.clone(),
                    timestamp: 1_765_100_002,
                    emitter_address: emitter_hex.clone(),
                    signature: sig_2.clone(),
                },
                &[],
            )
            .unwrap_err();
        assert!(inactive_err
            .root_cause()
            .to_string()
            .contains("REJECTED_GMP_INACTIVE"));

        // 3. Não-admin não pode alterar governança.
        let unauth_admin_err = app
            .execute_contract(
                outsider,
                contract_addr.clone(),
                &ExecuteMsg::AddAllowedRelayer {
                    relayer: mock_axelar_gmp.to_string(),
                },
                &[],
            )
            .unwrap_err();
        assert!(unauth_admin_err
            .root_cause()
            .to_string()
            .contains("REJECTED_UNAUTHORIZED_ADMIN"));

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
                max_anchors_per_block: None,
                max_anchors_per_day: None,
                axelar_gmp: None,
            },
            &[],
        )
        .unwrap();
        app.execute_contract(
            admin,
            contract_addr.clone(),
            &ExecuteMsg::ConfigureGmpReceiver {
                gmp_receiver: mock_axelar_gmp.to_string(),
                enabled: true,
            },
            &[],
        )
        .unwrap();

        let cfg: ConfigResponse = app
            .wrap()
            .query_wasm_smart(contract_addr.clone(), &QueryMsg::GetConfig {})
            .unwrap();
        assert!(cfg.gmp_enabled);
        assert_eq!(cfg.gmp_receiver, Some(mock_axelar_gmp.clone()));
        assert!(cfg.allowed_relayers.contains(&mock_axelar_gmp));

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

    /// Teste falsificável de maleabilidade high-`s` (v1.3):
    /// 1. Gera uma assinatura low-`s` válida `(r, s)` sobre `SHA-256("{source_chain}:{receipt_hash}:{timestamp}")`.
    /// 2. Constrói sua gêmea matematicamente válida high-`s` `(r, N - s)`.
    /// 3. Comprova que `deps.api.secp256k1_verify` isoladamente aceita `(r, N - s)`.
    /// 4. Comprova que `execute_anchor` rejeita `(r, N - s)` com `REJECTED_HIGH_S_SIGNATURE`
    ///    antes de `secp256k1_verify` e aceita a assinatura canônica low-`s`.
    #[test]
    fn falsifiable_high_s_malleability_is_rejected_before_secp256k1_verify() {
        let mut deps = mock_dependencies();
        let admin = deps.api.addr_make("admin");
        let relayer = deps.api.addr_make("relayer");
        let env = mock_env();

        let source_chain = "arkhe-mainnet".to_string();
        let receipt_hash =
            "0x7777777777777777777777777777777777777777777777777777777777777777".to_string();
        let timestamp = 1_765_555_555u64;

        let (emitter_hex, low_s_sig) =
            sign_canonical_payload(23, &source_chain, &receipt_hash, timestamp);
        let high_s_sig = to_high_s_signature(&low_s_sig);

        assert!(is_low_s(low_s_sig.as_slice()));
        assert!(!is_low_s(high_s_sig.as_slice()));

        let (_normalized, pubkey_bytes) = decode_emitter_pubkey(&emitter_hex).unwrap();
        let msg_hash = Sha256::digest(format!("{source_chain}:{receipt_hash}:{timestamp}"));

        // Prova falsificável: secp256k1_verify puro aceita a assinatura high-`s` (r, N - s).
        assert!(
            deps.api
                .secp256k1_verify(&msg_hash, high_s_sig.as_slice(), &pubkey_bytes)
                .unwrap(),
            "secp256k1_verify isolado deve aceitar a assinatura gêmea high-s (r, N - s)"
        );

        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: admin.to_string(),
                allowed_relayers: vec![relayer.to_string()],
                emitter_addresses: vec![emitter_hex.clone()],
                rate_limit: None,
                max_anchors_per_block: None,
                max_anchors_per_day: None,
                axelar_gmp: None,
            },
        )
        .unwrap();

        // execute_anchor DEVE rejeitar a gêmea high-`s` com REJECTED_HIGH_S_SIGNATURE.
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
            },
        )
        .unwrap_err();
        assert_eq!(
            err,
            ContractError::HighSSignature {
                emitter_address: emitter_hex.clone(),
            }
        );
        assert!(
            err.to_string().contains("REJECTED_HIGH_S_SIGNATURE"),
            "erro esperado REJECTED_HIGH_S_SIGNATURE, obtido: {err}"
        );

        // Nenhum recibo persistido após rejeição high-`s`.
        let raw_before = query(
            deps.as_ref(),
            env.clone(),
            QueryMsg::GetReceipt {
                receipt_hash: receipt_hash.clone(),
            },
        )
        .unwrap();
        let resp_before: ReceiptResponse = from_json(raw_before).unwrap();
        assert_eq!(resp_before.receipt, None);

        // A assinatura canônica low-`s` para o mesmo payload é aceita e persistida.
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain,
                receipt_hash: receipt_hash.clone(),
                timestamp,
                emitter_address: emitter_hex,
                signature: low_s_sig.clone(),
                model_id: None,
                chat_seed: None,
            },
        )
        .unwrap();

        let raw_after = query(deps.as_ref(), env, QueryMsg::GetReceipt { receipt_hash }).unwrap();
        let resp_after: ReceiptResponse = from_json(raw_after).unwrap();
        assert_eq!(
            resp_after
                .receipt
                .expect("recibo com assinatura low-s deve ser persistido")
                .signature,
            low_s_sig
        );
    }

    /// Teste de rate limit por emissor (por bloco e por dia UTC) e atualização administrativa (v1.3).
    #[test]
    fn per_emitter_rate_limits_enforced_and_admin_only_updatable() {
        let mut deps = mock_dependencies();
        let admin = deps.api.addr_make("admin");
        let relayer = deps.api.addr_make("relayer");
        let outsider = deps.api.addr_make("outsider");
        let mut env = mock_env();

        let emitter_a = emitter_pubkey_hex(31, true);
        let emitter_b = emitter_pubkey_hex(32, true);

        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: admin.to_string(),
                allowed_relayers: vec![relayer.to_string()],
                emitter_addresses: vec![emitter_a.clone(), emitter_b.clone()],
                rate_limit: None,
                max_anchors_per_block: Some(2),
                max_anchors_per_day: Some(3),
                axelar_gmp: None,
            },
        )
        .unwrap();

        let cfg: ConfigResponse =
            from_json(query(deps.as_ref(), env.clone(), QueryMsg::GetConfig {}).unwrap()).unwrap();
        assert_eq!(cfg.max_anchors_per_block, 2);
        assert_eq!(cfg.max_anchors_per_day, 3);

        // 1. Duas ancoragens do emissor A no mesmo bloco -> permitidas.
        for idx in 1..=2u64 {
            let hash = format!("0xblock_a_{idx}");
            let (_, sig) = sign_canonical_payload(31, "arkhe-mainnet", &hash, 1_765_000_000 + idx);
            execute(
                deps.as_mut(),
                env.clone(),
                message_info(&relayer, &[]),
                ExecuteMsg::AnchorReceipt {
                    source_chain: "arkhe-mainnet".to_string(),
                    receipt_hash: hash,
                    timestamp: 1_765_000_000 + idx,
                    emitter_address: emitter_a.clone(),
                    signature: sig,
                    model_id: None,
                    chat_seed: None,
                },
            )
            .unwrap();
        }

        // 2. Terceira ancoragem do emissor A no mesmo bloco -> REJECTED_RATE_LIMIT_EXCEEDED.
        let (_, sig_a3) = sign_canonical_payload(31, "arkhe-mainnet", "0xblock_a_3", 1_765_000_003);
        let block_limit_err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: "arkhe-mainnet".to_string(),
                receipt_hash: "0xblock_a_3".to_string(),
                timestamp: 1_765_000_003,
                emitter_address: emitter_a.clone(),
                signature: sig_a3.clone(),
                model_id: None,
                chat_seed: None,
            },
        )
        .unwrap_err();
        assert!(
            block_limit_err
                .to_string()
                .contains("REJECTED_RATE_LIMIT_EXCEEDED"),
            "erro esperado REJECTED_RATE_LIMIT_EXCEEDED, obtido: {block_limit_err}"
        );

        // 3. Emissor B possui contador independente no mesmo bloco -> permitido.
        let (_, sig_b1) = sign_canonical_payload(32, "arkhe-mainnet", "0xblock_b_1", 1_765_000_004);
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: "arkhe-mainnet".to_string(),
                receipt_hash: "0xblock_b_1".to_string(),
                timestamp: 1_765_000_004,
                emitter_address: emitter_b,
                signature: sig_b1,
                model_id: None,
                chat_seed: None,
            },
        )
        .unwrap();

        // 4. Avança para o próximo bloco (mesmo dia UTC): 3ª ancoragem do emissor A passa,
        //    mas a 4ª excede max_anchors_per_day (= 3).
        env.block.height += 1;
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: "arkhe-mainnet".to_string(),
                receipt_hash: "0xblock_a_3".to_string(),
                timestamp: 1_765_000_003,
                emitter_address: emitter_a.clone(),
                signature: sig_a3,
                model_id: None,
                chat_seed: None,
            },
        )
        .unwrap();

        let (_, sig_a4) = sign_canonical_payload(31, "arkhe-mainnet", "0xday_a_4", 1_765_000_005);
        let day_limit_err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: "arkhe-mainnet".to_string(),
                receipt_hash: "0xday_a_4".to_string(),
                timestamp: 1_765_000_005,
                emitter_address: emitter_a.clone(),
                signature: sig_a4.clone(),
                model_id: None,
                chat_seed: None,
            },
        )
        .unwrap_err();
        assert!(
            day_limit_err
                .to_string()
                .contains("REJECTED_RATE_LIMIT_EXCEEDED"),
            "erro esperado REJECTED_RATE_LIMIT_EXCEEDED, obtido: {day_limit_err}"
        );

        // 5. Não-admin (relayer ou outsider) NÃO pode atualizar os limites de taxa.
        for non_admin in [&relayer, &outsider] {
            let unauth_err = execute(
                deps.as_mut(),
                env.clone(),
                message_info(non_admin, &[]),
                ExecuteMsg::UpdateRateLimits {
                    max_anchors_per_block: 100,
                    max_anchors_per_day: 10_000,
                },
            )
            .unwrap_err();
            assert_eq!(
                unauth_err,
                ContractError::UnauthorizedAdmin {
                    sender: non_admin.to_string(),
                }
            );
            assert!(unauth_err
                .to_string()
                .contains("REJECTED_UNAUTHORIZED_ADMIN"));
        }

        // 6. Admin pode atualizar os limites de taxa e liberar a 4ª ancoragem do emissor A.
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            ExecuteMsg::UpdateRateLimits {
                max_anchors_per_block: 5,
                max_anchors_per_day: 5,
            },
        )
        .unwrap();

        let updated_cfg: ConfigResponse =
            from_json(query(deps.as_ref(), env.clone(), QueryMsg::GetConfig {}).unwrap()).unwrap();
        assert_eq!(updated_cfg.max_anchors_per_block, 5);
        assert_eq!(updated_cfg.max_anchors_per_day, 5);

        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: "arkhe-mainnet".to_string(),
                receipt_hash: "0xday_a_4".to_string(),
                timestamp: 1_765_000_005,
                emitter_address: emitter_a.clone(),
                signature: sig_a4,
                model_id: None,
                chat_seed: None,
            },
        )
        .unwrap();

        // 7. Avançar 1 dia UTC (86_400 segundos) reinicia a janela diária.
        env.block.time = env.block.time.plus_seconds(SECONDS_PER_DAY);
        env.block.height += 1;
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            ExecuteMsg::UpdateRateLimits {
                max_anchors_per_block: 2,
                max_anchors_per_day: 1,
            },
        )
        .unwrap();

        let (_, sig_next_day) =
            sign_canonical_payload(31, "arkhe-mainnet", "0xnext_day_1", 1_765_100_000);
        execute(
            deps.as_mut(),
            env,
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: "arkhe-mainnet".to_string(),
                receipt_hash: "0xnext_day_1".to_string(),
                timestamp: 1_765_100_000,
                emitter_address: emitter_a,
                signature: sig_next_day,
                model_id: None,
                chat_seed: None,
            },
        )
        .unwrap();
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
                max_anchors_per_block: None,
                max_anchors_per_day: None,
                axelar_gmp: None,
            },
            &[],
        )
        .unwrap();

        let rec_2: ReceiptResponse = app
            .wrap()
            .query_wasm_smart(
                contract_addr.clone(),
                &QueryMsg::GetReceipt {
                    receipt_hash: hash_2.clone(),
                },
            )
            .unwrap();
        let anchored_2 = rec_2.receipt.expect("recibo GMP deve estar ancorado");
        assert_eq!(anchored_2.sequence, 2);
        assert_eq!(anchored_2.parent_hash, hash_1);

        let anchor_state: AnchorStateResponse = app
            .wrap()
            .query_wasm_smart(contract_addr, &QueryMsg::GetAnchorState {})
            .unwrap();
        assert_eq!(anchor_state.sequence, 2);
        assert_eq!(anchor_state.latest_receipt_hash, hash_2);
    }

    #[test]
    fn unauthorized_relayer_unknown_emitter_duplicates_and_funds_are_rejected() {
        let mut deps = mock_dependencies();
        let admin = deps.api.addr_make("admin");
        let relayer = deps.api.addr_make("relayer");
        let attacker = deps.api.addr_make("attacker");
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
                max_anchors_per_block: None,
                max_anchors_per_day: None,
                axelar_gmp: None,
            },
        )
        .unwrap();

        // Relayer não autorizado -> REJECTED_UNAUTHORIZED_RELAYER
        let unauth = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&attacker, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: "arkhe-mainnet".to_string(),
                receipt_hash: "0xabc".to_string(),
                timestamp: 10,
                emitter_address: emitter_hex.clone(),
                signature: signature.clone(),
                model_id: None,
                chat_seed: None,
            },
        )
        .unwrap_err();
        assert!(unauth.to_string().contains("REJECTED_UNAUTHORIZED_RELAYER"));

        // Emissor desconhecido -> REJECTED_UNKNOWN_EMITTER
        let unknown = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: "arkhe-mainnet".to_string(),
                receipt_hash: "0xabc".to_string(),
                timestamp: 10,
                emitter_address: emitter_pubkey_hex(99, true),
                signature: signature.clone(),
                model_id: None,
                chat_seed: None,
            },
        )
        .unwrap_err();
        assert!(unknown.to_string().contains("REJECTED_UNKNOWN_EMITTER"));

        // Fundos anexados -> REJECTED_UNEXPECTED_FUNDS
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
            },
        )
        .unwrap_err();
        assert_eq!(funds_err, ContractError::UnexpectedFunds {});

        // Primeiro envio válido -> sucesso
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
            },
        )
        .unwrap();

        // Duplicata -> REJECTED_DUPLICATE_RECEIPT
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
            },
        )
        .unwrap_err();
        assert_eq!(
            dup_err,
            ContractError::DuplicateReceipt {
                receipt_hash: "0xabc".to_string(),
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
                    max_anchors_per_block: None,
                    max_anchors_per_day: None,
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

        // Garante que StdError não seja importado sem uso em configurações estritas.
        let _ = StdError::generic_err("ok");
    }
}
