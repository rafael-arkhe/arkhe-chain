#[cfg(not(feature = "library"))]
use cosmwasm_std::entry_point;
use cosmwasm_std::{
    to_json_binary, Addr, Binary, Deps, DepsMut, Env, MessageInfo, Response, StdResult,
};
use cw2::set_contract_version;
use sha2::{Digest, Sha256};

use crate::error::ContractError;
use crate::msg::{ConfigResponse, ExecuteMsg, InstantiateMsg, QueryMsg, ReceiptResponse};
use crate::state::{AnchoredReceipt, Config, CONFIG, RECEIPTS};

const CONTRACT_NAME: &str = "crates.io:receipt-anchor";
const CONTRACT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Ordem do subgrupo secp256k1 (`n`) em big-endian de 32 bytes.
const SECP256K1_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// Metade da ordem secp256k1 (`floor(n / 2)`) para imposição estrita de normalização low-`s`.
const SECP256K1_HALF_N: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

struct AnchorReceiptInput {
    source_chain: String,
    receipt_hash: String,
    timestamp: u64,
    emitter_address: String,
    signature: Binary,
}

/// Normaliza uma representação textual de emissor removendo espaços, prefixo `0x`/`0X` opcional
/// e convertendo para minúsculas.
fn normalize_emitter_hex(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    stripped.to_ascii_lowercase()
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
    let normalized = normalize_emitter_hex(raw);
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

/// Valida que a assinatura compacta `r || s` possui 64 bytes, `1 <= r < n` e `1 <= s <= floor(n / 2)`
/// (rejeitando explicitamente assinaturas malformadas ou high-`s`).
fn validate_low_s_compact_signature(sig: &[u8]) -> Result<(), String> {
    if sig.len() != 64 {
        return Err(format!(
            "assinatura compacta deve ter exatamente 64 bytes; obtidos {} bytes",
            sig.len()
        ));
    }

    let r = &sig[..32];
    let s = &sig[32..];
    let zero = [0u8; 32];

    if r == zero || r >= SECP256K1_N.as_slice() {
        return Err("componente r fora do intervalo [1, n - 1]".to_string());
    }

    if s == zero || s > SECP256K1_HALF_N.as_slice() {
        return Err("componente s fora do intervalo low-s canônico [1, n/2]".to_string());
    }

    Ok(())
}

/// Inicializa o contrato validando `admin`, `allowed_relayers` e `emitter_addresses`.
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn instantiate(
    deps: DepsMut,
    _env: Env,
    _info: MessageInfo,
    msg: InstantiateMsg,
) -> Result<Response, ContractError> {
    set_contract_version(deps.storage, CONTRACT_NAME, CONTRACT_VERSION)?;

    let admin = deps.api.addr_validate(&msg.admin)?;

    if msg.allowed_relayers.is_empty() {
        return Err(ContractError::EmptyAllowlist {});
    }

    let mut allowed_relayers: Vec<Addr> = Vec::with_capacity(msg.allowed_relayers.len());
    for raw_relayer in msg.allowed_relayers {
        let validated = deps.api.addr_validate(&raw_relayer)?;
        if !allowed_relayers.contains(&validated) {
            allowed_relayers.push(validated);
        }
    }

    if msg.emitter_addresses.is_empty() {
        return Err(ContractError::EmptyEmitterAllowlist {});
    }

    let mut emitter_addresses: Vec<String> = Vec::with_capacity(msg.emitter_addresses.len());
    for raw_emitter in msg.emitter_addresses {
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

    let config = Config {
        admin: admin.clone(),
        allowed_relayers: allowed_relayers.clone(),
        emitter_addresses: emitter_addresses.clone(),
    };
    CONFIG.save(deps.storage, &config)?;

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
            },
        ),
    }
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
    let normalized_emitter = normalize_emitter_hex(&input.emitter_address);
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

    // 3. Validar assinatura compacta low-s e verificar `SHA-256("{source_chain}:{receipt_hash}:{timestamp}")`
    // contra `pubkey_bytes` decodificado de `emitter_address` via `deps.api.secp256k1_verify`.
    validate_low_s_compact_signature(input.signature.as_slice()).map_err(|reason| {
        ContractError::InvalidSignature {
            emitter_address: normalized_emitter.clone(),
            reason,
        }
    })?;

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

    if RECEIPTS.has(deps.storage, input.receipt_hash.as_str()) {
        return Err(ContractError::DuplicateReceipt {
            receipt_hash: input.receipt_hash,
        });
    }

    // 4. Persistir o recibo indexado por `receipt_hash`.
    let anchored_at = env.block.time.seconds();
    let record = AnchoredReceipt {
        source_chain: input.source_chain.clone(),
        receipt_hash: input.receipt_hash.clone(),
        emitter_address: normalized_emitter.clone(),
        timestamp: input.timestamp,
        anchored_at,
        signature: input.signature,
    };

    RECEIPTS.save(deps.storage, input.receipt_hash.as_str(), &record)?;

    Ok(Response::new()
        .add_attribute("action", "anchor_receipt")
        .add_attribute("source_chain", input.source_chain)
        .add_attribute("receipt_hash", input.receipt_hash)
        .add_attribute("emitter_address", normalized_emitter)
        .add_attribute("timestamp", input.timestamp.to_string())
        .add_attribute("anchored_at", anchored_at.to_string())
        .add_attribute("relayer", info.sender))
}

/// Ponto de entrada de consultas somente leitura.
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn query(deps: Deps, _env: Env, msg: QueryMsg) -> StdResult<Binary> {
    match msg {
        QueryMsg::GetReceipt { receipt_hash } => {
            to_json_binary(&query_get_receipt(deps, receipt_hash)?)
        }
        QueryMsg::GetConfig {} => to_json_binary(&query_get_config(deps)?),
    }
}

fn query_get_receipt(deps: Deps, receipt_hash: String) -> StdResult<ReceiptResponse> {
    let receipt = RECEIPTS.may_load(deps.storage, receipt_hash.as_str())?;
    Ok(ReceiptResponse { receipt })
}

fn query_get_config(deps: Deps) -> StdResult<ConfigResponse> {
    let config = CONFIG.load(deps.storage)?;
    Ok(ConfigResponse {
        admin: config.admin,
        allowed_relayers: config.allowed_relayers,
        emitter_addresses: config.emitter_addresses,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cosmwasm_std::testing::{message_info, mock_dependencies, mock_env};
    use cosmwasm_std::{coins, from_json};
    use cw_multi_test::{App, ContractWrapper, Executor};
    use k256::ecdsa::signature::hazmat::PrehashSigner;
    use k256::ecdsa::{Signature, SigningKey};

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
            },
        )
        .unwrap_err();
        assert!(invalid_emitter_err
            .to_string()
            .contains("REJECTED_INVALID_EMITTER_PUBKEY"));
    }

    #[test]
    fn authorized_relayer_and_known_emitter_anchor_receipt_and_get_receipt_returns_data() {
        let mut deps = mock_dependencies();
        let admin = deps.api.addr_make("admin");
        let relayer = deps.api.addr_make("relayer");
        let env = mock_env();

        let source_chain = "arkhe-mainnet".to_string();
        let receipt_hash =
            "0x9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08".to_string();
        let timestamp = 1_765_000_000u64;
        let (emitter_hex, signature) =
            sign_canonical_payload(7, &source_chain, &receipt_hash, timestamp);
        let emitter_uncompressed = emitter_pubkey_hex(9, false);

        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: admin.to_string(),
                allowed_relayers: vec![relayer.to_string()],
                emitter_addresses: vec![
                    format!("0x{emitter_hex}"),
                    format!("0x{emitter_uncompressed}"),
                ],
            },
        )
        .unwrap();

        // Submete com prefixo `0x` e maiúsculas para validar normalização consistente.
        let exec_res = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: source_chain.clone(),
                receipt_hash: receipt_hash.clone(),
                timestamp,
                emitter_address: format!("0x{}", emitter_hex.to_ascii_uppercase()),
                signature: signature.clone(),
            },
        )
        .unwrap();

        assert!(exec_res
            .attributes
            .iter()
            .any(|attr| attr.key == "action" && attr.value == "anchor_receipt"));
        assert!(exec_res
            .attributes
            .iter()
            .any(|attr| attr.key == "emitter_address" && attr.value == emitter_hex));

        let raw = query(
            deps.as_ref(),
            env.clone(),
            QueryMsg::GetReceipt {
                receipt_hash: receipt_hash.clone(),
            },
        )
        .unwrap();
        let resp: ReceiptResponse = from_json(raw).unwrap();
        let anchored = resp.receipt.expect("recibo deve estar persistido");

        assert_eq!(anchored.source_chain, source_chain);
        assert_eq!(anchored.receipt_hash, receipt_hash);
        assert_eq!(anchored.emitter_address, emitter_hex);
        assert_eq!(anchored.timestamp, timestamp);
        assert_eq!(anchored.anchored_at, env.block.time.seconds());
        assert_eq!(anchored.signature, signature);

        // Também valida assinatura com chave pública não comprimida de 65 bytes.
        let receipt_hash_2 =
            "0x1111111111111111111111111111111111111111111111111111111111111111".to_string();
        let (_, sig_2) = sign_canonical_payload(9, &source_chain, &receipt_hash_2, timestamp + 1);
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: source_chain.clone(),
                receipt_hash: receipt_hash_2.clone(),
                timestamp: timestamp + 1,
                emitter_address: emitter_uncompressed.clone(),
                signature: sig_2.clone(),
            },
        )
        .unwrap();

        let raw_2 = query(
            deps.as_ref(),
            env,
            QueryMsg::GetReceipt {
                receipt_hash: receipt_hash_2,
            },
        )
        .unwrap();
        let resp_2: ReceiptResponse = from_json(raw_2).unwrap();
        let anchored_2 = resp_2
            .receipt
            .expect("segundo recibo deve estar persistido");
        assert_eq!(anchored_2.emitter_address, emitter_uncompressed);
        assert_eq!(anchored_2.signature, sig_2);
    }

    #[test]
    fn unauthorized_relayer_is_rejected_with_explicit_error() {
        let mut deps = mock_dependencies();
        let admin = deps.api.addr_make("admin");
        let relayer = deps.api.addr_make("relayer");
        let attacker = deps.api.addr_make("attacker");
        let env = mock_env();

        let source_chain = "arkhe-mainnet".to_string();
        let receipt_hash = "0xdeadbeef".to_string();
        let timestamp = 1_765_000_001u64;
        let (emitter_hex, signature) =
            sign_canonical_payload(3, &source_chain, &receipt_hash, timestamp);

        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: admin.to_string(),
                allowed_relayers: vec![relayer.to_string()],
                emitter_addresses: vec![emitter_hex.clone()],
            },
        )
        .unwrap();

        for unauthorized in [&attacker, &admin] {
            let err = execute(
                deps.as_mut(),
                env.clone(),
                message_info(unauthorized, &[]),
                ExecuteMsg::AnchorReceipt {
                    source_chain: source_chain.clone(),
                    receipt_hash: receipt_hash.clone(),
                    timestamp,
                    emitter_address: emitter_hex.clone(),
                    signature: signature.clone(),
                },
            )
            .unwrap_err();

            assert_eq!(
                err,
                ContractError::UnauthorizedRelayer {
                    sender: unauthorized.to_string(),
                }
            );
            assert!(
                err.to_string().contains("REJECTED_UNAUTHORIZED_RELAYER"),
                "mensagem de erro deve conter REJECTED_UNAUTHORIZED_RELAYER, obtido: {err}"
            );
        }

        let raw = query(deps.as_ref(), env, QueryMsg::GetReceipt { receipt_hash }).unwrap();
        let resp: ReceiptResponse = from_json(raw).unwrap();
        assert_eq!(resp.receipt, None);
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
            },
        )
        .unwrap();

        let source_chain = "arkhe-mainnet".to_string();
        let receipt_hash =
            "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string();
        let timestamp = 1_765_000_005u64;
        let (unknown_emitter, valid_sig_for_unknown) =
            sign_canonical_payload(99, &source_chain, &receipt_hash, timestamp);

        // 1. Chave pública secp256k1 válida mas não registrada em `emitter_addresses`.
        let err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: source_chain.clone(),
                receipt_hash: receipt_hash.clone(),
                timestamp,
                emitter_address: unknown_emitter.clone(),
                signature: valid_sig_for_unknown.clone(),
            },
        )
        .unwrap_err();
        assert_eq!(
            err,
            ContractError::UnknownEmitter {
                emitter_address: unknown_emitter,
            }
        );
        assert!(
            err.to_string().contains("REJECTED_UNKNOWN_EMITTER"),
            "mensagem de erro deve conter REJECTED_UNKNOWN_EMITTER, obtido: {err}"
        );

        // 2. Identificador arbitrário fora da allowlist também falha em etapa 2 com REJECTED_UNKNOWN_EMITTER.
        let arbitrary_err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain,
                receipt_hash: receipt_hash.clone(),
                timestamp,
                emitter_address: "not-a-registered-emitter".to_string(),
                signature: valid_sig_for_unknown,
            },
        )
        .unwrap_err();
        assert!(
            arbitrary_err
                .to_string()
                .contains("REJECTED_UNKNOWN_EMITTER"),
            "mensagem de erro deve conter REJECTED_UNKNOWN_EMITTER, obtido: {arbitrary_err}"
        );

        let raw = query(deps.as_ref(), env, QueryMsg::GetReceipt { receipt_hash }).unwrap();
        let resp: ReceiptResponse = from_json(raw).unwrap();
        assert_eq!(resp.receipt, None);
    }

    #[test]
    fn invalid_tampered_malformed_and_high_s_signatures_are_rejected_fail_closed() {
        let mut deps = mock_dependencies();
        let admin = deps.api.addr_make("admin");
        let relayer = deps.api.addr_make("relayer");
        let env = mock_env();

        let source_chain = "arkhe-mainnet".to_string();
        let receipt_hash =
            "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
        let timestamp = 1_765_000_010u64;
        let (emitter_hex, valid_signature) =
            sign_canonical_payload(11, &source_chain, &receipt_hash, timestamp);

        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: admin.to_string(),
                allowed_relayers: vec![relayer.to_string()],
                emitter_addresses: vec![emitter_hex.clone()],
            },
        )
        .unwrap();

        // 1. Assinatura adulterada (bit invertido).
        let mut tampered_bytes = valid_signature.to_vec();
        tampered_bytes[0] ^= 0xff;
        let tampered_err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: source_chain.clone(),
                receipt_hash: receipt_hash.clone(),
                timestamp,
                emitter_address: emitter_hex.clone(),
                signature: Binary::from(tampered_bytes),
            },
        )
        .unwrap_err();
        assert!(
            tampered_err
                .to_string()
                .contains("REJECTED_INVALID_SIGNATURE"),
            "erro esperado REJECTED_INVALID_SIGNATURE, obtido: {tampered_err}"
        );

        // 2. Assinatura válida para outro timestamp (payload canônico divergente).
        let wrong_payload_err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: source_chain.clone(),
                receipt_hash: receipt_hash.clone(),
                timestamp: timestamp + 1,
                emitter_address: emitter_hex.clone(),
                signature: valid_signature.clone(),
            },
        )
        .unwrap_err();
        assert!(
            wrong_payload_err
                .to_string()
                .contains("REJECTED_INVALID_SIGNATURE"),
            "erro esperado REJECTED_INVALID_SIGNATURE, obtido: {wrong_payload_err}"
        );

        // 3. Assinatura gerada por outro par de chaves.
        let (_other_emitter, other_signature) =
            sign_canonical_payload(19, &source_chain, &receipt_hash, timestamp);
        let mismatch_err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: source_chain.clone(),
                receipt_hash: receipt_hash.clone(),
                timestamp,
                emitter_address: emitter_hex.clone(),
                signature: other_signature,
            },
        )
        .unwrap_err();
        assert!(
            mismatch_err
                .to_string()
                .contains("REJECTED_INVALID_SIGNATURE"),
            "erro esperado REJECTED_INVALID_SIGNATURE, obtido: {mismatch_err}"
        );

        // 4. Assinatura malformada (tamanho diferente de 64 bytes).
        let malformed_err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: source_chain.clone(),
                receipt_hash: receipt_hash.clone(),
                timestamp,
                emitter_address: emitter_hex.clone(),
                signature: Binary::from(vec![0x01, 0x02, 0x03]),
            },
        )
        .unwrap_err();
        assert!(
            malformed_err
                .to_string()
                .contains("REJECTED_INVALID_SIGNATURE"),
            "erro esperado REJECTED_INVALID_SIGNATURE, obtido: {malformed_err}"
        );

        // 5. Assinatura high-`s` (r || (n - s)) rejeitada explicitamente por normalização low-`s`.
        let high_s_signature = to_high_s_signature(&valid_signature);
        let high_s_err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain,
                receipt_hash: receipt_hash.clone(),
                timestamp,
                emitter_address: emitter_hex,
                signature: high_s_signature,
            },
        )
        .unwrap_err();
        assert!(
            high_s_err
                .to_string()
                .contains("REJECTED_INVALID_SIGNATURE"),
            "erro esperado REJECTED_INVALID_SIGNATURE para high-s, obtido: {high_s_err}"
        );

        // Garante que nenhum estado foi gravado após as rejeições.
        let raw = query(deps.as_ref(), env, QueryMsg::GetReceipt { receipt_hash }).unwrap();
        let resp: ReceiptResponse = from_json(raw).unwrap();
        assert_eq!(resp.receipt, None);
    }

    #[test]
    fn query_nonexistent_receipt_returns_none_deterministically() {
        let mut deps = mock_dependencies();
        let admin = deps.api.addr_make("admin");
        let relayer = deps.api.addr_make("relayer");
        let env = mock_env();

        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: admin.to_string(),
                allowed_relayers: vec![relayer.to_string()],
                emitter_addresses: vec![emitter_pubkey_hex(7, true)],
            },
        )
        .unwrap();

        let raw = query(
            deps.as_ref(),
            env,
            QueryMsg::GetReceipt {
                receipt_hash: "0x0000000000000000000000000000000000000000000000000000000000000000"
                    .to_string(),
            },
        )
        .unwrap();
        let resp: ReceiptResponse = from_json(raw).unwrap();
        assert_eq!(resp, ReceiptResponse { receipt: None });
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
            },
        )
        .unwrap_err();
        assert_eq!(
            empty_chain_err,
            ContractError::EmptyField {
                field: "source_chain".to_string()
            }
        );

        let empty_hash_err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: "arkhe-mainnet".to_string(),
                receipt_hash: "".to_string(),
                timestamp: 10,
                emitter_address: emitter_hex.clone(),
                signature: signature.clone(),
            },
        )
        .unwrap_err();
        assert_eq!(
            empty_hash_err,
            ContractError::EmptyField {
                field: "receipt_hash".to_string()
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
                signature: signature.clone(),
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
    fn cw_multi_test_end_to_end_anchor_reject_and_query() {
        let mut app = App::default();
        let admin = app.api().addr_make("admin");
        let relayer = app.api().addr_make("relayer");
        let outsider = app.api().addr_make("outsider");

        let source_chain = "arkhe-testnet-1".to_string();
        let receipt_hash =
            "sha256:6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b".to_string();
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
                    allowed_relayers: vec![relayer.to_string()],
                    emitter_addresses: vec![format!("0x{emitter_hex}")],
                },
                &[],
                "arkhe-receipt-anchor",
                Some(admin.to_string()),
            )
            .unwrap();

        // 1. Relayer autorizado + emissor conhecido + assinatura low-s válida -> sucesso.
        app.execute_contract(
            relayer.clone(),
            contract_addr.clone(),
            &ExecuteMsg::AnchorReceipt {
                source_chain: source_chain.clone(),
                receipt_hash: receipt_hash.clone(),
                timestamp,
                emitter_address: emitter_hex.clone(),
                signature: signature.clone(),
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
        assert_eq!(receipt.source_chain, source_chain);
        assert_eq!(receipt.receipt_hash, receipt_hash);
        assert_eq!(receipt.emitter_address, emitter_hex);
        assert_eq!(receipt.timestamp, timestamp);
        assert_eq!(receipt.anchored_at, app.block_info().time.seconds());
        assert_eq!(receipt.signature, signature);

        // 2. Relayer autorizado + emissor desconhecido -> REJECTED_UNKNOWN_EMITTER.
        let (unknown_emitter, unknown_sig) =
            sign_canonical_payload(77, &source_chain, "sha256:unknown", 1_765_123_458);
        let unknown_err = app
            .execute_contract(
                relayer.clone(),
                contract_addr.clone(),
                &ExecuteMsg::AnchorReceipt {
                    source_chain: source_chain.clone(),
                    receipt_hash: "sha256:unknown".to_string(),
                    timestamp: 1_765_123_458,
                    emitter_address: unknown_emitter,
                    signature: unknown_sig,
                },
                &[],
            )
            .unwrap_err();
        assert!(
            unknown_err
                .root_cause()
                .to_string()
                .contains("REJECTED_UNKNOWN_EMITTER"),
            "erro esperado REJECTED_UNKNOWN_EMITTER, obtido: {unknown_err:?}"
        );

        // 3. Relayer autorizado + emissor conhecido + assinatura high-s -> REJECTED_INVALID_SIGNATURE.
        let (_, valid_sig_2) =
            sign_canonical_payload(42, &source_chain, "sha256:high-s", 1_765_123_459);
        let high_s_err = app
            .execute_contract(
                relayer,
                contract_addr.clone(),
                &ExecuteMsg::AnchorReceipt {
                    source_chain: source_chain.clone(),
                    receipt_hash: "sha256:high-s".to_string(),
                    timestamp: 1_765_123_459,
                    emitter_address: emitter_hex.clone(),
                    signature: to_high_s_signature(&valid_sig_2),
                },
                &[],
            )
            .unwrap_err();
        assert!(
            high_s_err
                .root_cause()
                .to_string()
                .contains("REJECTED_INVALID_SIGNATURE"),
            "erro esperado REJECTED_INVALID_SIGNATURE, obtido: {high_s_err:?}"
        );

        // 4. Relayer não autorizado -> REJECTED_UNAUTHORIZED_RELAYER mesmo com emissor/assinatura válidos.
        let unauth_hash = "sha256:unauthorized".to_string();
        let (_, unauth_sig) =
            sign_canonical_payload(42, &source_chain, &unauth_hash, 1_765_123_457);
        let unauth_err = app
            .execute_contract(
                outsider,
                contract_addr.clone(),
                &ExecuteMsg::AnchorReceipt {
                    source_chain,
                    receipt_hash: unauth_hash,
                    timestamp: 1_765_123_457,
                    emitter_address: emitter_hex,
                    signature: unauth_sig,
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

        // 5. Consulta de hash inexistente retorna None.
        let missing: ReceiptResponse = app
            .wrap()
            .query_wasm_smart(
                contract_addr,
                &QueryMsg::GetReceipt {
                    receipt_hash: "sha256:nao-existe".to_string(),
                },
            )
            .unwrap();
        assert_eq!(missing.receipt, None);
    }
}
