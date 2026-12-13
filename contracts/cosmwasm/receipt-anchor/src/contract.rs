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

struct AnchorReceiptInput {
    source_chain: String,
    receipt_hash: String,
    timestamp: u64,
    issuer_address: String,
    issuer_pubkey: Binary,
    issuer_signature: Binary,
}

/// Inicializa o contrato validando `admin` e a allowlist `fee_pay_allowed_senders`.
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn instantiate(
    deps: DepsMut,
    _env: Env,
    _info: MessageInfo,
    msg: InstantiateMsg,
) -> Result<Response, ContractError> {
    set_contract_version(deps.storage, CONTRACT_NAME, CONTRACT_VERSION)?;

    let admin = deps.api.addr_validate(&msg.admin)?;

    if msg.fee_pay_allowed_senders.is_empty() {
        return Err(ContractError::EmptyAllowlist {});
    }

    let mut allowed: Vec<Addr> = Vec::with_capacity(msg.fee_pay_allowed_senders.len());
    for raw_sender in msg.fee_pay_allowed_senders {
        let validated = deps.api.addr_validate(&raw_sender)?;
        if !allowed.contains(&validated) {
            allowed.push(validated);
        }
    }

    let config = Config {
        admin: admin.clone(),
        fee_pay_allowed_senders: allowed.clone(),
    };
    CONFIG.save(deps.storage, &config)?;

    Ok(Response::new()
        .add_attribute("action", "instantiate")
        .add_attribute("admin", admin)
        .add_attribute("allowed_senders_count", allowed.len().to_string()))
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
            issuer_address,
            issuer_pubkey,
            issuer_signature,
        } => execute_anchor_receipt(
            deps,
            env,
            info,
            AnchorReceiptInput {
                source_chain,
                receipt_hash,
                timestamp,
                issuer_address,
                issuer_pubkey,
                issuer_signature,
            },
        ),
    }
}

fn execute_anchor_receipt(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    input: AnchorReceiptInput,
) -> Result<Response, ContractError> {
    if !info.funds.is_empty() {
        return Err(ContractError::UnexpectedFunds {});
    }

    let config = CONFIG.load(deps.storage)?;
    if !config.fee_pay_allowed_senders.contains(&info.sender) {
        return Err(ContractError::UnauthorizedRelayer {
            sender: info.sender.into_string(),
        });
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

    if input.issuer_address.trim().is_empty() {
        return Err(ContractError::EmptyField {
            field: "issuer_address".to_string(),
        });
    }

    // Verificação criptográfica fail-closed da assinatura secp256k1 do emissor (ActionGate)
    // sobre o resumo canônico SHA-256 de `receipt_hash`.
    let message_hash = Sha256::digest(input.receipt_hash.as_bytes());
    match deps.api.secp256k1_verify(
        &message_hash,
        input.issuer_signature.as_slice(),
        input.issuer_pubkey.as_slice(),
    ) {
        Ok(true) => {}
        Ok(false) => {
            return Err(ContractError::InvalidIssuerSignature {
                issuer_address: input.issuer_address,
                reason: "verificação secp256k1 retornou falso".to_string(),
            });
        }
        Err(err) => {
            return Err(ContractError::InvalidIssuerSignature {
                issuer_address: input.issuer_address,
                reason: err.to_string(),
            });
        }
    }

    if RECEIPTS.has(deps.storage, input.receipt_hash.as_str()) {
        return Err(ContractError::DuplicateReceipt {
            receipt_hash: input.receipt_hash,
        });
    }

    let record = AnchoredReceipt {
        source_chain: input.source_chain.clone(),
        receipt_hash: input.receipt_hash.clone(),
        timestamp: input.timestamp,
        issuer_address: input.issuer_address.clone(),
        issuer_pubkey: input.issuer_pubkey,
        relayer: info.sender.clone(),
        anchored_at_height: env.block.height,
        anchored_at_time: env.block.time.seconds(),
    };

    RECEIPTS.save(deps.storage, input.receipt_hash.as_str(), &record)?;

    Ok(Response::new()
        .add_attribute("action", "anchor_receipt")
        .add_attribute("source_chain", input.source_chain)
        .add_attribute("receipt_hash", input.receipt_hash)
        .add_attribute("timestamp", input.timestamp.to_string())
        .add_attribute("issuer_address", input.issuer_address)
        .add_attribute("relayer", info.sender)
        .add_attribute("anchored_at_height", env.block.height.to_string())
        .add_attribute("anchored_at_time", env.block.time.seconds().to_string()))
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
        fee_pay_allowed_senders: config.fee_pay_allowed_senders,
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

    fn sign_receipt_hash(secret_seed: u8, receipt_hash: &str) -> (Binary, Binary) {
        let mut secret_bytes = [0u8; 32];
        secret_bytes[31] = secret_seed;
        let signing_key = SigningKey::from_bytes(&secret_bytes.into())
            .expect("semente determinística deve formar chave privada secp256k1 válida");
        let pubkey_bytes = signing_key
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec();

        let digest = Sha256::digest(receipt_hash.as_bytes());
        let signature: Signature = signing_key
            .sign_prehash(&digest)
            .expect("assinatura prehash secp256k1 deve ter sucesso");
        let normalized = signature.normalize_s().unwrap_or(signature);

        (
            Binary::from(pubkey_bytes),
            Binary::from(normalized.to_bytes().to_vec()),
        )
    }

    #[test]
    fn instantiate_deduplicates_allowlist_and_stores_config() {
        let mut deps = mock_dependencies();
        let admin = deps.api.addr_make("admin");
        let relayer_a = deps.api.addr_make("relayer_a");
        let relayer_b = deps.api.addr_make("relayer_b");

        let msg = InstantiateMsg {
            admin: admin.to_string(),
            fee_pay_allowed_senders: vec![
                relayer_a.to_string(),
                relayer_b.to_string(),
                relayer_a.to_string(),
            ],
        };

        let info = message_info(&admin, &[]);
        let res = instantiate(deps.as_mut(), mock_env(), info, msg).unwrap();
        assert_eq!(res.attributes.len(), 3);

        let raw = query(deps.as_ref(), mock_env(), QueryMsg::GetConfig {}).unwrap();
        let cfg: ConfigResponse = from_json(raw).unwrap();
        assert_eq!(cfg.admin, admin);
        assert_eq!(cfg.fee_pay_allowed_senders, vec![relayer_a, relayer_b]);
    }

    #[test]
    fn instantiate_rejects_empty_allowlist() {
        let mut deps = mock_dependencies();
        let admin = deps.api.addr_make("admin");

        let msg = InstantiateMsg {
            admin: admin.to_string(),
            fee_pay_allowed_senders: vec![],
        };

        let err =
            instantiate(deps.as_mut(), mock_env(), message_info(&admin, &[]), msg).unwrap_err();
        assert_eq!(err, ContractError::EmptyAllowlist {});
    }

    #[test]
    fn authorized_relayer_anchors_receipt_and_get_receipt_returns_data() {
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
                fee_pay_allowed_senders: vec![relayer.to_string()],
            },
        )
        .unwrap();

        let receipt_hash =
            "0x9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08".to_string();
        let issuer_address = "arkhe1actiongate000000000000000000000000001".to_string();
        let (issuer_pubkey, issuer_signature) = sign_receipt_hash(7, &receipt_hash);

        let exec_res = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: "arkhe-mainnet".to_string(),
                receipt_hash: receipt_hash.clone(),
                timestamp: 1_765_000_000,
                issuer_address: issuer_address.clone(),
                issuer_pubkey: issuer_pubkey.clone(),
                issuer_signature,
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
            .any(|attr| attr.key == "issuer_address" && attr.value == issuer_address));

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

        assert_eq!(anchored.source_chain, "arkhe-mainnet");
        assert_eq!(anchored.receipt_hash, receipt_hash);
        assert_eq!(anchored.timestamp, 1_765_000_000);
        assert_eq!(anchored.issuer_address, issuer_address);
        assert_eq!(anchored.issuer_pubkey, issuer_pubkey);
        assert_eq!(anchored.relayer, relayer);
        assert_eq!(anchored.anchored_at_height, env.block.height);
        assert_eq!(anchored.anchored_at_time, env.block.time.seconds());
    }

    #[test]
    fn invalid_or_tampered_issuer_signature_is_rejected_fail_closed() {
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
                fee_pay_allowed_senders: vec![relayer.to_string()],
            },
        )
        .unwrap();

        let receipt_hash =
            "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
        let issuer_address = "arkhe1actiongate000000000000000000000000002".to_string();
        let (issuer_pubkey, valid_signature) = sign_receipt_hash(11, &receipt_hash);

        // 1. Assinatura adulterada (bit invertido).
        let mut tampered_bytes = valid_signature.to_vec();
        tampered_bytes[0] ^= 0xff;
        let err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: "arkhe-mainnet".to_string(),
                receipt_hash: receipt_hash.clone(),
                timestamp: 1_765_000_010,
                issuer_address: issuer_address.clone(),
                issuer_pubkey: issuer_pubkey.clone(),
                issuer_signature: Binary::from(tampered_bytes),
            },
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("REJECTED_INVALID_ISSUER_SIGNATURE"),
            "erro esperado REJECTED_INVALID_ISSUER_SIGNATURE, obtido: {err}"
        );

        // 2. Assinatura gerada por outro par de chaves (chave pública divergente).
        let (_other_pubkey, other_signature) = sign_receipt_hash(19, &receipt_hash);
        let mismatch_err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: "arkhe-mainnet".to_string(),
                receipt_hash: receipt_hash.clone(),
                timestamp: 1_765_000_011,
                issuer_address: issuer_address.clone(),
                issuer_pubkey: issuer_pubkey.clone(),
                issuer_signature: other_signature,
            },
        )
        .unwrap_err();
        assert!(
            mismatch_err
                .to_string()
                .contains("REJECTED_INVALID_ISSUER_SIGNATURE"),
            "erro esperado REJECTED_INVALID_ISSUER_SIGNATURE, obtido: {mismatch_err}"
        );

        // 3. Assinatura malformada (tamanho diferente de 64 bytes).
        let malformed_sig_err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: "arkhe-mainnet".to_string(),
                receipt_hash: receipt_hash.clone(),
                timestamp: 1_765_000_012,
                issuer_address: issuer_address.clone(),
                issuer_pubkey,
                issuer_signature: Binary::from(vec![0x01, 0x02, 0x03]),
            },
        )
        .unwrap_err();
        assert!(
            malformed_sig_err
                .to_string()
                .contains("REJECTED_INVALID_ISSUER_SIGNATURE"),
            "erro esperado REJECTED_INVALID_ISSUER_SIGNATURE, obtido: {malformed_sig_err}"
        );

        // 4. Chave pública malformada.
        let malformed_pk_err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: "arkhe-mainnet".to_string(),
                receipt_hash: receipt_hash.clone(),
                timestamp: 1_765_000_013,
                issuer_address,
                issuer_pubkey: Binary::from(vec![0x04; 5]),
                issuer_signature: valid_signature,
            },
        )
        .unwrap_err();
        assert!(
            malformed_pk_err
                .to_string()
                .contains("REJECTED_INVALID_ISSUER_SIGNATURE"),
            "erro esperado REJECTED_INVALID_ISSUER_SIGNATURE, obtido: {malformed_pk_err}"
        );

        // Garante que nenhum estado foi gravado após as rejeições.
        let raw = query(deps.as_ref(), env, QueryMsg::GetReceipt { receipt_hash }).unwrap();
        let resp: ReceiptResponse = from_json(raw).unwrap();
        assert_eq!(resp.receipt, None);
    }

    #[test]
    fn unauthorized_sender_is_rejected_with_explicit_error() {
        let mut deps = mock_dependencies();
        let admin = deps.api.addr_make("admin");
        let relayer = deps.api.addr_make("relayer");
        let attacker = deps.api.addr_make("attacker");
        let env = mock_env();

        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: admin.to_string(),
                fee_pay_allowed_senders: vec![relayer.to_string()],
            },
        )
        .unwrap();

        let receipt_hash = "0xdeadbeef".to_string();
        let (issuer_pubkey, issuer_signature) = sign_receipt_hash(3, &receipt_hash);
        for unauthorized in [&attacker, &admin] {
            let err = execute(
                deps.as_mut(),
                env.clone(),
                message_info(unauthorized, &[]),
                ExecuteMsg::AnchorReceipt {
                    source_chain: "arkhe-mainnet".to_string(),
                    receipt_hash: receipt_hash.clone(),
                    timestamp: 1_765_000_001,
                    issuer_address: "arkhe1actiongate000000000000000000000000003".to_string(),
                    issuer_pubkey: issuer_pubkey.clone(),
                    issuer_signature: issuer_signature.clone(),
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

        // Garante que nenhum estado foi gravado após rejeições.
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
                fee_pay_allowed_senders: vec![relayer.to_string()],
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

        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: admin.to_string(),
                fee_pay_allowed_senders: vec![relayer.to_string()],
            },
        )
        .unwrap();

        let issuer_address = "arkhe1actiongate000000000000000000000000004".to_string();
        let (issuer_pubkey, issuer_signature) = sign_receipt_hash(5, "0xabc");

        let funds_err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &coins(100, "ujuno")),
            ExecuteMsg::AnchorReceipt {
                source_chain: "arkhe-mainnet".to_string(),
                receipt_hash: "0xabc".to_string(),
                timestamp: 10,
                issuer_address: issuer_address.clone(),
                issuer_pubkey: issuer_pubkey.clone(),
                issuer_signature: issuer_signature.clone(),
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
                issuer_address: issuer_address.clone(),
                issuer_pubkey: issuer_pubkey.clone(),
                issuer_signature: issuer_signature.clone(),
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
                issuer_address: issuer_address.clone(),
                issuer_pubkey: issuer_pubkey.clone(),
                issuer_signature: issuer_signature.clone(),
            },
        )
        .unwrap_err();
        assert_eq!(
            empty_hash_err,
            ContractError::EmptyField {
                field: "receipt_hash".to_string()
            }
        );

        let empty_issuer_err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: "arkhe-mainnet".to_string(),
                receipt_hash: "0xabc".to_string(),
                timestamp: 10,
                issuer_address: "  ".to_string(),
                issuer_pubkey: issuer_pubkey.clone(),
                issuer_signature: issuer_signature.clone(),
            },
        )
        .unwrap_err();
        assert_eq!(
            empty_issuer_err,
            ContractError::EmptyField {
                field: "issuer_address".to_string()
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
                issuer_address: issuer_address.clone(),
                issuer_pubkey: issuer_pubkey.clone(),
                issuer_signature: issuer_signature.clone(),
            },
        )
        .unwrap();

        let dup_err = execute(
            deps.as_mut(),
            env,
            message_info(&relayer, &[]),
            ExecuteMsg::AnchorReceipt {
                source_chain: "arkhe-mainnet".to_string(),
                receipt_hash: "0xabc".to_string(),
                timestamp: 11,
                issuer_address,
                issuer_pubkey,
                issuer_signature,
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

        let code = ContractWrapper::new(execute, instantiate, query);
        let code_id = app.store_code(Box::new(code));

        let contract_addr = app
            .instantiate_contract(
                code_id,
                admin.clone(),
                &InstantiateMsg {
                    admin: admin.to_string(),
                    fee_pay_allowed_senders: vec![relayer.to_string()],
                },
                &[],
                "arkhe-receipt-anchor",
                Some(admin.to_string()),
            )
            .unwrap();

        let receipt_hash =
            "sha256:6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b".to_string();
        let issuer_address = "arkhe1actiongate000000000000000000000000099".to_string();
        let (issuer_pubkey, issuer_signature) = sign_receipt_hash(42, &receipt_hash);

        // 1. Relayer autorizado com assinatura válida do ActionGate ancora o recibo com sucesso.
        app.execute_contract(
            relayer.clone(),
            contract_addr.clone(),
            &ExecuteMsg::AnchorReceipt {
                source_chain: "arkhe-testnet-1".to_string(),
                receipt_hash: receipt_hash.clone(),
                timestamp: 1_765_123_456,
                issuer_address: issuer_address.clone(),
                issuer_pubkey: issuer_pubkey.clone(),
                issuer_signature: issuer_signature.clone(),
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
        assert_eq!(receipt.source_chain, "arkhe-testnet-1");
        assert_eq!(receipt.receipt_hash, receipt_hash);
        assert_eq!(receipt.timestamp, 1_765_123_456);
        assert_eq!(receipt.issuer_address, issuer_address);
        assert_eq!(receipt.issuer_pubkey, issuer_pubkey);
        assert_eq!(receipt.relayer, relayer);

        // 2. Assinatura adulterada vinda de relayer autorizado é rejeitada com REJECTED_INVALID_ISSUER_SIGNATURE.
        let mut tampered_sig = issuer_signature.to_vec();
        tampered_sig[63] ^= 0x01;
        let bad_sig_err = app
            .execute_contract(
                relayer,
                contract_addr.clone(),
                &ExecuteMsg::AnchorReceipt {
                    source_chain: "arkhe-testnet-1".to_string(),
                    receipt_hash: "sha256:tampered".to_string(),
                    timestamp: 1_765_123_458,
                    issuer_address: issuer_address.clone(),
                    issuer_pubkey: issuer_pubkey.clone(),
                    issuer_signature: Binary::from(tampered_sig),
                },
                &[],
            )
            .unwrap_err();
        assert!(
            bad_sig_err
                .root_cause()
                .to_string()
                .contains("REJECTED_INVALID_ISSUER_SIGNATURE"),
            "erro esperado REJECTED_INVALID_ISSUER_SIGNATURE, obtido: {bad_sig_err:?}"
        );

        // 3. Remetente não autorizado é rejeitado com REJECTED_UNAUTHORIZED_RELAYER mesmo com assinatura válida.
        let unauth_hash = "sha256:unauthorized".to_string();
        let (unauth_pk, unauth_sig) = sign_receipt_hash(42, &unauth_hash);
        let err = app
            .execute_contract(
                outsider,
                contract_addr.clone(),
                &ExecuteMsg::AnchorReceipt {
                    source_chain: "arkhe-testnet-1".to_string(),
                    receipt_hash: unauth_hash,
                    timestamp: 1_765_123_457,
                    issuer_address,
                    issuer_pubkey: unauth_pk,
                    issuer_signature: unauth_sig,
                },
                &[],
            )
            .unwrap_err();
        assert!(
            err.root_cause()
                .to_string()
                .contains("REJECTED_UNAUTHORIZED_RELAYER"),
            "erro esperado REJECTED_UNAUTHORIZED_RELAYER, obtido: {err:?}"
        );

        // 4. Consulta de hash inexistente retorna None de forma determinística.
        let missing: ReceiptResponse = app
            .wrap()
            .query_wasm_smart(
                contract_addr,
                &QueryMsg::GetReceipt {
                    receipt_hash: "sha256:inexistente".to_string(),
                },
            )
            .unwrap();
        assert_eq!(missing, ReceiptResponse { receipt: None });
    }
}
