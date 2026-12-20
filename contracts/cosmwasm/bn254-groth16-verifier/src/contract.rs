use std::collections::BTreeSet;

use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField, Zero};
use arkhe_cw_secp256k1::{validate_compact_low_s_signature, CompactSignatureError};
#[cfg(not(feature = "library"))]
use cosmwasm_std::entry_point;
use cosmwasm_std::{
    from_json, to_json_binary, Binary, Deps, DepsMut, Env, MessageInfo, Response, StdResult,
};
use cw2::set_contract_version;
use sha2::{Digest, Sha256};

use crate::bn254::{
    decode_hex_32, decode_hex_bytes, parse_fr, validate_verifying_key, verify_groth16,
    Groth16ProofHex, ESTIMATED_JUNO_V30_BN254_GAS,
};
use crate::error::{
    ContractError, CODE_REJECTED_DEPRECATED_PROOF_SCHEME, CODE_REJECTED_SELF_REPLICATION,
    CODE_REJECTED_UNSUPPORTED_PROOF_SCHEME,
};
use crate::msg::{
    ConfigResponse, ExecuteMsg, InstantiateMsg, ProofSchemeResponse, QueryMsg, TeeAttestationMsg,
    VerifiedDigestResponse, VerifyGroth16Response, VerifyProofEnvelopeResponse, PUBLIC_INPUTS_LEN,
    PUBLIC_INPUT_DIGEST_IDX, PUBLIC_INPUT_PUBLISHER_ID_HASH_IDX,
    PUBLIC_INPUT_REPLICATOR_ID_HASH_IDX, PUBLIC_INPUT_WORKLOAD_ID_IDX,
};
use crate::state::{
    Config, G1PointHex, G2PointHex, ProofSchemeRecord, ProofSchemeStatus, TeePolicy,
    VerifiedDigestRecord, VerifyingKeyHex, CONFIG, DEFAULT_JUNO_BN254_GAS_BUDGET, PROOF_SCHEMES,
    PROOF_SCHEME_BN254_GROTH16_TEE_V1, TEE_POLICY, VERIFIED_DIGESTS, VERIFYING_KEY,
};

const CONTRACT_NAME: &str = "crates.io:bn254-groth16-verifier";
const CONTRACT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Prefixo de domínio idêntico ao `arkhe_tee::REPORT_DATA_DOMAIN`.
pub const REPORT_DATA_DOMAIN: &[u8] = b"ARKHE-TEE";

pub use arkhe_cw_secp256k1::{is_low_s, SECP256K1_HALF_N, SECP256K1_N};

/// Valida os limites da assinatura compacta `r || s` antes de `secp256k1_verify`.
///
/// Retorna `ContractError::HighSSignature` (`REJECTED_HIGH_S_SIGNATURE`) quando `s > SECP256K1_HALF_N`
/// e `ContractError::InvalidTeeAttestation` para assinatura malformada ou `r`/`s` fora do intervalo.
fn validate_compact_signature_low_s(sig: &[u8], signer: &str) -> Result<(), ContractError> {
    validate_compact_low_s_signature(sig).map_err(|err| match err {
        CompactSignatureError::HighS => ContractError::HighSSignature {
            signer: signer.to_string(),
        },
        other => ContractError::InvalidTeeAttestation {
            reason: other.to_string(),
        },
    })
}
/// Deriva `report_data` de 64 bytes vinculado simultaneamente a `digest` e `workload_id`:
/// `BLAKE3("ARKHE-TEE" || digest || workload_id)` nos primeiros 32 bytes e zeros nos 32 bytes finais.
pub fn derive_tee_report_data(digest: &[u8; 32], workload_id: &[u8; 32]) -> [u8; 64] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(REPORT_DATA_DOMAIN);
    hasher.update(digest);
    hasher.update(workload_id);
    let digest = hasher.finalize();

    let mut out = [0u8; 64];
    out[..32].copy_from_slice(digest.as_bytes());
    out
}

/// Decodifica um `workload_id` canônico de 32 bytes (hex), rejeitando fail-closed valores
/// vazios, malformados ou compostos apenas por zeros.
fn decode_non_zero_workload_id(raw: &str) -> Result<[u8; 32], ContractError> {
    let bytes = decode_hex_32(raw).map_err(|reason| ContractError::MissingWorkloadId {
        reason: format!("formato inválido: {reason}"),
    })?;
    if bytes == [0u8; 32] {
        return Err(ContractError::MissingWorkloadId {
            reason: "workload_id não pode ser todo zero".to_string(),
        });
    }
    Ok(bytes)
}

/// Normaliza hex (remove `0x`/`0X`, converte para minúsculas).
fn normalize_hex(raw: &str) -> String {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed)
        .to_ascii_lowercase()
}

/// Serializa um escalar `Fr` canônico em 64 caracteres hexadecimais minúsculos (sem prefixo `0x`).
fn fr_to_canonical_hex_no_prefix(fr: Fr) -> String {
    let bytes = fr.into_bigint().to_bytes_be();
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in &bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Valida os sinais públicos de identidade da replicação independente (`public_inputs[2]` e `public_inputs[3]`):
/// - `publisher_id_hash` (`[2]`) deve ser escalar `Fr` canônico não-nulo;
/// - `replicator_id_hash` (`[3]`) deve ser escalar `Fr` canônico não-nulo;
/// - `publisher_id_hash != replicator_id_hash` (em `Fr`), rejeitando fail-closed qualquer auto-atestação
///   com `ContractError::SelfReplicationForbidden` (`REJECTED_SELF_REPLICATION`).
fn validate_replication_identity_signals(
    public_inputs: &[String; PUBLIC_INPUTS_LEN],
) -> Result<(String, String), ContractError> {
    let publisher_fr =
        parse_fr(&public_inputs[PUBLIC_INPUT_PUBLISHER_ID_HASH_IDX]).map_err(|reason| {
            ContractError::InvalidZkProof {
                reason: format!("public_inputs[2] (publisher_id_hash) inválido: {reason}"),
            }
        })?;
    if publisher_fr.is_zero() {
        return Err(ContractError::InvalidZkProof {
            reason: "public_inputs[2] (publisher_id_hash) não pode ser nulo".to_string(),
        });
    }

    let replicator_fr =
        parse_fr(&public_inputs[PUBLIC_INPUT_REPLICATOR_ID_HASH_IDX]).map_err(|reason| {
            ContractError::InvalidZkProof {
                reason: format!("public_inputs[3] (replicator_id_hash) inválido: {reason}"),
            }
        })?;
    if replicator_fr.is_zero() {
        return Err(ContractError::InvalidZkProof {
            reason: "public_inputs[3] (replicator_id_hash) não pode ser nulo".to_string(),
        });
    }

    if publisher_fr == replicator_fr {
        return Err(ContractError::SelfReplicationForbidden {
            reason: "publisher_id_hash e replicator_id_hash devem ser estritamente distintos em provas de replicação independente"
                .to_string(),
        });
    }

    Ok((
        fr_to_canonical_hex_no_prefix(publisher_fr),
        fr_to_canonical_hex_no_prefix(replicator_fr),
    ))
}

/// Calcula o hash SHA-256 canônico assinado pelos operadores WAVS/SGX,
/// vinculando explicitamente `digest` e `workload_id`.
#[allow(clippy::too_many_arguments)]
pub fn compute_wavs_signing_hash(
    chain_id: &str,
    contract_addr: &str,
    digest_bytes: &[u8; 32],
    workload_id: &[u8; 32],
    report_data: &[u8],
    enclave_measurement: &str,
    collateral_fetched_at: u64,
    tcb_status: &str,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ARKHE_JUNO_WAVS_SGX_TEE_V1|");
    hasher.update(chain_id.as_bytes());
    hasher.update(b"|");
    hasher.update(contract_addr.as_bytes());
    hasher.update(b"|");
    hasher.update(digest_bytes);
    hasher.update(b"|");
    hasher.update(workload_id);
    hasher.update(b"|");
    hasher.update(report_data);
    hasher.update(b"|");
    hasher.update(normalize_hex(enclave_measurement).as_bytes());
    hasher.update(b"|");
    hasher.update(collateral_fetched_at.to_be_bytes());
    hasher.update(b"|");
    hasher.update(tcb_status.as_bytes());
    hasher.finalize().into()
}

fn normalize_policy(mut policy: TeePolicy) -> Result<TeePolicy, ContractError> {
    if policy.quorum_threshold == 0 {
        return Err(ContractError::InvalidTeeAttestation {
            reason: "quorum_threshold deve ser >= 1".to_string(),
        });
    }
    if policy.max_collateral_age_secs == 0 {
        return Err(ContractError::InvalidTeeAttestation {
            reason: "max_collateral_age_secs deve ser > 0".to_string(),
        });
    }
    policy.pinned_measurements = policy
        .pinned_measurements
        .into_iter()
        .map(|m| normalize_hex(&m))
        .collect();
    policy.wavs_signers = policy
        .wavs_signers
        .into_iter()
        .map(|s| normalize_hex(&s))
        .collect();
    Ok(policy)
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn instantiate(
    deps: DepsMut,
    _env: Env,
    info: MessageInfo,
    msg: InstantiateMsg,
) -> Result<Response, ContractError> {
    set_contract_version(deps.storage, CONTRACT_NAME, CONTRACT_VERSION)?;

    let governance = match msg.governance {
        Some(addr) => deps.api.addr_validate(&addr)?,
        None => info.sender,
    };
    let max_bn254_gas_budget = msg
        .max_bn254_gas_budget
        .unwrap_or(DEFAULT_JUNO_BN254_GAS_BUDGET);

    let tee_policy = normalize_policy(msg.tee_policy)?;

    CONFIG.save(
        deps.storage,
        &Config {
            governance: governance.clone(),
            max_bn254_gas_budget,
        },
    )?;
    TEE_POLICY.save(deps.storage, &tee_policy)?;
    PROOF_SCHEMES.save(
        deps.storage,
        PROOF_SCHEME_BN254_GROTH16_TEE_V1,
        &ProofSchemeRecord {
            status: ProofSchemeStatus::Active,
            requires_dual_factor: true,
        },
    )?;
    PROOF_SCHEMES.save(
        deps.storage,
        PROOF_SCHEME_BN254_GROTH16_CANONICAL,
        &ProofSchemeRecord {
            status: ProofSchemeStatus::Active,
            requires_dual_factor: true,
        },
    )?;

    Ok(Response::new()
        .add_attribute("action", "instantiate")
        .add_attribute("governance", governance)
        .add_attribute("max_bn254_gas_budget", max_bn254_gas_budget.to_string()))
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn execute(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    msg: ExecuteMsg,
) -> Result<Response, ContractError> {
    match msg {
        ExecuteMsg::SetVerifyingKey { vk } => execute_set_verifying_key(deps, info, vk),
        ExecuteMsg::UpdateTeePolicy { tee_policy } => {
            execute_update_tee_policy(deps, info, tee_policy)
        }
        ExecuteMsg::RegisterProofScheme {
            scheme_id,
            requires_dual_factor,
        } => execute_register_proof_scheme(deps, info, scheme_id, requires_dual_factor),
        ExecuteMsg::DeprecateProofScheme { scheme_id } => {
            execute_deprecate_proof_scheme(deps, info, scheme_id)
        }
        ExecuteMsg::RevokeProofScheme { scheme_id } => {
            execute_revoke_proof_scheme(deps, info, scheme_id)
        }
        ExecuteMsg::VerifyDualFactor {
            scheme_id,
            digest,
            workload_id,
            proof,
            public_inputs,
            tee_attestation,
        } => execute_verify_dual_factor(
            deps,
            env,
            scheme_id,
            digest,
            workload_id,
            proof,
            public_inputs,
            tee_attestation,
        ),
    }
}

fn ensure_governance(deps: Deps, info: &MessageInfo) -> Result<Config, ContractError> {
    let cfg = CONFIG.load(deps.storage)?;
    if info.sender != cfg.governance {
        return Err(ContractError::Unauthorized {});
    }
    Ok(cfg)
}

fn execute_set_verifying_key(
    deps: DepsMut,
    info: MessageInfo,
    vk: VerifyingKeyHex,
) -> Result<Response, ContractError> {
    ensure_governance(deps.as_ref(), &info)?;
    validate_verifying_key(&vk)?;
    VERIFYING_KEY.save(deps.storage, &vk)?;
    Ok(Response::new().add_attribute("action", "set_verifying_key"))
}

fn execute_update_tee_policy(
    deps: DepsMut,
    info: MessageInfo,
    tee_policy: TeePolicy,
) -> Result<Response, ContractError> {
    ensure_governance(deps.as_ref(), &info)?;
    let normalized = normalize_policy(tee_policy)?;
    TEE_POLICY.save(deps.storage, &normalized)?;
    Ok(Response::new().add_attribute("action", "update_tee_policy"))
}

fn execute_register_proof_scheme(
    deps: DepsMut,
    info: MessageInfo,
    scheme_id: String,
    requires_dual_factor: bool,
) -> Result<Response, ContractError> {
    ensure_governance(deps.as_ref(), &info)?;
    if PROOF_SCHEMES.may_load(deps.storage, &scheme_id)?.is_some() {
        return Err(ContractError::ProofSchemeAlreadyRegistered { scheme_id });
    }
    PROOF_SCHEMES.save(
        deps.storage,
        &scheme_id,
        &ProofSchemeRecord {
            status: ProofSchemeStatus::Active,
            requires_dual_factor,
        },
    )?;
    Ok(Response::new()
        .add_attribute("action", "register_proof_scheme")
        .add_attribute("scheme_id", scheme_id))
}

fn execute_deprecate_proof_scheme(
    deps: DepsMut,
    info: MessageInfo,
    scheme_id: String,
) -> Result<Response, ContractError> {
    ensure_governance(deps.as_ref(), &info)?;
    let mut record = PROOF_SCHEMES
        .may_load(deps.storage, &scheme_id)?
        .ok_or_else(|| ContractError::InvalidProofSchemeTransition {
            scheme_id: scheme_id.clone(),
        })?;
    if record.status != ProofSchemeStatus::Active {
        return Err(ContractError::InvalidProofSchemeTransition { scheme_id });
    }
    record.status = ProofSchemeStatus::Deprecated;
    PROOF_SCHEMES.save(deps.storage, &scheme_id, &record)?;
    Ok(Response::new()
        .add_attribute("action", "deprecate_proof_scheme")
        .add_attribute("scheme_id", scheme_id))
}

fn execute_revoke_proof_scheme(
    deps: DepsMut,
    info: MessageInfo,
    scheme_id: String,
) -> Result<Response, ContractError> {
    ensure_governance(deps.as_ref(), &info)?;
    let mut record = PROOF_SCHEMES
        .may_load(deps.storage, &scheme_id)?
        .ok_or_else(|| ContractError::InvalidProofSchemeTransition {
            scheme_id: scheme_id.clone(),
        })?;
    if record.status == ProofSchemeStatus::Revoked {
        return Err(ContractError::InvalidProofSchemeTransition { scheme_id });
    }
    record.status = ProofSchemeStatus::Revoked;
    PROOF_SCHEMES.save(deps.storage, &scheme_id, &record)?;
    Ok(Response::new()
        .add_attribute("action", "revoke_proof_scheme")
        .add_attribute("scheme_id", scheme_id))
}

fn verify_tee_attestation(
    deps: Deps,
    env: &Env,
    policy: &TeePolicy,
    expected_digest: &[u8; 32],
    expected_workload_id: &[u8; 32],
    att: &TeeAttestationMsg,
) -> Result<(), ContractError> {
    // 1. Vínculo exato ao digest da ação/liquidação.
    let att_digest =
        decode_hex_32(&att.digest).map_err(|reason| ContractError::InvalidTeeAttestation {
            reason: format!("digest inválido: {reason}"),
        })?;
    if &att_digest != expected_digest {
        return Err(ContractError::InvalidTeeAttestation {
            reason: "digest da atestação diverge do digest esperado".to_string(),
        });
    }

    // 1b. Vínculo criptográfico exato ao mesmo workload_id da prova BN254.
    let att_workload_id = decode_non_zero_workload_id(&att.workload_id)?;
    if &att_workload_id != expected_workload_id {
        return Err(ContractError::WorkloadIdMismatch {
            reason: "workload_id da atestação TEE diverge do workload_id da prova BN254"
                .to_string(),
        });
    }

    // 2. Vínculo exato de report_data de 64 bytes via BLAKE3("ARKHE-TEE" || digest || workload_id).
    let expected_rd = derive_tee_report_data(expected_digest, expected_workload_id);
    if att.report_data.as_slice() != expected_rd.as_slice() {
        return Err(ContractError::WorkloadIdMismatch {
            reason: "report_data não corresponde a BLAKE3(\"ARKHE-TEE\" || digest || workload_id)"
                .to_string(),
        });
    }

    // 3. Medição de enclave fixada pela governança.
    let norm_measurement = normalize_hex(&att.enclave_measurement);
    if !policy
        .pinned_measurements
        .iter()
        .any(|m| m == &norm_measurement)
    {
        return Err(ContractError::InvalidTeeAttestation {
            reason: "medição de enclave não fixada na política".to_string(),
        });
    }

    // 4. Frescor estrito de colateral DCAP (rejeita futuro ou expirado).
    let now_secs = env.block.time.seconds();
    if att.collateral_fetched_at == 0 || att.collateral_fetched_at > now_secs {
        return Err(ContractError::InvalidTeeAttestation {
            reason: "timestamp de colateral TEE inválido ou no futuro".to_string(),
        });
    }
    if now_secs.saturating_sub(att.collateral_fetched_at) > policy.max_collateral_age_secs {
        return Err(ContractError::InvalidTeeAttestation {
            reason: "colateral TEE expirado (excedeu TTL)".to_string(),
        });
    }

    // 5. Status TCB permitido.
    if !policy
        .allowed_tcb_statuses
        .iter()
        .any(|s| s == &att.tcb_status)
    {
        return Err(ContractError::InvalidTeeAttestation {
            reason: format!("status TCB não permitido: {}", att.tcb_status),
        });
    }

    // 6. Quórum de assinantes WAVS/SGX distintos usando secp256k1_verify nativo do CosmWasm.
    if (att.signatures.len() as u32) < policy.quorum_threshold {
        return Err(ContractError::InvalidTeeAttestation {
            reason: "número de assinaturas WAVS/SGX inferior ao quórum".to_string(),
        });
    }

    let signing_hash = compute_wavs_signing_hash(
        &env.block.chain_id,
        env.contract.address.as_str(),
        expected_digest,
        expected_workload_id,
        att.report_data.as_slice(),
        &norm_measurement,
        att.collateral_fetched_at,
        &att.tcb_status,
    );

    let mut seen_signers = BTreeSet::new();
    for sig_entry in &att.signatures {
        let norm_pk = normalize_hex(&sig_entry.signer_pubkey_hex);
        if !policy.wavs_signers.iter().any(|s| s == &norm_pk) {
            return Err(ContractError::InvalidTeeAttestation {
                reason: "assinante WAVS/SGX não autorizado".to_string(),
            });
        }
        if !seen_signers.insert(norm_pk.clone()) {
            return Err(ContractError::InvalidTeeAttestation {
                reason: "assinante WAVS/SGX duplicado no quórum".to_string(),
            });
        }
        let pubkey_bytes = decode_hex_bytes(&norm_pk)
            .map_err(|reason| ContractError::InvalidTeeAttestation { reason })?;
        // Impõe verificação explícita `is_low_s` ESTRITAMENTE ANTES de `deps.api.secp256k1_verify`.
        validate_compact_signature_low_s(sig_entry.signature.as_slice(), &norm_pk)?;
        let valid = deps
            .api
            .secp256k1_verify(&signing_hash, sig_entry.signature.as_slice(), &pubkey_bytes)
            .map_err(|e| ContractError::InvalidTeeAttestation {
                reason: format!("falha secp256k1_verify: {e}"),
            })?;
        if !valid {
            return Err(ContractError::InvalidTeeAttestation {
                reason: "assinatura WAVS/SGX inválida".to_string(),
            });
        }
    }

    if (seen_signers.len() as u32) < policy.quorum_threshold {
        return Err(ContractError::InvalidTeeAttestation {
            reason: "quórum WAVS/SGX insuficiente".to_string(),
        });
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn execute_verify_dual_factor(
    deps: DepsMut,
    env: Env,
    scheme_id: String,
    digest: String,
    workload_id: String,
    proof: Groth16ProofHex,
    public_inputs: [String; PUBLIC_INPUTS_LEN],
    tee_attestation: Option<TeeAttestationMsg>,
) -> Result<Response, ContractError> {
    let cfg = CONFIG.load(deps.storage)?;

    // 1. Restringe o esquema a BN254 e verifica estado em PROOF_SCHEMES (fail-closed se DEPRECATED/REVOKED/ausente).
    if scheme_id != PROOF_SCHEME_BN254_GROTH16_CANONICAL
        && scheme_id != PROOF_SCHEME_BN254_GROTH16_TEE_V1
    {
        return Err(ContractError::UnsupportedProofScheme { scheme_id });
    }
    let scheme = PROOF_SCHEMES
        .may_load(deps.storage, &scheme_id)?
        .ok_or_else(|| ContractError::DeprecatedProofScheme {
            scheme_id: scheme_id.clone(),
        })?;
    if scheme.status != ProofSchemeStatus::Active {
        return Err(ContractError::DeprecatedProofScheme { scheme_id });
    }

    // 2. Verifica orçamento de gás BN254 alvo da Juno v30/v31 (~187k gas).
    if ESTIMATED_JUNO_V30_BN254_GAS > cfg.max_bn254_gas_budget {
        return Err(ContractError::GasBudgetExceeded {
            estimated: ESTIMATED_JUNO_V30_BN254_GAS,
            limit: cfg.max_bn254_gas_budget,
        });
    }

    // 3. Nunca permite BN254 sozinho: exige atestação TEE WAVS/SGX obrigatória.
    let att = tee_attestation.ok_or(ContractError::MissingTeeAttestation {})?;

    // 4. Decodifica digest e workload_id não nulo, vinculando public_inputs[0] a digest (mod Fr),
    //    public_inputs[1] a workload_id (mod Fr), e impondo publisher_id_hash != replicator_id_hash
    //    (ambos não-nulos) em public_inputs[2..4] antes da verificação Groth16.
    let digest_bytes = decode_hex_32(&digest).map_err(|reason| ContractError::InvalidZkProof {
        reason: format!("digest inválido: {reason}"),
    })?;
    let workload_id_bytes = decode_non_zero_workload_id(&workload_id)?;
    let expected_digest_fr = Fr::from_be_bytes_mod_order(&digest_bytes);
    let expected_workload_fr = Fr::from_be_bytes_mod_order(&workload_id_bytes);
    let input0_fr = parse_fr(&public_inputs[PUBLIC_INPUT_DIGEST_IDX]).map_err(|reason| {
        ContractError::InvalidZkProof {
            reason: format!("public_inputs[0] inválido: {reason}"),
        }
    })?;
    if input0_fr != expected_digest_fr {
        return Err(ContractError::InvalidZkProof {
            reason: "public_inputs[0] não corresponde ao digest (mod Fr)".to_string(),
        });
    }
    let input1_fr = parse_fr(&public_inputs[PUBLIC_INPUT_WORKLOAD_ID_IDX]).map_err(|reason| {
        ContractError::InvalidZkProof {
            reason: format!("public_inputs[1] inválido: {reason}"),
        }
    })?;
    if input1_fr != expected_workload_fr {
        return Err(ContractError::WorkloadIdMismatch {
            reason: "public_inputs[1] da prova BN254 não corresponde ao workload_id (mod Fr)"
                .to_string(),
        });
    }
    let (norm_publisher_id_hash, norm_replicator_id_hash) =
        validate_replication_identity_signals(&public_inputs)?;

    // 5. Verifica prova Groth16 BN254 real.
    let vk = VERIFYING_KEY
        .may_load(deps.storage)?
        .ok_or(ContractError::VerifyingKeyNotConfigured {})?;
    let zk_valid = verify_groth16(&vk, &proof, &public_inputs)?;
    if !zk_valid {
        return Err(ContractError::InvalidZkProof {
            reason: "verificação de emparelhamento Groth16 BN254 falhou".to_string(),
        });
    }

    // 6. Verifica simultaneamente a atestação TEE WAVS/SGX vinculada ao mesmo digest e workload_id.
    let policy = TEE_POLICY.load(deps.storage)?;
    verify_tee_attestation(
        deps.as_ref(),
        &env,
        &policy,
        &digest_bytes,
        &workload_id_bytes,
        &att,
    )?;

    let norm_digest = normalize_hex(&digest);
    let norm_workload_id = normalize_hex(&workload_id);
    VERIFIED_DIGESTS.save(
        deps.storage,
        &norm_digest,
        &VerifiedDigestRecord {
            scheme_id: scheme_id.clone(),
            workload_id: norm_workload_id.clone(),
            publisher_id_hash: norm_publisher_id_hash.clone(),
            replicator_id_hash: norm_replicator_id_hash.clone(),
        },
    )?;

    Ok(Response::new()
        .add_attribute("action", "verify_dual_factor")
        .add_attribute("scheme_id", scheme_id)
        .add_attribute("digest", norm_digest)
        .add_attribute("workload_id", norm_workload_id)
        .add_attribute("publisher_id_hash", norm_publisher_id_hash)
        .add_attribute("replicator_id_hash", norm_replicator_id_hash)
        .add_attribute(
            "estimated_juno_gas",
            ESTIMATED_JUNO_V30_BN254_GAS.to_string(),
        ))
}

const PROOF_SCHEME_BN254_GROTH16_CANONICAL: &str = "PROOF_SCHEME_BN254_GROTH16";

fn bytes32_to_hex(slice: &[u8]) -> String {
    let mut out = String::with_capacity(2 + slice.len() * 2);
    out.push_str("0x");
    for byte in slice {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Decodifica um envelope de prova BN254 Groth16 em JSON (`Groth16ProofHex`) ou em formato
/// binário EIP-197 descomprimido de 256 bytes (`A || B || C`, 8 coordenadas big-endian de 32 bytes).
fn decode_groth16_envelope(envelope: &Binary) -> Option<Groth16ProofHex> {
    if envelope.is_empty() {
        return None;
    }
    if let Ok(parsed) = from_json::<Groth16ProofHex>(envelope) {
        return Some(parsed);
    }
    let raw = envelope.as_slice();
    if raw.len() == 256 {
        return Some(Groth16ProofHex {
            a: G1PointHex {
                x: bytes32_to_hex(&raw[0..32]),
                y: bytes32_to_hex(&raw[32..64]),
            },
            b: G2PointHex {
                x: [bytes32_to_hex(&raw[64..96]), bytes32_to_hex(&raw[96..128])],
                y: [
                    bytes32_to_hex(&raw[128..160]),
                    bytes32_to_hex(&raw[160..192]),
                ],
            },
            c: G1PointHex {
                x: bytes32_to_hex(&raw[192..224]),
                y: bytes32_to_hex(&raw[224..256]),
            },
        });
    }
    None
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn query(deps: Deps, _env: Env, msg: QueryMsg) -> StdResult<Binary> {
    match msg {
        QueryMsg::Config {} => {
            let cfg = CONFIG.load(deps.storage)?;
            let vk_configured = VERIFYING_KEY.may_load(deps.storage)?.is_some();
            to_json_binary(&ConfigResponse {
                governance: cfg.governance.into_string(),
                max_bn254_gas_budget: cfg.max_bn254_gas_budget,
                vk_configured,
            })
        }
        QueryMsg::ProofScheme { scheme_id } => {
            let rec = PROOF_SCHEMES.may_load(deps.storage, &scheme_id)?;
            to_json_binary(&ProofSchemeResponse {
                scheme_id,
                status: rec.as_ref().map(|r| r.status),
                requires_dual_factor: rec
                    .as_ref()
                    .map(|r| r.requires_dual_factor)
                    .unwrap_or(false),
            })
        }
        QueryMsg::VerifyGroth16 {
            proof,
            public_inputs,
        } => {
            let cfg = CONFIG.load(deps.storage)?;
            let valid = if validate_replication_identity_signals(&public_inputs).is_ok() {
                match VERIFYING_KEY.may_load(deps.storage)? {
                    Some(vk) => {
                        verify_groth16(&vk, proof.as_ref(), &public_inputs).unwrap_or(false)
                    }
                    None => false,
                }
            } else {
                false
            };
            to_json_binary(&VerifyGroth16Response {
                valid,
                estimated_juno_gas: ESTIMATED_JUNO_V30_BN254_GAS,
                within_gas_budget: ESTIMATED_JUNO_V30_BN254_GAS <= cfg.max_bn254_gas_budget,
            })
        }
        QueryMsg::VerifyProofEnvelope {
            proof_scheme_id,
            proof_envelope,
            public_inputs_hex,
        } => {
            let cfg = CONFIG.load(deps.storage)?;
            if proof_scheme_id != PROOF_SCHEME_BN254_GROTH16_CANONICAL
                && proof_scheme_id != PROOF_SCHEME_BN254_GROTH16_TEE_V1
            {
                return to_json_binary(&VerifyProofEnvelopeResponse {
                    valid: false,
                    reason_code: CODE_REJECTED_UNSUPPORTED_PROOF_SCHEME.to_string(),
                });
            }
            let scheme_active = PROOF_SCHEMES
                .may_load(deps.storage, &proof_scheme_id)?
                .is_some_and(|rec| rec.status == ProofSchemeStatus::Active);
            if !scheme_active {
                return to_json_binary(&VerifyProofEnvelopeResponse {
                    valid: false,
                    reason_code: CODE_REJECTED_DEPRECATED_PROOF_SCHEME.to_string(),
                });
            }
            if ESTIMATED_JUNO_V30_BN254_GAS > cfg.max_bn254_gas_budget {
                return to_json_binary(&VerifyProofEnvelopeResponse {
                    valid: false,
                    reason_code: "REJECTED_GAS_BUDGET_EXCEEDED".to_string(),
                });
            }
            let Some(vk) = VERIFYING_KEY.may_load(deps.storage)? else {
                return to_json_binary(&VerifyProofEnvelopeResponse {
                    valid: false,
                    reason_code: "REJECTED_VERIFYING_KEY_NOT_CONFIGURED".to_string(),
                });
            };
            let Ok(inputs): Result<[String; PUBLIC_INPUTS_LEN], _> = public_inputs_hex.try_into()
            else {
                return to_json_binary(&VerifyProofEnvelopeResponse {
                    valid: false,
                    reason_code: "REJECTED_INVALID_PROOF".to_string(),
                });
            };
            if let Err(err) = validate_replication_identity_signals(&inputs) {
                let reason_code = match err {
                    ContractError::SelfReplicationForbidden { .. } => {
                        CODE_REJECTED_SELF_REPLICATION.to_string()
                    }
                    _ => "REJECTED_INVALID_PROOF".to_string(),
                };
                return to_json_binary(&VerifyProofEnvelopeResponse {
                    valid: false,
                    reason_code,
                });
            }
            let Some(proof) = decode_groth16_envelope(&proof_envelope) else {
                return to_json_binary(&VerifyProofEnvelopeResponse {
                    valid: false,
                    reason_code: "REJECTED_INVALID_PROOF".to_string(),
                });
            };
            let valid = verify_groth16(&vk, &proof, &inputs).unwrap_or(false);
            let reason_code = if valid {
                "APPROVED".to_string()
            } else {
                "REJECTED_INVALID_PROOF".to_string()
            };
            to_json_binary(&VerifyProofEnvelopeResponse { valid, reason_code })
        }
        QueryMsg::VerifiedDigest { digest } => {
            let record = VERIFIED_DIGESTS.may_load(deps.storage, &normalize_hex(&digest))?;
            to_json_binary(&VerifiedDigestResponse {
                verified: record.is_some(),
                scheme_id: record.as_ref().map(|r| r.scheme_id.clone()),
                workload_id: record.as_ref().map(|r| r.workload_id.clone()),
                publisher_id_hash: record.as_ref().map(|r| r.publisher_id_hash.clone()),
                replicator_id_hash: record.map(|r| r.replicator_id_hash),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msg::WavsSignatureMsg;
    use crate::state::{G1PointHex, G2PointHex};
    use ark_bn254::{Fr, G1Affine, G2Affine};
    use ark_ec::{AffineRepr, CurveGroup};
    use ark_ff::{BigInteger, Field, PrimeField};
    use cosmwasm_std::{testing::mock_env, Timestamp};
    use cw_multi_test::{App, ContractWrapper, Executor};
    use k256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};

    fn fq_to_hex(f: ark_bn254::Fq) -> String {
        format!("0x{}", hex::encode(f.into_bigint().to_bytes_be()))
    }

    fn fr_to_hex(f: Fr) -> String {
        format!("0x{}", hex::encode(f.into_bigint().to_bytes_be()))
    }

    fn g1_to_hex(p: G1Affine) -> G1PointHex {
        G1PointHex {
            x: fq_to_hex(p.x),
            y: fq_to_hex(p.y),
        }
    }

    /// EIP-197: x = [x_im (c1), x_re (c0)], y = [y_im (c1), y_re (c0)]
    fn g2_to_hex(p: G2Affine) -> G2PointHex {
        G2PointHex {
            x: [fq_to_hex(p.x.c1), fq_to_hex(p.x.c0)],
            y: [fq_to_hex(p.y.c1), fq_to_hex(p.y.c0)],
        }
    }

    /// Gera um par determinístico e matematicamente válido (VK, prova Groth16 BN254)
    /// satisfazendo `e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1`
    /// para o layout canônico de 4 sinais públicos
    /// (`[0]=digest, [1]=workload_id, [2]=publisher_id_hash, [3]=replicator_id_hash`).
    fn deterministic_groth16_fixture(
        in0: Fr,
        in1: Fr,
        in2: Fr,
        in3: Fr,
    ) -> (
        VerifyingKeyHex,
        Groth16ProofHex,
        [String; PUBLIC_INPUTS_LEN],
    ) {
        let g1 = G1Affine::generator();
        let g2 = G2Affine::generator();

        let tau_alpha = Fr::from(7u64);
        let tau_beta = Fr::from(11u64);
        let tau_gamma = Fr::from(13u64);
        let tau_delta = Fr::from(17u64);

        let c0 = Fr::from(19u64);
        let c1 = Fr::from(23u64);
        let c2 = Fr::from(29u64);
        let c3 = Fr::from(31u64);
        let c4 = Fr::from(43u64);

        let alpha1 = (g1 * tau_alpha).into_affine();
        let beta2 = (g2 * tau_beta).into_affine();
        let gamma2 = (g2 * tau_gamma).into_affine();
        let delta2 = (g2 * tau_delta).into_affine();
        let ic0 = (g1 * c0).into_affine();
        let ic1 = (g1 * c1).into_affine();
        let ic2 = (g1 * c2).into_affine();
        let ic3 = (g1 * c3).into_affine();
        let ic4 = (g1 * c4).into_affine();

        let vk = VerifyingKeyHex {
            alpha1: g1_to_hex(alpha1),
            beta2: g2_to_hex(beta2),
            gamma2: g2_to_hex(gamma2),
            delta2: g2_to_hex(delta2),
            ic: [
                g1_to_hex(ic0),
                g1_to_hex(ic1),
                g1_to_hex(ic2),
                g1_to_hex(ic3),
                g1_to_hex(ic4),
            ],
        };

        let a_scalar = Fr::from(37u64);
        let b_scalar = Fr::from(41u64);
        let vk_x_scalar = c0 + c1 * in0 + c2 * in1 + c3 * in2 + c4 * in3;
        let c_scalar = (a_scalar * b_scalar - tau_alpha * tau_beta - vk_x_scalar * tau_gamma)
            * tau_delta.inverse().unwrap();

        let proof = Groth16ProofHex {
            a: g1_to_hex((g1 * a_scalar).into_affine()),
            b: g2_to_hex((g2 * b_scalar).into_affine()),
            c: g1_to_hex((g1 * c_scalar).into_affine()),
        };

        (
            vk,
            proof,
            [
                fr_to_hex(in0),
                fr_to_hex(in1),
                fr_to_hex(in2),
                fr_to_hex(in3),
            ],
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_wavs(
        signing_key: &SigningKey,
        chain_id: &str,
        contract_addr: &str,
        digest: &[u8; 32],
        workload_id: &[u8; 32],
        report_data: &[u8; 64],
        enclave_measurement: &str,
        collateral_fetched_at: u64,
        tcb_status: &str,
    ) -> WavsSignatureMsg {
        let hash = compute_wavs_signing_hash(
            chain_id,
            contract_addr,
            digest,
            workload_id,
            report_data,
            enclave_measurement,
            collateral_fetched_at,
            tcb_status,
        );
        let sig: Signature = signing_key.sign_prehash(&hash).unwrap();
        let sig = sig.normalize_s();
        let pubkey_hex = hex::encode(signing_key.verifying_key().to_sec1_point(true).as_bytes());
        WavsSignatureMsg {
            signer_pubkey_hex: pubkey_hex,
            signature: Binary::from(sig.to_bytes().to_vec()),
        }
    }

    #[test]
    fn dual_factor_bn254_and_tee_lifecycle_and_negative_cases() {
        let mut app = App::default();
        app.update_block(|b| {
            b.chain_id = "juno-1".to_string();
            b.time = Timestamp::from_seconds(1_797_156_960);
        });

        let code = ContractWrapper::new(execute, instantiate, query);
        let code_id = app.store_code(Box::new(code));

        let gov = app.api().addr_make("governance");
        let relayer = app.api().addr_make("relayer");

        let sk1 = SigningKey::from_bytes((&[0x11u8; 32]).into()).unwrap();
        let sk2 = SigningKey::from_bytes((&[0x22u8; 32]).into()).unwrap();
        let pk1_hex = hex::encode(sk1.verifying_key().to_sec1_point(true).as_bytes());
        let pk2_hex = hex::encode(sk2.verifying_key().to_sec1_point(true).as_bytes());

        let pinned_measurement = "aa".repeat(64);
        let unpinned_measurement = "bb".repeat(64);

        let contract_addr = app
            .instantiate_contract(
                code_id,
                gov.clone(),
                &InstantiateMsg {
                    governance: Some(gov.to_string()),
                    max_bn254_gas_budget: Some(DEFAULT_JUNO_BN254_GAS_BUDGET),
                    tee_policy: TeePolicy {
                        quorum_threshold: 2,
                        max_collateral_age_secs: 3600,
                        pinned_measurements: vec![pinned_measurement.clone()],
                        wavs_signers: vec![pk1_hex.clone(), pk2_hex.clone()],
                        allowed_tcb_statuses: vec!["UpToDate".to_string()],
                    },
                },
                &[],
                "bn254-groth16-verifier",
                None,
            )
            .unwrap();

        let digest = [0x42u8; 32];
        let digest_hex = format!("0x{}", hex::encode(digest));
        let workload_id = [0x77u8; 32];
        let workload_id_hex = format!("0x{}", hex::encode(workload_id));
        let in0 = Fr::from_be_bytes_mod_order(&digest);
        let in1 = Fr::from_be_bytes_mod_order(&workload_id);
        let in2 = Fr::from(0x101u64);
        let in3 = Fr::from(0x202u64);
        let (vk, proof, public_inputs) = deterministic_groth16_fixture(in0, in1, in2, in3);

        // Configura a chave de verificação BN254 sob governança.
        app.execute_contract(
            gov.clone(),
            contract_addr.clone(),
            &ExecuteMsg::SetVerifyingKey { vk: vk.clone() },
            &[],
        )
        .unwrap();

        // Consulta pura de Groth16: aceita prova válida e respeita orçamento de ~187k gas.
        let q: VerifyGroth16Response = app
            .wrap()
            .query_wasm_smart(
                contract_addr.clone(),
                &QueryMsg::VerifyGroth16 {
                    proof: Box::new(proof.clone()),
                    public_inputs: public_inputs.clone(),
                },
            )
            .unwrap();
        assert!(q.valid);
        assert!(q.within_gas_budget);
        assert!(q.estimated_juno_gas <= 187_000);

        // Adulteração de 1 bit na entrada pública deve ser rejeitada.
        let mut tampered_inputs = public_inputs.clone();
        tampered_inputs[1] = fr_to_hex(Fr::from(43u64));
        let q_bad_in: VerifyGroth16Response = app
            .wrap()
            .query_wasm_smart(
                contract_addr.clone(),
                &QueryMsg::VerifyGroth16 {
                    proof: Box::new(proof.clone()),
                    public_inputs: tampered_inputs.clone(),
                },
            )
            .unwrap();
        assert!(!q_bad_in.valid);

        // Adulteração de 1 bit na prova (A.x) deve ser rejeitada.
        let mut tampered_proof = proof.clone();
        let mut a_x_bytes = decode_hex_32(&tampered_proof.a.x).unwrap();
        a_x_bytes[31] ^= 0x01;
        tampered_proof.a.x = format!("0x{}", hex::encode(a_x_bytes));
        let q_bad_proof: VerifyGroth16Response = app
            .wrap()
            .query_wasm_smart(
                contract_addr.clone(),
                &QueryMsg::VerifyGroth16 {
                    proof: Box::new(tampered_proof.clone()),
                    public_inputs: public_inputs.clone(),
                },
            )
            .unwrap();
        assert!(!q_bad_proof.valid);

        // Prepara atestação TEE WAVS/SGX válida vinculada ao digest e ao workload_id.
        let report_data = derive_tee_report_data(&digest, &workload_id);
        let fetched_at = 1_797_156_900u64;

        let make_att = |meas: &str, ts: u64, tcb: &str, rd: [u8; 64]| TeeAttestationMsg {
            digest: digest_hex.clone(),
            workload_id: workload_id_hex.clone(),
            report_data: Binary::from(rd.to_vec()),
            enclave_measurement: meas.to_string(),
            collateral_fetched_at: ts,
            tcb_status: tcb.to_string(),
            signatures: vec![
                sign_wavs(
                    &sk1,
                    "juno-1",
                    contract_addr.as_str(),
                    &digest,
                    &workload_id,
                    &rd,
                    meas,
                    ts,
                    tcb,
                ),
                sign_wavs(
                    &sk2,
                    "juno-1",
                    contract_addr.as_str(),
                    &digest,
                    &workload_id,
                    &rd,
                    meas,
                    ts,
                    tcb,
                ),
            ],
        };

        // Caso negativo 1: BN254 sem atestação TEE deve falhar fechado.
        let err_no_tee = app
            .execute_contract(
                relayer.clone(),
                contract_addr.clone(),
                &ExecuteMsg::VerifyDualFactor {
                    scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
                    digest: digest_hex.clone(),
                    workload_id: workload_id_hex.clone(),
                    proof: proof.clone(),
                    public_inputs: public_inputs.clone(),
                    tee_attestation: None,
                },
                &[],
            )
            .unwrap_err();
        assert!(err_no_tee
            .root_cause()
            .to_string()
            .contains("REJECTED_MISSING_TEE_ATTESTATION"));

        // Caso negativo 2: colateral TEE expirado (> 3600s).
        let err_stale = app
            .execute_contract(
                relayer.clone(),
                contract_addr.clone(),
                &ExecuteMsg::VerifyDualFactor {
                    scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
                    digest: digest_hex.clone(),
                    workload_id: workload_id_hex.clone(),
                    proof: proof.clone(),
                    public_inputs: public_inputs.clone(),
                    tee_attestation: Some(make_att(
                        &pinned_measurement,
                        1_797_156_960 - 7200,
                        "UpToDate",
                        report_data,
                    )),
                },
                &[],
            )
            .unwrap_err();
        assert!(err_stale
            .root_cause()
            .to_string()
            .contains("colateral TEE expirado"));

        // Caso negativo 3: medição de enclave não fixada.
        let err_unpinned = app
            .execute_contract(
                relayer.clone(),
                contract_addr.clone(),
                &ExecuteMsg::VerifyDualFactor {
                    scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
                    digest: digest_hex.clone(),
                    workload_id: workload_id_hex.clone(),
                    proof: proof.clone(),
                    public_inputs: public_inputs.clone(),
                    tee_attestation: Some(make_att(
                        &unpinned_measurement,
                        fetched_at,
                        "UpToDate",
                        report_data,
                    )),
                },
                &[],
            )
            .unwrap_err();
        assert!(err_unpinned
            .root_cause()
            .to_string()
            .contains("medição de enclave não fixada"));

        // Caso negativo 4: prova BN254 forjada mesmo com TEE válido.
        let err_forged_zk = app
            .execute_contract(
                relayer.clone(),
                contract_addr.clone(),
                &ExecuteMsg::VerifyDualFactor {
                    scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
                    digest: digest_hex.clone(),
                    workload_id: workload_id_hex.clone(),
                    proof: tampered_proof,
                    public_inputs: public_inputs.clone(),
                    tee_attestation: Some(make_att(
                        &pinned_measurement,
                        fetched_at,
                        "UpToDate",
                        report_data,
                    )),
                },
                &[],
            )
            .unwrap_err();
        assert!(err_forged_zk
            .root_cause()
            .to_string()
            .contains("REJECTED_INVALID_ZK_PROOF"));

        // Caso negativo 4b: prova BN254 matematicamente válida mas com public_inputs[0] não vinculado ao digest (mod Fr).
        let (_, unbound_proof, unbound_inputs) =
            deterministic_groth16_fixture(Fr::from(0x1234_5678_9abc_def0u64), in1, in2, in3);
        let err_unbound_digest = app
            .execute_contract(
                relayer.clone(),
                contract_addr.clone(),
                &ExecuteMsg::VerifyDualFactor {
                    scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
                    digest: digest_hex.clone(),
                    workload_id: workload_id_hex.clone(),
                    proof: unbound_proof,
                    public_inputs: unbound_inputs,
                    tee_attestation: Some(make_att(
                        &pinned_measurement,
                        fetched_at,
                        "UpToDate",
                        report_data,
                    )),
                },
                &[],
            )
            .unwrap_err();
        assert!(err_unbound_digest
            .root_cause()
            .to_string()
            .contains("REJECTED_INVALID_ZK_PROOF"));

        // Caso negativo 5: assinatura secp256k1 high-s maleável deve ser rejeitada antes de secp256k1_verify.
        let mut high_s_att = make_att(&pinned_measurement, fetched_at, "UpToDate", report_data);
        let orig_sig = high_s_att.signatures[0].signature.as_slice();
        assert!(is_low_s(orig_sig));
        let mut malleable_sig = orig_sig.to_vec();
        // Calcula s_high = SECP256K1_N - s (em big-endian 32 bytes).
        let mut borrow: u16 = 0;
        for i in (0..32).rev() {
            let n_byte = SECP256K1_N[i] as i16;
            let s_byte = malleable_sig[32 + i] as i16 + borrow as i16;
            if n_byte >= s_byte {
                malleable_sig[32 + i] = (n_byte - s_byte) as u8;
                borrow = 0;
            } else {
                malleable_sig[32 + i] = (256 + n_byte - s_byte) as u8;
                borrow = 1;
            }
        }
        assert!(!is_low_s(&malleable_sig));
        high_s_att.signatures[0].signature = Binary::from(malleable_sig);
        let err_high_s = app
            .execute_contract(
                relayer.clone(),
                contract_addr.clone(),
                &ExecuteMsg::VerifyDualFactor {
                    scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
                    digest: digest_hex.clone(),
                    workload_id: workload_id_hex.clone(),
                    proof: proof.clone(),
                    public_inputs: public_inputs.clone(),
                    tee_attestation: Some(high_s_att),
                },
                &[],
            )
            .unwrap_err();
        assert!(err_high_s
            .root_cause()
            .to_string()
            .contains("REJECTED_HIGH_S_SIGNATURE"));

        // Caso positivo: BN254 + TEE válidos simultaneamente são aprovados.
        app.execute_contract(
            relayer.clone(),
            contract_addr.clone(),
            &ExecuteMsg::VerifyDualFactor {
                scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
                digest: digest_hex.clone(),
                workload_id: workload_id_hex.clone(),
                proof: proof.clone(),
                public_inputs: public_inputs.clone(),
                tee_attestation: Some(make_att(
                    &pinned_measurement,
                    fetched_at,
                    "UpToDate",
                    report_data,
                )),
            },
            &[],
        )
        .unwrap();

        let verified: VerifiedDigestResponse = app
            .wrap()
            .query_wasm_smart(
                contract_addr.clone(),
                &QueryMsg::VerifiedDigest {
                    digest: digest_hex.clone(),
                },
            )
            .unwrap();
        assert!(verified.verified);
        assert_eq!(
            verified.scheme_id.as_deref(),
            Some(PROOF_SCHEME_BN254_GROTH16_TEE_V1)
        );
        assert_eq!(
            verified.workload_id.as_deref(),
            Some(hex::encode(workload_id).as_str())
        );

        // Depreciação de esquema sob governança bloqueia chamadas futuras com REJECTED_DEPRECATED_PROOF_SCHEME.
        app.execute_contract(
            gov.clone(),
            contract_addr.clone(),
            &ExecuteMsg::DeprecateProofScheme {
                scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
            },
            &[],
        )
        .unwrap();

        let err_deprecated = app
            .execute_contract(
                relayer.clone(),
                contract_addr.clone(),
                &ExecuteMsg::VerifyDualFactor {
                    scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
                    digest: digest_hex.clone(),
                    workload_id: workload_id_hex.clone(),
                    proof: proof.clone(),
                    public_inputs: public_inputs.clone(),
                    tee_attestation: Some(make_att(
                        &pinned_measurement,
                        fetched_at,
                        "UpToDate",
                        report_data,
                    )),
                },
                &[],
            )
            .unwrap_err();
        assert!(err_deprecated
            .root_cause()
            .to_string()
            .contains("REJECTED_DEPRECATED_PROOF_SCHEME"));

        // Registra novo esquema sucessor para rotação limpa.
        app.execute_contract(
            gov,
            contract_addr.clone(),
            &ExecuteMsg::RegisterProofScheme {
                scheme_id: "PROOF_SCHEME_BLS12_381_TEE_V2".to_string(),
                requires_dual_factor: true,
            },
            &[],
        )
        .unwrap();

        let scheme_info: ProofSchemeResponse = app
            .wrap()
            .query_wasm_smart(
                contract_addr.clone(),
                &QueryMsg::ProofScheme {
                    scheme_id: "PROOF_SCHEME_BLS12_381_TEE_V2".to_string(),
                },
            )
            .unwrap();
        assert_eq!(scheme_info.status, Some(ProofSchemeStatus::Active));

        // Mesmo estando ACTIVE em PROOF_SCHEMES, esquema não-BN254 é rejeitado por VerifyDualFactor.
        let err_unsupported_scheme = app
            .execute_contract(
                relayer,
                contract_addr.clone(),
                &ExecuteMsg::VerifyDualFactor {
                    scheme_id: "PROOF_SCHEME_BLS12_381_TEE_V2".to_string(),
                    digest: digest_hex.clone(),
                    workload_id: workload_id_hex.clone(),
                    proof,
                    public_inputs,
                    tee_attestation: Some(make_att(
                        &pinned_measurement,
                        fetched_at,
                        "UpToDate",
                        report_data,
                    )),
                },
                &[],
            )
            .unwrap_err();
        assert!(err_unsupported_scheme
            .root_cause()
            .to_string()
            .contains("REJECTED_UNSUPPORTED_PROOF_SCHEME"));

        // Caso negativo 5 (spy Api): assinatura high-s maleável deve ser rejeitada
        // estritamente ANTES de `secp256k1_verify` ser invocado (0 chamadas ao hostcall).
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let spy_api = SpySecp256k1Api {
            inner: cosmwasm_std::testing::MockApi::default(),
            secp256k1_verify_calls: calls.clone(),
        };
        let storage = cosmwasm_std::testing::MockStorage::default();
        let querier = cosmwasm_std::testing::MockQuerier::default();
        let spy_deps = Deps {
            storage: &storage,
            api: &spy_api,
            querier: cosmwasm_std::QuerierWrapper::new(&querier),
        };
        let mut spy_env = mock_env();
        spy_env.block.chain_id = "juno-1".to_string();
        spy_env.block.time = Timestamp::from_seconds(1_797_156_960);

        let spy_policy = TeePolicy {
            quorum_threshold: 1,
            max_collateral_age_secs: 3600,
            pinned_measurements: vec![pinned_measurement.clone()],
            wavs_signers: vec![pk1_hex],
            allowed_tcb_statuses: vec!["UpToDate".to_string()],
        };
        let mut high_s_sig = sign_wavs(
            &sk1,
            "juno-1",
            spy_env.contract.address.as_str(),
            &digest,
            &workload_id,
            &report_data,
            &pinned_measurement,
            fetched_at,
            "UpToDate",
        );
        // Converte s -> n - s (forma high-s maleável matematicamente válida para secp256k1).
        let mut sig_bytes = high_s_sig.signature.to_vec();
        let secp256k1_n: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c,
            0xd0, 0x36, 0x41, 0x41,
        ];
        let mut borrow = 0u16;
        for i in (0..32).rev() {
            let n_b = secp256k1_n[i] as i16;
            let s_b = sig_bytes[32 + i] as i16 + borrow as i16;
            if n_b >= s_b {
                sig_bytes[32 + i] = (n_b - s_b) as u8;
                borrow = 0;
            } else {
                sig_bytes[32 + i] = (n_b + 256 - s_b) as u8;
                borrow = 1;
            }
        }
        assert!(!is_low_s(&sig_bytes), "fixture deve estar em forma high-s");
        high_s_sig.signature = Binary::from(sig_bytes);

        let high_s_att = TeeAttestationMsg {
            digest: digest_hex,
            workload_id: workload_id_hex,
            report_data: Binary::from(report_data.to_vec()),
            enclave_measurement: pinned_measurement,
            collateral_fetched_at: fetched_at,
            tcb_status: "UpToDate".to_string(),
            signatures: vec![high_s_sig],
        };
        let err_high_s = verify_tee_attestation(
            spy_deps,
            &spy_env,
            &spy_policy,
            &digest,
            &workload_id,
            &high_s_att,
        )
        .unwrap_err();
        assert!(
            err_high_s.to_string().contains("REJECTED_HIGH_S_SIGNATURE"),
            "erro inesperado para assinatura high-s: {err_high_s}"
        );
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "secp256k1_verify não pode ser invocado para assinatura high-s"
        );
    }

    struct SpySecp256k1Api {
        inner: cosmwasm_std::testing::MockApi,
        secp256k1_verify_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl cosmwasm_std::Api for SpySecp256k1Api {
        fn addr_validate(&self, input: &str) -> StdResult<cosmwasm_std::Addr> {
            self.inner.addr_validate(input)
        }

        fn addr_canonicalize(&self, input: &str) -> StdResult<cosmwasm_std::CanonicalAddr> {
            self.inner.addr_canonicalize(input)
        }

        fn addr_humanize(
            &self,
            canonical: &cosmwasm_std::CanonicalAddr,
        ) -> StdResult<cosmwasm_std::Addr> {
            self.inner.addr_humanize(canonical)
        }

        fn secp256k1_verify(
            &self,
            message_hash: &[u8],
            signature: &[u8],
            public_key: &[u8],
        ) -> Result<bool, cosmwasm_std::VerificationError> {
            self.secp256k1_verify_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner
                .secp256k1_verify(message_hash, signature, public_key)
        }

        fn secp256k1_recover_pubkey(
            &self,
            message_hash: &[u8],
            signature: &[u8],
            recovery_param: u8,
        ) -> Result<Vec<u8>, cosmwasm_std::RecoverPubkeyError> {
            self.inner
                .secp256k1_recover_pubkey(message_hash, signature, recovery_param)
        }

        fn secp256r1_verify(
            &self,
            message_hash: &[u8],
            signature: &[u8],
            public_key: &[u8],
        ) -> Result<bool, cosmwasm_std::VerificationError> {
            self.inner
                .secp256r1_verify(message_hash, signature, public_key)
        }

        fn secp256r1_recover_pubkey(
            &self,
            message_hash: &[u8],
            signature: &[u8],
            recovery_param: u8,
        ) -> Result<Vec<u8>, cosmwasm_std::RecoverPubkeyError> {
            self.inner
                .secp256r1_recover_pubkey(message_hash, signature, recovery_param)
        }

        fn bls12_381_aggregate_g1(
            &self,
            g1s: &[u8],
        ) -> Result<[u8; 48], cosmwasm_std::VerificationError> {
            self.inner.bls12_381_aggregate_g1(g1s)
        }

        fn bls12_381_aggregate_g2(
            &self,
            g2s: &[u8],
        ) -> Result<[u8; 96], cosmwasm_std::VerificationError> {
            self.inner.bls12_381_aggregate_g2(g2s)
        }

        fn bls12_381_pairing_equality(
            &self,
            ps: &[u8],
            qs: &[u8],
            r: &[u8],
            s: &[u8],
        ) -> Result<bool, cosmwasm_std::VerificationError> {
            self.inner.bls12_381_pairing_equality(ps, qs, r, s)
        }

        fn bls12_381_hash_to_g1(
            &self,
            hash_function: cosmwasm_std::HashFunction,
            msg: &[u8],
            dst: &[u8],
        ) -> Result<[u8; 48], cosmwasm_std::VerificationError> {
            self.inner.bls12_381_hash_to_g1(hash_function, msg, dst)
        }

        fn bls12_381_hash_to_g2(
            &self,
            hash_function: cosmwasm_std::HashFunction,
            msg: &[u8],
            dst: &[u8],
        ) -> Result<[u8; 96], cosmwasm_std::VerificationError> {
            self.inner.bls12_381_hash_to_g2(hash_function, msg, dst)
        }

        fn ed25519_verify(
            &self,
            message: &[u8],
            signature: &[u8],
            public_key: &[u8],
        ) -> Result<bool, cosmwasm_std::VerificationError> {
            self.inner.ed25519_verify(message, signature, public_key)
        }

        fn ed25519_batch_verify(
            &self,
            messages: &[&[u8]],
            signatures: &[&[u8]],
            public_keys: &[&[u8]],
        ) -> Result<bool, cosmwasm_std::VerificationError> {
            self.inner
                .ed25519_batch_verify(messages, signatures, public_keys)
        }

        fn debug(&self, message: &str) {
            self.inner.debug(message)
        }
    }

    #[test]
    fn seam_spy_api_tracks_secp256k1_verify_on_valid_tee_attestation() {
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let spy_api = SpySecp256k1Api {
            inner: cosmwasm_std::testing::MockApi::default(),
            secp256k1_verify_calls: calls.clone(),
        };
        let storage = cosmwasm_std::testing::MockStorage::default();
        let querier = cosmwasm_std::testing::MockQuerier::default();
        let deps = Deps {
            storage: &storage,
            api: &spy_api,
            querier: cosmwasm_std::QuerierWrapper::new(&querier),
        };
        let mut env = mock_env();
        env.block.chain_id = "juno-1".to_string();
        env.block.time = Timestamp::from_seconds(1_797_156_960);

        let sk1 = SigningKey::from_bytes((&[0x11u8; 32]).into()).unwrap();
        let pk1_hex = hex::encode(sk1.verifying_key().to_sec1_point(true).as_bytes());
        let pinned_measurement = "aa".repeat(64);
        let policy = TeePolicy {
            quorum_threshold: 1,
            max_collateral_age_secs: 3600,
            pinned_measurements: vec![pinned_measurement.clone()],
            wavs_signers: vec![pk1_hex],
            allowed_tcb_statuses: vec!["UpToDate".to_string()],
        };
        let digest = [0x42u8; 32];
        let workload_id = [0x77u8; 32];
        let report_data = derive_tee_report_data(&digest, &workload_id);
        let fetched_at = 1_797_156_900u64;
        let att = TeeAttestationMsg {
            digest: format!("0x{}", hex::encode(digest)),
            workload_id: format!("0x{}", hex::encode(workload_id)),
            report_data: Binary::from(report_data.to_vec()),
            enclave_measurement: pinned_measurement.clone(),
            collateral_fetched_at: fetched_at,
            tcb_status: "UpToDate".to_string(),
            signatures: vec![sign_wavs(
                &sk1,
                "juno-1",
                env.contract.address.as_str(),
                &digest,
                &workload_id,
                &report_data,
                &pinned_measurement,
                fetched_at,
                "UpToDate",
            )],
        };

        verify_tee_attestation(deps, &env, &policy, &digest, &workload_id, &att).unwrap();
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn verify_proof_envelope_seam_accepts_valid_and_rejects_tampered_or_unconfigured() {
        let mut app = App::default();
        let code = ContractWrapper::new(execute, instantiate, query);
        let code_id = app.store_code(Box::new(code));
        let gov = app.api().addr_make("governance");

        let sk1 = SigningKey::from_bytes((&[0x11u8; 32]).into()).unwrap();
        let pk1_hex = hex::encode(sk1.verifying_key().to_sec1_point(true).as_bytes());
        let contract_addr = app
            .instantiate_contract(
                code_id,
                gov.clone(),
                &InstantiateMsg {
                    governance: Some(gov.to_string()),
                    max_bn254_gas_budget: Some(DEFAULT_JUNO_BN254_GAS_BUDGET),
                    tee_policy: TeePolicy {
                        quorum_threshold: 1,
                        max_collateral_age_secs: 3600,
                        pinned_measurements: vec!["aa".repeat(64)],
                        wavs_signers: vec![pk1_hex],
                        allowed_tcb_statuses: vec!["UpToDate".to_string()],
                    },
                },
                &[],
                "bn254-groth16-verifier-seam",
                None,
            )
            .unwrap();

        let (vk, proof, public_inputs) = deterministic_groth16_fixture(
            Fr::from(100u64),
            Fr::from(200u64),
            Fr::from(300u64),
            Fr::from(400u64),
        );
        let proof_envelope = to_json_binary(&proof).unwrap();

        // Sem VK configurada, falha fechado.
        let unconfigured: VerifyProofEnvelopeResponse = app
            .wrap()
            .query_wasm_smart(
                contract_addr.clone(),
                &QueryMsg::VerifyProofEnvelope {
                    proof_scheme_id: PROOF_SCHEME_BN254_GROTH16_CANONICAL.to_string(),
                    proof_envelope: proof_envelope.clone(),
                    public_inputs_hex: public_inputs.to_vec(),
                },
            )
            .unwrap();
        assert!(!unconfigured.valid);
        assert_eq!(
            unconfigured.reason_code,
            "REJECTED_VERIFYING_KEY_NOT_CONFIGURED"
        );

        // Configura a VK real sob governança.
        app.execute_contract(
            gov.clone(),
            contract_addr.clone(),
            &ExecuteMsg::SetVerifyingKey { vk },
            &[],
        )
        .unwrap();

        // Prova válida é aprovada pela interface padrão VerifyProofEnvelope.
        let ok: VerifyProofEnvelopeResponse = app
            .wrap()
            .query_wasm_smart(
                contract_addr.clone(),
                &QueryMsg::VerifyProofEnvelope {
                    proof_scheme_id: PROOF_SCHEME_BN254_GROTH16_CANONICAL.to_string(),
                    proof_envelope: proof_envelope.clone(),
                    public_inputs_hex: public_inputs.to_vec(),
                },
            )
            .unwrap();
        assert!(ok.valid);
        assert_eq!(ok.reason_code, "APPROVED");

        // Esquema diferente de BN254 é rejeitado fail-closed.
        let wrong_scheme: VerifyProofEnvelopeResponse = app
            .wrap()
            .query_wasm_smart(
                contract_addr.clone(),
                &QueryMsg::VerifyProofEnvelope {
                    proof_scheme_id: "PROOF_SCHEME_PQ_STARK_HASH".to_string(),
                    proof_envelope: proof_envelope.clone(),
                    public_inputs_hex: public_inputs.to_vec(),
                },
            )
            .unwrap();
        assert!(!wrong_scheme.valid);
        assert_eq!(
            wrong_scheme.reason_code,
            "REJECTED_UNSUPPORTED_PROOF_SCHEME"
        );

        // Entradas públicas adulteradas são rejeitadas.
        let bad_inputs: VerifyProofEnvelopeResponse = app
            .wrap()
            .query_wasm_smart(
                contract_addr.clone(),
                &QueryMsg::VerifyProofEnvelope {
                    proof_scheme_id: PROOF_SCHEME_BN254_GROTH16_CANONICAL.to_string(),
                    proof_envelope: proof_envelope.clone(),
                    public_inputs_hex: vec![
                        public_inputs[0].clone(),
                        fr_to_hex(Fr::from(201u64)),
                        public_inputs[2].clone(),
                        public_inputs[3].clone(),
                    ],
                },
            )
            .unwrap();
        assert!(!bad_inputs.valid);
        assert_eq!(bad_inputs.reason_code, "REJECTED_INVALID_PROOF");

        // Depreciação de PROOF_SCHEME_BN254_GROTH16 bloqueia VerifyProofEnvelope fail-closed.
        app.execute_contract(
            gov.clone(),
            contract_addr.clone(),
            &ExecuteMsg::DeprecateProofScheme {
                scheme_id: PROOF_SCHEME_BN254_GROTH16_CANONICAL.to_string(),
            },
            &[],
        )
        .unwrap();
        let deprecated_envelope: VerifyProofEnvelopeResponse = app
            .wrap()
            .query_wasm_smart(
                contract_addr.clone(),
                &QueryMsg::VerifyProofEnvelope {
                    proof_scheme_id: PROOF_SCHEME_BN254_GROTH16_CANONICAL.to_string(),
                    proof_envelope: proof_envelope.clone(),
                    public_inputs_hex: public_inputs.to_vec(),
                },
            )
            .unwrap();
        assert!(!deprecated_envelope.valid);
        assert_eq!(
            deprecated_envelope.reason_code,
            "REJECTED_DEPRECATED_PROOF_SCHEME"
        );

        // Revogação de PROOF_SCHEME_BN254_GROTH16_TEE_V1 também bloqueia VerifyProofEnvelope.
        app.execute_contract(
            gov,
            contract_addr.clone(),
            &ExecuteMsg::RevokeProofScheme {
                scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
            },
            &[],
        )
        .unwrap();
        let revoked_envelope: VerifyProofEnvelopeResponse = app
            .wrap()
            .query_wasm_smart(
                contract_addr,
                &QueryMsg::VerifyProofEnvelope {
                    proof_scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
                    proof_envelope,
                    public_inputs_hex: public_inputs.to_vec(),
                },
            )
            .unwrap();
        assert!(!revoked_envelope.valid);
        assert_eq!(
            revoked_envelope.reason_code,
            "REJECTED_DEPRECATED_PROOF_SCHEME"
        );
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

    /// Spy `Api` que conta invocações a `secp256k1_verify` para provar que `is_low_s`
    /// bloqueia assinaturas high-`s` e malformadas estritamente antes da verificação criptográfica.
    struct CountingSecp256k1Api {
        inner: cosmwasm_std::testing::MockApi,
        verify_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl cosmwasm_std::Api for CountingSecp256k1Api {
        fn addr_validate(&self, input: &str) -> StdResult<cosmwasm_std::Addr> {
            self.inner.addr_validate(input)
        }
        fn addr_canonicalize(&self, input: &str) -> StdResult<cosmwasm_std::CanonicalAddr> {
            self.inner.addr_canonicalize(input)
        }
        fn addr_humanize(
            &self,
            canonical: &cosmwasm_std::CanonicalAddr,
        ) -> StdResult<cosmwasm_std::Addr> {
            self.inner.addr_humanize(canonical)
        }
        fn secp256k1_verify(
            &self,
            message_hash: &[u8],
            signature: &[u8],
            public_key: &[u8],
        ) -> Result<bool, cosmwasm_std::VerificationError> {
            self.verify_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner
                .secp256k1_verify(message_hash, signature, public_key)
        }
        fn secp256k1_recover_pubkey(
            &self,
            message_hash: &[u8],
            signature: &[u8],
            recovery_param: u8,
        ) -> Result<Vec<u8>, cosmwasm_std::RecoverPubkeyError> {
            self.inner
                .secp256k1_recover_pubkey(message_hash, signature, recovery_param)
        }
        fn secp256r1_verify(
            &self,
            message_hash: &[u8],
            signature: &[u8],
            public_key: &[u8],
        ) -> Result<bool, cosmwasm_std::VerificationError> {
            self.inner
                .secp256r1_verify(message_hash, signature, public_key)
        }
        fn secp256r1_recover_pubkey(
            &self,
            message_hash: &[u8],
            signature: &[u8],
            recovery_param: u8,
        ) -> Result<Vec<u8>, cosmwasm_std::RecoverPubkeyError> {
            self.inner
                .secp256r1_recover_pubkey(message_hash, signature, recovery_param)
        }
        fn bls12_381_aggregate_g1(
            &self,
            g1s: &[u8],
        ) -> Result<[u8; 48], cosmwasm_std::VerificationError> {
            self.inner.bls12_381_aggregate_g1(g1s)
        }
        fn bls12_381_aggregate_g2(
            &self,
            g2s: &[u8],
        ) -> Result<[u8; 96], cosmwasm_std::VerificationError> {
            self.inner.bls12_381_aggregate_g2(g2s)
        }
        fn bls12_381_pairing_equality(
            &self,
            ps: &[u8],
            qs: &[u8],
            r: &[u8],
            s: &[u8],
        ) -> Result<bool, cosmwasm_std::VerificationError> {
            self.inner.bls12_381_pairing_equality(ps, qs, r, s)
        }
        fn bls12_381_hash_to_g1(
            &self,
            hash_function: cosmwasm_std::HashFunction,
            msg: &[u8],
            dst: &[u8],
        ) -> Result<[u8; 48], cosmwasm_std::VerificationError> {
            self.inner.bls12_381_hash_to_g1(hash_function, msg, dst)
        }
        fn bls12_381_hash_to_g2(
            &self,
            hash_function: cosmwasm_std::HashFunction,
            msg: &[u8],
            dst: &[u8],
        ) -> Result<[u8; 96], cosmwasm_std::VerificationError> {
            self.inner.bls12_381_hash_to_g2(hash_function, msg, dst)
        }
        fn ed25519_verify(
            &self,
            message: &[u8],
            signature: &[u8],
            public_key: &[u8],
        ) -> Result<bool, cosmwasm_std::VerificationError> {
            self.inner.ed25519_verify(message, signature, public_key)
        }
        fn ed25519_batch_verify(
            &self,
            messages: &[&[u8]],
            signatures: &[&[u8]],
            public_keys: &[&[u8]],
        ) -> Result<bool, cosmwasm_std::VerificationError> {
            self.inner
                .ed25519_batch_verify(messages, signatures, public_keys)
        }
        fn debug(&self, message: &str) {
            self.inner.debug(message)
        }
    }

    #[test]
    fn high_s_tee_signature_is_rejected_strictly_before_secp256k1_verify() {
        use cosmwasm_std::testing::{message_info, MockApi, MockQuerier};
        use cosmwasm_std::{MemoryStorage, OwnedDeps};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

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

        let gov = deps.api.inner.addr_make("governance");
        let relayer = deps.api.inner.addr_make("relayer");
        let mut env = mock_env();
        env.block.chain_id = "juno-1".to_string();
        env.block.time = Timestamp::from_seconds(1_797_156_960);

        let sk1 = SigningKey::from_bytes((&[0x11u8; 32]).into()).unwrap();
        let pk1_hex = hex::encode(sk1.verifying_key().to_sec1_point(true).as_bytes());
        let pinned_measurement = "aa".repeat(64);

        let policy = TeePolicy {
            quorum_threshold: 1,
            max_collateral_age_secs: 3600,
            pinned_measurements: vec![pinned_measurement.clone()],
            wavs_signers: vec![pk1_hex.clone()],
            allowed_tcb_statuses: vec!["UpToDate".to_string()],
        };

        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&gov, &[]),
            InstantiateMsg {
                governance: Some(gov.to_string()),
                max_bn254_gas_budget: Some(DEFAULT_JUNO_BN254_GAS_BUDGET),
                tee_policy: policy.clone(),
            },
        )
        .unwrap();

        let digest = [0x42u8; 32];
        let digest_hex = format!("0x{}", hex::encode(digest));
        let workload_id = [0x77u8; 32];
        let workload_id_hex = format!("0x{}", hex::encode(workload_id));
        let in0 = Fr::from_be_bytes_mod_order(&digest);
        let in1 = Fr::from_be_bytes_mod_order(&workload_id);
        let in2 = Fr::from(0x303u64);
        let in3 = Fr::from(0x404u64);
        let (vk, proof, public_inputs) = deterministic_groth16_fixture(in0, in1, in2, in3);
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&gov, &[]),
            ExecuteMsg::SetVerifyingKey { vk },
        )
        .unwrap();

        let report_data = derive_tee_report_data(&digest, &workload_id);
        let fetched_at = 1_797_156_900u64;

        let valid_sig_entry = sign_wavs(
            &sk1,
            "juno-1",
            env.contract.address.as_str(),
            &digest,
            &workload_id,
            &report_data,
            &pinned_measurement,
            fetched_at,
            "UpToDate",
        );
        let high_s_sig = to_high_s_signature(&valid_sig_entry.signature);
        assert!(is_low_s(valid_sig_entry.signature.as_slice()));
        assert!(!is_low_s(high_s_sig.as_slice()));

        let make_att_with_sig = |sig: Binary| TeeAttestationMsg {
            digest: digest_hex.clone(),
            workload_id: workload_id_hex.clone(),
            report_data: Binary::from(report_data.to_vec()),
            enclave_measurement: pinned_measurement.clone(),
            collateral_fetched_at: fetched_at,
            tcb_status: "UpToDate".to_string(),
            signatures: vec![WavsSignatureMsg {
                signer_pubkey_hex: pk1_hex.clone(),
                signature: sig,
            }],
        };

        // 1. Assinatura high-s é rejeitada com REJECTED_HIGH_S_SIGNATURE antes de secp256k1_verify.
        let err_high_s = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::VerifyDualFactor {
                scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
                digest: digest_hex.clone(),
                workload_id: workload_id_hex.clone(),
                proof: proof.clone(),
                public_inputs: public_inputs.clone(),
                tee_attestation: Some(make_att_with_sig(high_s_sig)),
            },
        )
        .unwrap_err();
        assert!(
            err_high_s.to_string().contains("REJECTED_HIGH_S_SIGNATURE"),
            "erro esperado REJECTED_HIGH_S_SIGNATURE, obtido: {err_high_s}"
        );
        assert_eq!(
            verify_calls.load(Ordering::SeqCst),
            0,
            "deps.api.secp256k1_verify NÃO pode ser chamado para assinatura high-s"
        );

        // 2. Assinatura com r == 0 é rejeitada antes de secp256k1_verify.
        let mut zero_r = valid_sig_entry.signature.to_vec();
        zero_r[..32].fill(0);
        let err_zero_r = verify_tee_attestation(
            deps.as_ref(),
            &env,
            &policy,
            &digest,
            &workload_id,
            &make_att_with_sig(Binary::from(zero_r)),
        )
        .unwrap_err();
        assert!(matches!(
            err_zero_r,
            ContractError::InvalidTeeAttestation { .. }
        ));
        assert_eq!(verify_calls.load(Ordering::SeqCst), 0);

        // 3. Assinatura com r >= N é rejeitada antes de secp256k1_verify.
        let mut r_ge_n = valid_sig_entry.signature.to_vec();
        r_ge_n[..32].copy_from_slice(&SECP256K1_N);
        let err_r_ge_n = verify_tee_attestation(
            deps.as_ref(),
            &env,
            &policy,
            &digest,
            &workload_id,
            &make_att_with_sig(Binary::from(r_ge_n)),
        )
        .unwrap_err();
        assert!(matches!(
            err_r_ge_n,
            ContractError::InvalidTeeAttestation { .. }
        ));
        assert_eq!(verify_calls.load(Ordering::SeqCst), 0);

        // 4. Assinatura com s == 0 é rejeitada antes de secp256k1_verify.
        let mut zero_s = valid_sig_entry.signature.to_vec();
        zero_s[32..].fill(0);
        let err_zero_s = verify_tee_attestation(
            deps.as_ref(),
            &env,
            &policy,
            &digest,
            &workload_id,
            &make_att_with_sig(Binary::from(zero_s)),
        )
        .unwrap_err();
        assert!(matches!(
            err_zero_s,
            ContractError::InvalidTeeAttestation { .. }
        ));
        assert_eq!(verify_calls.load(Ordering::SeqCst), 0);

        // 5. Assinatura com tamanho diferente de 64 bytes é rejeitada antes de secp256k1_verify.
        let err_len = verify_tee_attestation(
            deps.as_ref(),
            &env,
            &policy,
            &digest,
            &workload_id,
            &make_att_with_sig(Binary::from(vec![0x11u8; 63])),
        )
        .unwrap_err();
        assert!(matches!(
            err_len,
            ContractError::InvalidTeeAttestation { .. }
        ));
        assert_eq!(verify_calls.load(Ordering::SeqCst), 0);

        // 6. Assinatura canônica low-s válida chama secp256k1_verify exatamente 1 vez e é aprovada.
        let valid_att = make_att_with_sig(valid_sig_entry.signature);
        execute(
            deps.as_mut(),
            env,
            message_info(&relayer, &[]),
            ExecuteMsg::VerifyDualFactor {
                scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
                digest: digest_hex,
                workload_id: workload_id_hex,
                proof,
                public_inputs,
                tee_attestation: Some(valid_att),
            },
        )
        .unwrap();
        assert_eq!(verify_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_rejects_proof_when_replicator_matches_model_publisher() {
        let mut app = App::default();
        app.update_block(|b| {
            b.chain_id = "juno-1".to_string();
            b.time = Timestamp::from_seconds(1_797_156_960);
        });

        let code = ContractWrapper::new(execute, instantiate, query);
        let code_id = app.store_code(Box::new(code));

        let gov = app.api().addr_make("governance");
        let relayer = app.api().addr_make("relayer");

        let sk1 = SigningKey::from_bytes((&[0x11u8; 32]).into()).unwrap();
        let sk2 = SigningKey::from_bytes((&[0x22u8; 32]).into()).unwrap();
        let pk1_hex = hex::encode(sk1.verifying_key().to_sec1_point(true).as_bytes());
        let pk2_hex = hex::encode(sk2.verifying_key().to_sec1_point(true).as_bytes());
        let pinned_measurement = "aa".repeat(64);
        let fetched_at = 1_797_156_900u64;

        let contract_addr = app
            .instantiate_contract(
                code_id,
                gov.clone(),
                &InstantiateMsg {
                    governance: Some(gov.to_string()),
                    max_bn254_gas_budget: Some(DEFAULT_JUNO_BN254_GAS_BUDGET),
                    tee_policy: TeePolicy {
                        quorum_threshold: 2,
                        max_collateral_age_secs: 3600,
                        pinned_measurements: vec![pinned_measurement.clone()],
                        wavs_signers: vec![pk1_hex, pk2_hex],
                        allowed_tcb_statuses: vec!["UpToDate".to_string()],
                    },
                },
                &[],
                "bn254-forbid-self-replication",
                None,
            )
            .unwrap();

        let digest = [0x42u8; 32];
        let digest_hex = format!("0x{}", hex::encode(digest));
        let workload_id = [0x77u8; 32];
        let workload_id_hex = format!("0x{}", hex::encode(workload_id));
        let in0 = Fr::from_be_bytes_mod_order(&digest);
        let in1 = Fr::from_be_bytes_mod_order(&workload_id);
        let publisher_fr = Fr::from(0xabcd_ef01_2345_6789u64);
        let distinct_replicator_fr = Fr::from(0x9876_5432_10fe_dcbau64);

        // Prova matematicamente válida onde replicator_id_hash == publisher_id_hash (auto-atestação).
        let (vk, self_rep_proof, self_rep_inputs) =
            deterministic_groth16_fixture(in0, in1, publisher_fr, publisher_fr);

        app.execute_contract(
            gov,
            contract_addr.clone(),
            &ExecuteMsg::SetVerifyingKey { vk },
            &[],
        )
        .unwrap();

        let report_data = derive_tee_report_data(&digest, &workload_id);
        let valid_tee = TeeAttestationMsg {
            digest: digest_hex.clone(),
            workload_id: workload_id_hex.clone(),
            report_data: Binary::from(report_data.to_vec()),
            enclave_measurement: pinned_measurement.clone(),
            collateral_fetched_at: fetched_at,
            tcb_status: "UpToDate".to_string(),
            signatures: vec![
                sign_wavs(
                    &sk1,
                    "juno-1",
                    contract_addr.as_str(),
                    &digest,
                    &workload_id,
                    &report_data,
                    &pinned_measurement,
                    fetched_at,
                    "UpToDate",
                ),
                sign_wavs(
                    &sk2,
                    "juno-1",
                    contract_addr.as_str(),
                    &digest,
                    &workload_id,
                    &report_data,
                    &pinned_measurement,
                    fetched_at,
                    "UpToDate",
                ),
            ],
        };

        // 1. VerifyDualFactor rejeita fail-closed quando replicator_id_hash == publisher_id_hash.
        let err_self_rep = app
            .execute_contract(
                relayer.clone(),
                contract_addr.clone(),
                &ExecuteMsg::VerifyDualFactor {
                    scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
                    digest: digest_hex.clone(),
                    workload_id: workload_id_hex.clone(),
                    proof: self_rep_proof.clone(),
                    public_inputs: self_rep_inputs.clone(),
                    tee_attestation: Some(valid_tee.clone()),
                },
                &[],
            )
            .unwrap_err();
        assert!(
            err_self_rep
                .root_cause()
                .to_string()
                .contains(CODE_REJECTED_SELF_REPLICATION),
            "esperado {CODE_REJECTED_SELF_REPLICATION}, obtido: {err_self_rep:#}"
        );

        // 2. Variante de formatação hex (sem prefixo 0x / sem zeros à esquerda / maiúsculas)
        //    para o mesmo escalar Fr também é bloqueada com REJECTED_SELF_REPLICATION.
        let mut alt_format_inputs = self_rep_inputs.clone();
        alt_format_inputs[3] = "ABCDEF0123456789".to_string();
        let err_alt_format = app
            .execute_contract(
                relayer.clone(),
                contract_addr.clone(),
                &ExecuteMsg::VerifyDualFactor {
                    scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
                    digest: digest_hex.clone(),
                    workload_id: workload_id_hex.clone(),
                    proof: self_rep_proof.clone(),
                    public_inputs: alt_format_inputs,
                    tee_attestation: Some(valid_tee.clone()),
                },
                &[],
            )
            .unwrap_err();
        assert!(
            err_alt_format
                .root_cause()
                .to_string()
                .contains(CODE_REJECTED_SELF_REPLICATION),
            "esperado {CODE_REJECTED_SELF_REPLICATION}, obtido: {err_alt_format:#}"
        );

        // 3. Query VerifyGroth16 rejeita auto-atestação.
        let q_groth16: VerifyGroth16Response = app
            .wrap()
            .query_wasm_smart(
                contract_addr.clone(),
                &QueryMsg::VerifyGroth16 {
                    proof: Box::new(self_rep_proof.clone()),
                    public_inputs: self_rep_inputs.clone(),
                },
            )
            .unwrap();
        assert!(!q_groth16.valid);

        // 4. Query VerifyProofEnvelope rejeita auto-atestação com REJECTED_SELF_REPLICATION
        //    e rejeita layout legado de 2 sinais públicos sem replicator_id_hash.
        let q_envelope: VerifyProofEnvelopeResponse = app
            .wrap()
            .query_wasm_smart(
                contract_addr.clone(),
                &QueryMsg::VerifyProofEnvelope {
                    proof_scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
                    proof_envelope: to_json_binary(&self_rep_proof).unwrap(),
                    public_inputs_hex: self_rep_inputs.to_vec(),
                },
            )
            .unwrap();
        assert!(!q_envelope.valid);
        assert_eq!(q_envelope.reason_code, CODE_REJECTED_SELF_REPLICATION);

        let q_legacy_two_inputs: VerifyProofEnvelopeResponse = app
            .wrap()
            .query_wasm_smart(
                contract_addr.clone(),
                &QueryMsg::VerifyProofEnvelope {
                    proof_scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
                    proof_envelope: to_json_binary(&self_rep_proof).unwrap(),
                    public_inputs_hex: vec![self_rep_inputs[0].clone(), self_rep_inputs[1].clone()],
                },
            )
            .unwrap();
        assert!(!q_legacy_two_inputs.valid);
        assert_eq!(q_legacy_two_inputs.reason_code, "REJECTED_INVALID_PROOF");

        // 5. publisher_id_hash ou replicator_id_hash nulo (0) é rejeitado fail-closed.
        let (_, zero_pub_proof, zero_pub_inputs) =
            deterministic_groth16_fixture(in0, in1, Fr::from(0u64), distinct_replicator_fr);
        let err_zero_pub = app
            .execute_contract(
                relayer.clone(),
                contract_addr.clone(),
                &ExecuteMsg::VerifyDualFactor {
                    scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
                    digest: digest_hex.clone(),
                    workload_id: workload_id_hex.clone(),
                    proof: zero_pub_proof,
                    public_inputs: zero_pub_inputs,
                    tee_attestation: Some(valid_tee.clone()),
                },
                &[],
            )
            .unwrap_err();
        assert!(err_zero_pub
            .root_cause()
            .to_string()
            .contains("REJECTED_INVALID_ZK_PROOF"));

        let (_, zero_rep_proof, zero_rep_inputs) =
            deterministic_groth16_fixture(in0, in1, publisher_fr, Fr::from(0u64));
        let err_zero_rep = app
            .execute_contract(
                relayer.clone(),
                contract_addr.clone(),
                &ExecuteMsg::VerifyDualFactor {
                    scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
                    digest: digest_hex.clone(),
                    workload_id: workload_id_hex.clone(),
                    proof: zero_rep_proof,
                    public_inputs: zero_rep_inputs,
                    tee_attestation: Some(valid_tee.clone()),
                },
                &[],
            )
            .unwrap_err();
        assert!(err_zero_rep
            .root_cause()
            .to_string()
            .contains("REJECTED_INVALID_ZK_PROOF"));

        // 6. Controle positivo: replicator_id_hash != publisher_id_hash (ambos não-nulos) é aprovado.
        let (_, distinct_proof, distinct_inputs) =
            deterministic_groth16_fixture(in0, in1, publisher_fr, distinct_replicator_fr);
        app.execute_contract(
            relayer,
            contract_addr.clone(),
            &ExecuteMsg::VerifyDualFactor {
                scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
                digest: digest_hex.clone(),
                workload_id: workload_id_hex,
                proof: distinct_proof,
                public_inputs: distinct_inputs,
                tee_attestation: Some(valid_tee),
            },
            &[],
        )
        .unwrap();

        let verified: VerifiedDigestResponse = app
            .wrap()
            .query_wasm_smart(
                contract_addr,
                &QueryMsg::VerifiedDigest { digest: digest_hex },
            )
            .unwrap();
        assert!(verified.verified);
        assert_eq!(
            verified.publisher_id_hash.as_deref(),
            Some(fr_to_canonical_hex_no_prefix(publisher_fr).as_str())
        );
        assert_eq!(
            verified.replicator_id_hash.as_deref(),
            Some(fr_to_canonical_hex_no_prefix(distinct_replicator_fr).as_str())
        );
    }
}
