#[cfg(not(feature = "library"))]
use cosmwasm_std::entry_point;
use cosmwasm_std::{to_json_binary, Binary, Deps, DepsMut, Env, MessageInfo, Response, StdResult};
use cw2::set_contract_version;
use sha2::{Digest, Sha256};

use crate::error::ContractError;
use crate::msg::{
    EvaluateSchemeResponse, EvmProofPolicySnapshot, ExecuteMsg, InstantiateMsg, QueryMsg,
};
use crate::state::{
    Config, ProofSchemePolicy, ProofSchemeStatus, VerifierBackend, CONFIG, MODEL_SCHEMES,
    SCHEME_BN254_GROTH16, SCHEME_POLICIES, SCHEME_VERIFIERS,
};
use crate::verifiers::{
    decode_hex32, validate_verifying_key, verify_proof_via_contract, verify_tee_co_attestation,
};

const CONTRACT_NAME: &str = "crates.io:proof-scheme-router";
const CONTRACT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Separador de domínio canônico para snapshots de política de esquemas do hub EVM.
pub const POLICY_SNAPSHOT_DOMAIN_PREFIX: &str = "ARKHE-EVM-HUB-PROOF-POLICY-SNAPSHOT-V2";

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

fn backend_tag(backend: &VerifierBackend) -> u8 {
    match backend {
        VerifierBackend::Bn254Groth16 => 1,
        VerifierBackend::Bls12381Groth16 => 2,
        VerifierBackend::PqHashStark => 3,
    }
}

fn status_tag(status: &ProofSchemeStatus) -> u8 {
    match status {
        ProofSchemeStatus::Active => 1,
        ProofSchemeStatus::Deprecated => 2,
        ProofSchemeStatus::Revoked => 3,
    }
}

/// Calcula o digest canônico separado por domínio de um `EvmProofPolicySnapshot`.
pub fn compute_policy_snapshot_digest(snapshot: &EvmProofPolicySnapshot) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(POLICY_SNAPSHOT_DOMAIN_PREFIX.as_bytes());
    hasher.update(b"|");
    hasher.update(snapshot.evm_hub_chain_id.to_be_bytes());
    hasher.update(b"|");
    hasher.update(snapshot.evm_hub_contract.to_ascii_lowercase().as_bytes());
    hasher.update(b"|");
    hasher.update(snapshot.target_chain_id.as_bytes());
    hasher.update(b"|");
    hasher.update(snapshot.snapshot_nonce.to_be_bytes());
    hasher.update(b"|");
    hasher.update(snapshot.issued_at.to_be_bytes());
    hasher.update(b"|");
    hasher.update(snapshot.expires_at.to_be_bytes());
    hasher.update(b"|policies:");
    hasher.update((snapshot.scheme_policies.len() as u64).to_be_bytes());
    for p in &snapshot.scheme_policies {
        hasher.update(b"|");
        hasher.update(p.scheme_id.as_bytes());
        hasher.update([backend_tag(&p.backend), status_tag(&p.status)]);
        hasher.update(p.sunset_timestamp.to_be_bytes());
        hasher.update([u8::from(p.requires_tee_co_attestation)]);
        hasher.update(p.pinned_image_id_hex.as_bytes());
        match &p.verifying_key {
            None => {
                hasher.update(b"|vk:none");
            }
            Some(vk) => {
                hasher.update(b"|vk:some");
                hasher.update((vk.alpha_g1.len() as u64).to_be_bytes());
                hasher.update(vk.alpha_g1.as_slice());
                hasher.update((vk.beta_g2.len() as u64).to_be_bytes());
                hasher.update(vk.beta_g2.as_slice());
                hasher.update((vk.gamma_g2.len() as u64).to_be_bytes());
                hasher.update(vk.gamma_g2.as_slice());
                hasher.update((vk.delta_g2.len() as u64).to_be_bytes());
                hasher.update(vk.delta_g2.as_slice());
                hasher.update((vk.ic.len() as u64).to_be_bytes());
                for pt in &vk.ic {
                    hasher.update((pt.len() as u64).to_be_bytes());
                    hasher.update(pt.as_slice());
                }
            }
        }
        if let Some(sp) = &p.stark_params {
            hasher.update(b"|stark:");
            hasher.update([sp.min_fri_layers, sp.min_fri_queries, sp.min_log_blowup]);
        }
    }
    hasher.update(b"|bindings:");
    hasher.update((snapshot.model_bindings.len() as u64).to_be_bytes());
    for b in &snapshot.model_bindings {
        hasher.update(b"|");
        hasher.update(b.model_id.as_bytes());
        hasher.update(b"->");
        hasher.update(b.scheme_id.as_bytes());
    }
    hasher.finalize().into()
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn instantiate(
    deps: DepsMut,
    _env: Env,
    info: MessageInfo,
    msg: InstantiateMsg,
) -> Result<Response, ContractError> {
    if msg.evm_hub_chain_id == 0 {
        return Err(ContractError::InvalidEvmHub {
            reason: "evm_hub_chain_id deve ser maior que zero".to_string(),
        });
    }
    if msg.hub_signer_pubkey.len() != 32 {
        return Err(ContractError::InvalidSignerPubkey {});
    }
    let normalized_hub = normalize_evm_address(&msg.evm_hub_contract)?;
    let governance = match msg.governance {
        Some(addr) => deps.api.addr_validate(&addr)?,
        None => info.sender,
    };

    set_contract_version(deps.storage, CONTRACT_NAME, CONTRACT_VERSION)?;
    let config = Config {
        governance: governance.clone(),
        evm_hub_chain_id: msg.evm_hub_chain_id,
        evm_hub_contract: normalized_hub.clone(),
        hub_signer_pubkey: msg.hub_signer_pubkey,
        last_snapshot_nonce: 0,
        max_tee_age_secs: if msg.max_tee_age_secs == 0 {
            3600
        } else {
            msg.max_tee_age_secs
        },
        pinned_tee_measurements_hex: msg.pinned_tee_measurements_hex,
        authorized_tee_pubkeys_hex: msg.authorized_tee_pubkeys_hex,
    };
    CONFIG.save(deps.storage, &config)?;
    Ok(Response::new()
        .add_attribute("action", "instantiate_mirror_router")
        .add_attribute("governance", governance)
        .add_attribute("evm_hub_chain_id", msg.evm_hub_chain_id.to_string())
        .add_attribute("evm_hub_contract", normalized_hub))
}

fn evaluate_policy(policy: &ProofSchemePolicy, now_secs: u64) -> EvaluateSchemeResponse {
    match policy.status {
        ProofSchemeStatus::Deprecated | ProofSchemeStatus::Revoked => EvaluateSchemeResponse {
            active: false,
            reason_code: "REJECTED_DEPRECATED_PROOF_SCHEME".into(),
            requires_tee_co_attestation: policy.requires_tee_co_attestation,
        },
        ProofSchemeStatus::Active => {
            if policy.sunset_timestamp != 0 && now_secs >= policy.sunset_timestamp {
                EvaluateSchemeResponse {
                    active: false,
                    reason_code: "REJECTED_DEPRECATED_PROOF_SCHEME".into(),
                    requires_tee_co_attestation: policy.requires_tee_co_attestation,
                }
            } else {
                EvaluateSchemeResponse {
                    active: true,
                    reason_code: "APPROVED".into(),
                    requires_tee_co_attestation: policy.requires_tee_co_attestation,
                }
            }
        }
    }
}

fn ensure_governance(deps: Deps, info: &MessageInfo) -> Result<Config, ContractError> {
    let config = CONFIG.load(deps.storage)?;
    if info.sender != config.governance {
        return Err(ContractError::Unauthorized {});
    }
    Ok(config)
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn execute(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    msg: ExecuteMsg,
) -> Result<Response, ContractError> {
    match msg {
        ExecuteMsg::SetGovernance { new_governance } => {
            let mut config = ensure_governance(deps.as_ref(), &info)?;
            let validated = deps.api.addr_validate(&new_governance)?;
            let previous = config.governance.clone();
            config.governance = validated.clone();
            CONFIG.save(deps.storage, &config)?;
            Ok(Response::new()
                .add_attribute("action", "set_governance")
                .add_attribute("previous_governance", previous)
                .add_attribute("new_governance", validated))
        }
        ExecuteMsg::RegisterSchemeVerifier {
            scheme_id,
            verifier,
        } => {
            ensure_governance(deps.as_ref(), &info)?;
            if scheme_id.trim().is_empty() {
                return Err(ContractError::UnsupportedProofScheme { scheme_id });
            }
            let validated_verifier = deps.api.addr_validate(&verifier)?;
            SCHEME_VERIFIERS.save(deps.storage, &scheme_id, &validated_verifier)?;
            Ok(Response::new()
                .add_attribute("action", "register_scheme_verifier")
                .add_attribute("scheme_id", scheme_id)
                .add_attribute("verifier", validated_verifier))
        }
        ExecuteMsg::RemoveSchemeVerifier { scheme_id } => {
            ensure_governance(deps.as_ref(), &info)?;
            if scheme_id.trim().is_empty() {
                return Err(ContractError::UnsupportedProofScheme { scheme_id });
            }
            let previous = SCHEME_VERIFIERS
                .may_load(deps.storage, &scheme_id)?
                .map(|a| a.into_string())
                .unwrap_or_default();
            SCHEME_VERIFIERS.remove(deps.storage, &scheme_id);
            Ok(Response::new()
                .add_attribute("action", "remove_scheme_verifier")
                .add_attribute("scheme_id", scheme_id)
                .add_attribute("previous_verifier", previous))
        }
        ExecuteMsg::SyncProofPolicySnapshot {
            snapshot,
            signature,
        } => {
            let mut config = CONFIG.load(deps.storage)?;

            // 1. Validação estrita de domínio do hub EVM e da cadeia de destino.
            if snapshot.evm_hub_chain_id != config.evm_hub_chain_id {
                return Err(ContractError::OutOfDomainSnapshot {
                    reason: format!(
                        "evm_hub_chain_id divergente: esperado {}, recebido {}",
                        config.evm_hub_chain_id, snapshot.evm_hub_chain_id
                    ),
                });
            }
            let snap_hub = normalize_evm_address(&snapshot.evm_hub_contract).map_err(|_| {
                ContractError::OutOfDomainSnapshot {
                    reason: "evm_hub_contract malformado".to_string(),
                }
            })?;
            if snap_hub != config.evm_hub_contract {
                return Err(ContractError::OutOfDomainSnapshot {
                    reason: format!(
                        "evm_hub_contract divergente: esperado {}, recebido {}",
                        config.evm_hub_contract, snap_hub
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
            if snapshot.snapshot_nonce <= config.last_snapshot_nonce {
                return Err(ContractError::StaleSnapshotNonce {
                    last: config.last_snapshot_nonce,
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

            // 3. Verificação criptográfica Ed25519 do snapshot.
            if signature.len() != 64 {
                return Err(ContractError::InvalidSignature {});
            }
            let digest = compute_policy_snapshot_digest(&snapshot);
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

            // 4. Aplicação atômica das políticas e vínculos espelhados.
            for policy in &snapshot.scheme_policies {
                if policy.scheme_id == SCHEME_BN254_GROTH16 && !policy.requires_tee_co_attestation {
                    return Err(ContractError::Bn254RequiresTeeCoAttestation {});
                }
                match policy.backend {
                    VerifierBackend::Bn254Groth16 | VerifierBackend::Bls12381Groth16 => {
                        if let Some(vk) = &policy.verifying_key {
                            validate_verifying_key(&policy.backend, vk)?;
                        } else if policy.status == ProofSchemeStatus::Active {
                            return Err(ContractError::InvalidVerifyingKey {
                                reason: format!(
                                    "esquema Groth16 ativo ({}) exige chave de verificação configurada por governança",
                                    policy.scheme_id
                                ),
                            });
                        }
                    }
                    VerifierBackend::PqHashStark => {
                        if policy.verifying_key.is_some() {
                            return Err(ContractError::InvalidVerifyingKey {
                                reason: "esquema PQ STARK não aceita chave de verificação Groth16"
                                    .to_string(),
                            });
                        }
                        if policy.status == ProofSchemeStatus::Active {
                            if policy.pinned_image_id_hex.trim().is_empty() {
                                return Err(ContractError::InvalidSchemePolicy {
                                    reason:
                                        "esquema PQ STARK ativo exige pinned_image_id_hex não vazio"
                                            .to_string(),
                                });
                            }
                            decode_hex32(&policy.pinned_image_id_hex).map_err(|reason| {
                                ContractError::InvalidSchemePolicy {
                                    reason: format!(
                                        "pinned_image_id_hex PQ STARK inválido: {reason}"
                                    ),
                                }
                            })?;
                        }
                    }
                }
                SCHEME_POLICIES.save(deps.storage, &policy.scheme_id, policy)?;
            }

            for binding in &snapshot.model_bindings {
                let policy = SCHEME_POLICIES
                    .may_load(deps.storage, &binding.scheme_id)?
                    .ok_or_else(|| ContractError::UnsupportedProofScheme {
                        scheme_id: binding.scheme_id.clone(),
                    })?;
                let eval = evaluate_policy(&policy, now);
                if !eval.active {
                    return Err(ContractError::DeprecatedProofScheme {
                        scheme_id: binding.scheme_id.clone(),
                    });
                }
                MODEL_SCHEMES.save(deps.storage, &binding.model_id, &binding.scheme_id)?;
            }

            config.last_snapshot_nonce = snapshot.snapshot_nonce;
            CONFIG.save(deps.storage, &config)?;

            Ok(Response::new()
                .add_attribute("action", "sync_proof_policy_snapshot")
                .add_attribute("snapshot_nonce", snapshot.snapshot_nonce.to_string())
                .add_attribute("policies_count", snapshot.scheme_policies.len().to_string())
                .add_attribute("bindings_count", snapshot.model_bindings.len().to_string()))
        }
        ExecuteMsg::VerifyCoAttestedAction {
            model_id,
            proof_scheme_id,
            action_digest_hex,
            proof_envelope,
            public_inputs_hex,
            tee_attestation,
        } => {
            let config = CONFIG.load(deps.storage)?;
            let bound = MODEL_SCHEMES
                .may_load(deps.storage, &model_id)?
                .ok_or_else(|| ContractError::UnknownModel {
                    model_id: model_id.clone(),
                })?;
            if bound != proof_scheme_id {
                return Err(ContractError::UnsupportedProofScheme {
                    scheme_id: proof_scheme_id,
                });
            }
            let policy = SCHEME_POLICIES
                .may_load(deps.storage, &proof_scheme_id)?
                .ok_or_else(|| ContractError::UnsupportedProofScheme {
                    scheme_id: proof_scheme_id.clone(),
                })?;

            let eval = evaluate_policy(&policy, env.block.time.seconds());
            if !eval.active {
                return Err(ContractError::DeprecatedProofScheme {
                    scheme_id: proof_scheme_id,
                });
            }

            let tee = tee_attestation.ok_or(ContractError::MissingTeeAttestation {})?;

            verify_proof_by_backend(
                &policy.backend,
                proof_envelope.as_slice(),
                &public_inputs_hex,
            )?;

            let action_digest = decode_hex32(&action_digest_hex)
                .map_err(|reason| ContractError::InvalidProof { reason })?;
            let proof_digest_hash = blake3::hash(proof_envelope.as_slice());
            let mut proof_digest = [0u8; 32];
            proof_digest.copy_from_slice(proof_digest_hash.as_bytes());

            verify_tee_co_attestation(
                deps.api,
                &config,
                &env.block.chain_id,
                env.contract.address.as_str(),
                env.block.time.seconds(),
                &proof_scheme_id,
                &action_digest,
                &proof_digest,
                &tee,
            )?;

            Ok(Response::new()
                .add_attribute("action", "verify_co_attested_action")
                .add_attribute("model_id", model_id)
                .add_attribute("proof_scheme_id", proof_scheme_id)
                .add_attribute("decision", "APPROVED"))
        }
    }
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn query(deps: Deps, env: Env, msg: QueryMsg) -> StdResult<Binary> {
    match msg {
        QueryMsg::GetConfig {} => to_json_binary(&CONFIG.load(deps.storage)?),
        QueryMsg::GetSchemePolicy { scheme_id } => {
            to_json_binary(&SCHEME_POLICIES.may_load(deps.storage, &scheme_id)?)
        }
        QueryMsg::EvaluateScheme { scheme_id } => {
            let resp = match SCHEME_POLICIES.may_load(deps.storage, &scheme_id)? {
                None => EvaluateSchemeResponse {
                    active: false,
                    reason_code: "REJECTED_UNSUPPORTED_PROOF_SCHEME".into(),
                    requires_tee_co_attestation: true,
                },
                Some(policy) => evaluate_policy(&policy, env.block.time.seconds()),
            };
            to_json_binary(&resp)
        }
        QueryMsg::GetModelScheme { model_id } => {
            to_json_binary(&MODEL_SCHEMES.may_load(deps.storage, &model_id)?)
        }
        QueryMsg::ResolveSchemeVerifier { scheme_id } => {
            let addr = SCHEME_VERIFIERS
                .may_load(deps.storage, &scheme_id)?
                .map(|a| a.into_string());
            to_json_binary(&addr)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msg::{ModelSchemeBinding, TeeAttestationEnvelope};
    use crate::state::{SCHEME_BLS12_381_GROTH16, SCHEME_PQ_STARK_HASH};
    use crate::verifiers::{
        compute_tee_signing_hash, derive_co_attestation_report_data, SECP256K1_N,
    };
    use ark_bls12_381::{Fr as BlsFr, G1Affine as BlsG1, G2Affine as BlsG2};
    use ark_ec::{AffineRepr, CurveGroup};
    use ark_ff::PrimeField;
    use ark_serialize::CanonicalSerialize;
    use cosmwasm_std::testing::{message_info, mock_dependencies, mock_env};
    use cosmwasm_std::{from_json, Addr, Timestamp};
    use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
    use k256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};

    const EVM_HUB_CHAIN_ID: u64 = 42161;
    const EVM_HUB_CONTRACT: &str = "0x1111111111111111111111111111111111111111";
    const MEASUREMENT_HEX: &str =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const PQ_IMAGE_HEX: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn to_high_s(low_s_sig: &[u8]) -> Vec<u8> {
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
        out
    }

    fn hub_key() -> EdSigningKey {
        EdSigningKey::from_bytes(&[0x55u8; 32])
    }

    fn tee_key() -> SigningKey {
        SigningKey::from_bytes(&[0x42u8; 32].into()).unwrap()
    }

    fn tee_pubkey_hex(sk: &SigningKey) -> String {
        let vk = sk.verifying_key();
        let bytes = vk.to_encoded_point(true);
        to_hex(bytes.as_bytes())
    }

    fn sign_policy_snapshot(key: &EdSigningKey, snapshot: &EvmProofPolicySnapshot) -> Binary {
        let digest = compute_policy_snapshot_digest(snapshot);
        Binary::from(key.sign(&digest).to_bytes().to_vec())
    }

    fn make_pq_proof(public_inputs: &[[u8; 32]]) -> Binary {
        let image_id = decode_hex32(PQ_IMAGE_HEX).unwrap();
        Binary::from(prove_pq_stark_fri(image_id, public_inputs, 3, 2, 4))
    }

    fn ser_pt<T: CanonicalSerialize>(pt: &T) -> Binary {
        let mut buf = Vec::new();
        pt.serialize_compressed(&mut buf).unwrap();
        Binary::from(buf)
    }

    fn make_bls12_381_vk_and_proof(
        x0_u64: u64,
        x1_u64: u64,
    ) -> (Groth16VerifyingKey, Binary, Vec<String>) {
        let g1 = BlsG1::generator().into_group();
        let g2 = BlsG2::generator().into_group();
        let alpha = (g1 * BlsFr::from(17u64)).into_affine();
        let beta = (g2 * BlsFr::from(19u64)).into_affine();
        let gamma = (g2 * BlsFr::from(23u64)).into_affine();
        let delta = (g2 * BlsFr::from(29u64)).into_affine();
        let ic0 = (g1 * BlsFr::from(31u64)).into_affine();
        let ic1 = (g1 * BlsFr::from(37u64)).into_affine();
        let ic2 = (g1 * BlsFr::from(41u64)).into_affine();

        let vk = Groth16VerifyingKey {
            alpha_g1: ser_pt(&alpha),
            beta_g2: ser_pt(&beta),
            gamma_g2: ser_pt(&gamma),
            delta_g2: ser_pt(&delta),
            ic: vec![ser_pt(&ic0), ser_pt(&ic1), ser_pt(&ic2)],
        };

        let x0 = BlsFr::from(x0_u64);
        let x1 = BlsFr::from(x1_u64);
        let b_scalar = BlsFr::from(53u64);
        let c_scalar = BlsFr::from(71u64);
        let rhs_scalar = BlsFr::from(17u64) * BlsFr::from(19u64)
            + (BlsFr::from(31u64) + BlsFr::from(37u64) * x0 + BlsFr::from(41u64) * x1)
                * BlsFr::from(23u64)
            + c_scalar * BlsFr::from(29u64);
        let a_scalar = rhs_scalar * b_scalar.inverse().unwrap();
        let a = (g1 * a_scalar).into_affine();
        let b = (g2 * b_scalar).into_affine();
        let c = (g1 * c_scalar).into_affine();

        let mut proof_env = Vec::with_capacity(192);
        a.serialize_compressed(&mut proof_env).unwrap();
        b.serialize_compressed(&mut proof_env).unwrap();
        c.serialize_compressed(&mut proof_env).unwrap();

        let mut x0_be = [0u8; 32];
        x0_be[24..].copy_from_slice(&x0_u64.to_be_bytes());
        let mut x1_be = [0u8; 32];
        x1_be[24..].copy_from_slice(&x1_u64.to_be_bytes());
        let inputs_hex = vec![
            x0_be.iter().map(|b| format!("{b:02x}")).collect(),
            x1_be.iter().map(|b| format!("{b:02x}")).collect(),
        ];

        (vk, Binary::from(proof_env), inputs_hex)
    }

    fn make_high_s_signature(low_s_sig: &[u8]) -> Binary {
        assert!(is_low_s(low_s_sig));
        let mut malleable = low_s_sig.to_vec();
        let mut borrow: u16 = 0;
        for i in (0..32).rev() {
            let n_byte = SECP256K1_N[i] as i16;
            let s_byte = malleable[32 + i] as i16 + borrow as i16;
            if n_byte >= s_byte {
                malleable[32 + i] = (n_byte - s_byte) as u8;
                borrow = 0;
            } else {
                malleable[32 + i] = (256 + n_byte - s_byte) as u8;
                borrow = 1;
            }
        }
        assert!(!is_low_s(&malleable));
        Binary::from(malleable)
    }
    fn make_tee_envelope(
        sk: &SigningKey,
        chain_id: &str,
        contract_addr: &str,
        scheme_id: &str,
        action_digest: &[u8; 32],
        proof_bytes: &[u8],
        issued_at: u64,
    ) -> TeeAttestationEnvelope {
        let proof_digest: [u8; 32] = *blake3::hash(proof_bytes).as_bytes();
        let report_data =
            derive_co_attestation_report_data(scheme_id, action_digest, &proof_digest);
        let signing_digest = compute_tee_signing_hash(
            chain_id,
            contract_addr,
            MEASUREMENT_HEX,
            &report_data,
            issued_at,
        );
        let sig: Signature = sk.sign_prehash(&signing_digest).unwrap();
        let normalized = sig.normalize_s().unwrap_or(sig);
        TeeAttestationEnvelope {
            measurement_hex: MEASUREMENT_HEX.to_string(),
            report_data: Binary::from(report_data.to_vec()),
            issued_at,
            attestor_pubkey_hex: tee_pubkey_hex(sk),
            signature: Binary::from(normalized.to_bytes().to_vec()),
        }
    }

    fn make_bn254_test_vk_and_proof(
        x0_bytes: &[u8; 32],
        x1_bytes: &[u8; 32],
    ) -> (crate::state::Groth16VerifyingKey, Binary) {
        use ark_bn254::{Fr as BnFr, G1Affine as BnG1, G2Affine as BnG2};
        use ark_ec::{AffineRepr, CurveGroup};
        use ark_ff::{Field, PrimeField};
        use ark_serialize::CanonicalSerialize;

        let g1 = BnG1::generator().into_group();
        let g2 = BnG2::generator().into_group();

        let alpha = BnFr::from(11u64);
        let beta = BnFr::from(13u64);
        let gamma = BnFr::from(17u64);
        let delta = BnFr::from(19u64);
        let ic0 = BnFr::from(23u64);
        let ic1 = BnFr::from(29u64);
        let ic2 = BnFr::from(31u64);

        let mut alpha_bytes = Vec::new();
        (g1 * alpha)
            .into_affine()
            .serialize_compressed(&mut alpha_bytes)
            .unwrap();
        let mut beta_bytes = Vec::new();
        (g2 * beta)
            .into_affine()
            .serialize_compressed(&mut beta_bytes)
            .unwrap();
        let mut gamma_bytes = Vec::new();
        (g2 * gamma)
            .into_affine()
            .serialize_compressed(&mut gamma_bytes)
            .unwrap();
        let mut delta_bytes = Vec::new();
        (g2 * delta)
            .into_affine()
            .serialize_compressed(&mut delta_bytes)
            .unwrap();

        let mut ic = Vec::with_capacity(3);
        for s in [ic0, ic1, ic2] {
            let mut buf = Vec::new();
            (g1 * s)
                .into_affine()
                .serialize_compressed(&mut buf)
                .unwrap();
            ic.push(Binary::from(buf));
        }

        let vk = crate::state::Groth16VerifyingKey {
            alpha_g1: Binary::from(alpha_bytes),
            beta_g2: Binary::from(beta_bytes),
            gamma_g2: Binary::from(gamma_bytes),
            delta_g2: Binary::from(delta_bytes),
            ic,
        };

        let x0 = BnFr::from_be_bytes_mod_order(x0_bytes);
        let x1 = BnFr::from_be_bytes_mod_order(x1_bytes);
        let vk_x_s = ic0 + ic1 * x0 + ic2 * x1;
        let a_s = alpha + BnFr::from(37u64);
        let b_s = beta + BnFr::from(41u64);
        let c_s = (a_s * b_s - alpha * beta - vk_x_s * gamma) * delta.inverse().unwrap();

        let mut proof = Vec::with_capacity(128);
        (g1 * a_s)
            .into_affine()
            .serialize_compressed(&mut proof)
            .unwrap();
        (g2 * b_s)
            .into_affine()
            .serialize_compressed(&mut proof)
            .unwrap();
        (g1 * c_s)
            .into_affine()
            .serialize_compressed(&mut proof)
            .unwrap();
        (vk, Binary::from(proof))
    }

    fn make_bls12_381_test_vk_and_proof(
        x0_bytes: &[u8; 32],
        x1_bytes: &[u8; 32],
    ) -> (crate::state::Groth16VerifyingKey, Binary) {
        use ark_bls12_381::{Fr as BlsFr, G1Affine as BlsG1, G2Affine as BlsG2};
        use ark_ec::{AffineRepr, CurveGroup};
        use ark_ff::{Field, PrimeField};
        use ark_serialize::CanonicalSerialize;

        let g1 = BlsG1::generator().into_group();
        let g2 = BlsG2::generator().into_group();

        let alpha = BlsFr::from(11u64);
        let beta = BlsFr::from(13u64);
        let gamma = BlsFr::from(17u64);
        let delta = BlsFr::from(19u64);
        let ic0 = BlsFr::from(23u64);
        let ic1 = BlsFr::from(29u64);
        let ic2 = BlsFr::from(31u64);

        let mut alpha_bytes = Vec::new();
        (g1 * alpha)
            .into_affine()
            .serialize_compressed(&mut alpha_bytes)
            .unwrap();
        let mut beta_bytes = Vec::new();
        (g2 * beta)
            .into_affine()
            .serialize_compressed(&mut beta_bytes)
            .unwrap();
        let mut gamma_bytes = Vec::new();
        (g2 * gamma)
            .into_affine()
            .serialize_compressed(&mut gamma_bytes)
            .unwrap();
        let mut delta_bytes = Vec::new();
        (g2 * delta)
            .into_affine()
            .serialize_compressed(&mut delta_bytes)
            .unwrap();

        let mut ic = Vec::with_capacity(3);
        for s in [ic0, ic1, ic2] {
            let mut buf = Vec::new();
            (g1 * s)
                .into_affine()
                .serialize_compressed(&mut buf)
                .unwrap();
            ic.push(Binary::from(buf));
        }

        let vk = crate::state::Groth16VerifyingKey {
            alpha_g1: Binary::from(alpha_bytes),
            beta_g2: Binary::from(beta_bytes),
            gamma_g2: Binary::from(gamma_bytes),
            delta_g2: Binary::from(delta_bytes),
            ic,
        };

        let x0 = BlsFr::from_be_bytes_mod_order(x0_bytes);
        let x1 = BlsFr::from_be_bytes_mod_order(x1_bytes);
        let vk_x_s = ic0 + ic1 * x0 + ic2 * x1;
        let a_s = alpha + BlsFr::from(43u64);
        let b_s = beta + BlsFr::from(47u64);
        let c_s = (a_s * b_s - alpha * beta - vk_x_s * gamma) * delta.inverse().unwrap();

        let mut proof = Vec::with_capacity(192);
        (g1 * a_s)
            .into_affine()
            .serialize_compressed(&mut proof)
            .unwrap();
        (g2 * b_s)
            .into_affine()
            .serialize_compressed(&mut proof)
            .unwrap();
        (g1 * c_s)
            .into_affine()
            .serialize_compressed(&mut proof)
            .unwrap();
        (vk, Binary::from(proof))
    }

    #[test]
    fn verify_proof_by_backend_always_fails_closed_for_all_quarantined_schemes() {
        let x0 = to_hex(&[0x01u8; 32]);
        let x1 = to_hex(&[0x02u8; 32]);
        let inputs = vec![x0, x1];
        let payload = vec![0xabu8; 192];

        assert_eq!(
            verify_proof_by_backend(
                &VerifierBackend::Bn254Groth16,
                &payload[..128],
                &inputs,
                "",
                None,
            ),
            Err(ContractError::UnsupportedProofScheme {
                scheme_id: SCHEME_BN254_GROTH16.into(),
            })
        );
        assert_eq!(
            verify_proof_by_backend(
                &VerifierBackend::Bls12381Groth16,
                &payload,
                &inputs,
                "",
                None,
            ),
            Err(ContractError::UnsupportedProofScheme {
                scheme_id: SCHEME_BLS12_381_GROTH16.into(),
            })
        );
        assert_eq!(
            verify_proof_by_backend(
                &VerifierBackend::PqHashStark,
                &payload[..128],
                &inputs,
                PQ_IMAGE_HEX,
                None,
            ),
            Err(ContractError::UnsupportedProofScheme {
                scheme_id: SCHEME_PQ_STARK_HASH.into(),
            })
        );
    }

    #[test]
    fn signed_evm_policy_snapshot_syncs_and_fail_closes_quarantined_schemes() {
        let mut deps = mock_dependencies();
        let mut env = mock_env();
        env.block.chain_id = "cosmos-mirror-1".to_string();
        env.block.time = Timestamp::from_seconds(1_800_000_000);

        let hkey = hub_key();
        let tkey = tee_key();
        let info = message_info(&Addr::unchecked("relayer"), &[]);

        instantiate(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            InstantiateMsg {
                governance: None,
                evm_hub_chain_id: EVM_HUB_CHAIN_ID,
                evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
                hub_signer_pubkey: Binary::from(hkey.verifying_key().to_bytes().to_vec()),
                max_tee_age_secs: 3600,
                pinned_tee_measurements_hex: vec![MEASUREMENT_HEX.to_string()],
                authorized_tee_pubkeys_hex: vec![tee_pubkey_hex(&tkey)],
            },
        )
        .unwrap();

        let inp0 = [0x12u8; 32];
        let inp1 = [0x34u8; 32];
        let (bn_vk, _) = make_bn254_test_vk_and_proof(&inp0, &inp1);
        let (bls_vk, _) = make_bls12_381_test_vk_and_proof(&inp0, &inp1);

        // Snapshot com todos os três esquemas ativos (simulando reabilitação acidental).
        let active_snap = EvmProofPolicySnapshot {
            evm_hub_chain_id: EVM_HUB_CHAIN_ID,
            evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
            target_chain_id: env.block.chain_id.clone(),
            snapshot_nonce: 1,
            issued_at: env.block.time.seconds(),
            expires_at: env.block.time.seconds() + 3600,
            scheme_policies: vec![
                ProofSchemePolicy {
                    scheme_id: SCHEME_BN254_GROTH16.to_string(),
                    backend: VerifierBackend::Bn254Groth16,
                    status: ProofSchemeStatus::Active,
                    sunset_timestamp: env.block.time.seconds() + 86_400,
                    requires_tee_co_attestation: true,
                    pinned_image_id_hex: String::new(),
                    verifying_key: Some(bn_vk),
                    stark_params: None,
                },
                ProofSchemePolicy {
                    scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                    backend: VerifierBackend::Bls12381Groth16,
                    status: ProofSchemeStatus::Active,
                    sunset_timestamp: 0,
                    requires_tee_co_attestation: true,
                    pinned_image_id_hex: String::new(),
                    verifying_key: Some(bls_vk),
                    stark_params: None,
                },
                ProofSchemePolicy {
                    scheme_id: SCHEME_PQ_STARK_HASH.to_string(),
                    backend: VerifierBackend::PqHashStark,
                    status: ProofSchemeStatus::Active,
                    sunset_timestamp: 0,
                    requires_tee_co_attestation: true,
                    pinned_image_id_hex: PQ_IMAGE_HEX.to_string(),
                    verifying_key: None,
                    stark_params: None,
                },
            ],
            model_bindings: vec![
                ModelSchemeBinding {
                    model_id: "model-bn254".to_string(),
                    scheme_id: SCHEME_BN254_GROTH16.to_string(),
                },
                ModelSchemeBinding {
                    model_id: "model-bls12".to_string(),
                    scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                },
                ModelSchemeBinding {
                    model_id: "model-pq-1".to_string(),
                    scheme_id: SCHEME_PQ_STARK_HASH.to_string(),
                },
            ],
        };

        execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::SyncProofPolicySnapshot {
                signature: sign_policy_snapshot(&hkey, &active_snap),
                snapshot: active_snap,
            },
        )
        .expect("snapshot assinado do hub EVM deve ser sincronizado");

        let action_digest = [0x99u8; 32];
        let dummy_proof = Binary::from(vec![0x42u8; 128]);

        // Verifica ação co-atestada BN254 Groth16 + TEE com VK armazenada por governança.
        let bn_tee = make_tee_envelope(
            &tkey,
            &env.block.chain_id,
            env.contract.address.as_str(),
            SCHEME_BN254_GROTH16,
            &action_digest,
            bn_proof.as_slice(),
            env.block.time.seconds(),
        );
        execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bn254".to_string(),
                proof_scheme_id: SCHEME_BN254_GROTH16.to_string(),
                action_digest_hex: to_hex(&action_digest),
                proof_envelope: dummy_proof.clone(),
                public_inputs_hex: vec![to_hex(&inp0), to_hex(&inp1)],
                tee_attestation: None,
            },
        )
        .unwrap_err();
        assert_eq!(err, ContractError::MissingTeeAttestation {});

        // Mesmo com políticas ACTIVE e TEE válido, todos os 3 backends falham fechados com UnsupportedProofScheme.
        for (model_id, scheme_id) in [
            ("model-bn254", SCHEME_BN254_GROTH16),
            ("model-bls12", SCHEME_BLS12_381_GROTH16),
            ("model-pq-1", SCHEME_PQ_STARK_HASH),
        ] {
            let tee = make_tee_envelope(
                &tkey,
                &env.block.chain_id,
                env.contract.address.as_str(),
                scheme_id,
                &action_digest,
                dummy_proof.as_slice(),
                env.block.time.seconds(),
            );
            let err = execute(
                deps.as_mut(),
                env.clone(),
                info.clone(),
                ExecuteMsg::VerifyCoAttestedAction {
                    model_id: model_id.to_string(),
                    proof_scheme_id: scheme_id.to_string(),
                    action_digest_hex: to_hex(&action_digest),
                    proof_envelope: dummy_proof.clone(),
                    public_inputs_hex: vec![to_hex(&inp0), to_hex(&inp1)],
                    tee_attestation: Some(tee),
                },
            )
            .unwrap_err();
            assert_eq!(
                err,
                ContractError::UnsupportedProofScheme {
                    scheme_id: scheme_id.to_string(),
                }
            );
        }

        // Snapshot de quarentena revoga todos os três esquemas no espelho CosmWasm.
        let revoke_snap = EvmProofPolicySnapshot {
            evm_hub_chain_id: EVM_HUB_CHAIN_ID,
            evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
            target_chain_id: env.block.chain_id.clone(),
            snapshot_nonce: 2,
            issued_at: env.block.time.seconds(),
            expires_at: env.block.time.seconds() + 3600,
            scheme_policies: vec![
                ProofSchemePolicy {
                    scheme_id: SCHEME_BN254_GROTH16.to_string(),
                    backend: VerifierBackend::Bn254Groth16,
                    status: ProofSchemeStatus::Revoked,
                    sunset_timestamp: env.block.time.seconds(),
                    requires_tee_co_attestation: true,
                    pinned_image_id_hex: String::new(),
                    verifying_key: None,
                },
                ProofSchemePolicy {
                    scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                    backend: VerifierBackend::Bls12381Groth16,
                    status: ProofSchemeStatus::Revoked,
                    sunset_timestamp: env.block.time.seconds(),
                    requires_tee_co_attestation: true,
                    pinned_image_id_hex: String::new(),
                    verifying_key: None,
                },
                ProofSchemePolicy {
                    scheme_id: SCHEME_PQ_STARK_HASH.to_string(),
                    backend: VerifierBackend::PqHashStark,
                    status: ProofSchemeStatus::Revoked,
                    sunset_timestamp: env.block.time.seconds(),
                    requires_tee_co_attestation: true,
                    pinned_image_id_hex: PQ_IMAGE_HEX.to_string(),
                    verifying_key: None,
                },
            ],
            model_bindings: vec![],
        };

        // Verifica ação co-atestada BLS12-381 Groth16 + TEE com VK armazenada por governança.
        let bls_tee = make_tee_envelope(
            &tkey,
            &env.block.chain_id,
            env.contract.address.as_str(),
            SCHEME_BLS12_381_GROTH16,
            &action_digest,
            bls_proof.as_slice(),
            env.block.time.seconds(),
        );
        execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bls-1".to_string(),
                proof_scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                action_digest_hex: action_digest_hex.clone(),
                proof_envelope: bls_proof.clone(),
                public_inputs_hex: public_inputs_hex.clone(),
                tee_attestation: Some(bls_tee.clone()),
            },
        )
        .expect("snapshot de revogação deve ser sincronizado");

        // 2. Prova forjada com a antiga chave trapdoor hardcoded (alpha=2, IC=[3,5,7]) é rejeitada.
        let bls_x0 = BlsFr::from_be_bytes_mod_order(&inp0);
        let bls_x1 = BlsFr::from_be_bytes_mod_order(&inp1);
        let bls_g1 = BlsG1::generator().into_group();
        let forged_a = (bls_g1
            * (BlsFr::from(6u64) + BlsFr::from(5u64) * bls_x0 + BlsFr::from(7u64) * bls_x1))
            .into_affine();
        let mut forged_bytes = Vec::with_capacity(192);
        forged_a.serialize_compressed(&mut forged_bytes).unwrap();
        BlsG2::generator()
            .serialize_compressed(&mut forged_bytes)
            .unwrap();
        BlsG1::generator()
            .serialize_compressed(&mut forged_bytes)
            .unwrap();
        let forged_trapdoor = Binary::from(forged_bytes);
        let forged_tee = make_tee_envelope(
            &tkey,
            &env.block.chain_id,
            env.contract.address.as_str(),
            SCHEME_BLS12_381_GROTH16,
            &action_digest,
            forged_trapdoor.as_slice(),
            env.block.time.seconds(),
        );
        let err_trapdoor = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bls-1".to_string(),
                proof_scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                action_digest_hex: action_digest_hex.clone(),
                proof_envelope: forged_trapdoor,
                public_inputs_hex: public_inputs_hex.clone(),
                tee_attestation: Some(forged_tee),
            },
        )
        .unwrap_err();
        assert!(matches!(err_trapdoor, ContractError::InvalidProof { .. }));

        // 3. Adulteração de entrada pública BLS12-381 falha fechado.
        let mut tampered_inputs = public_inputs_hex.clone();
        let mut tampered_inp1 = inp1;
        tampered_inp1[31] ^= 0x01;
        tampered_inputs[1] = to_hex(&tampered_inp1);
        let err_tampered = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bls-1".to_string(),
                proof_scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                action_digest_hex: action_digest_hex.clone(),
                proof_envelope: bls_proof.clone(),
                public_inputs_hex: tampered_inputs,
                tee_attestation: Some(bls_tee.clone()),
            },
        )
        .unwrap_err();
        assert!(matches!(err_tampered, ContractError::InvalidProof { .. }));

        // 4. PQ-STARK falha fechado mesmo com política ativa e pinned_image_id_hex válido.
        let pq_payload = Binary::from(vec![0xaa; 128]);
        let err_pq = verify_proof_by_backend(
            &VerifierBackend::PqHashStark,
            pq_payload.as_slice(),
            &public_inputs_hex,
            PQ_IMAGE_HEX,
            None,
        )
        .unwrap_err();
        assert!(matches!(err_pq, ContractError::InvalidProof { .. }));
    }

    #[test]
    fn rejects_out_of_domain_forged_and_bn254_without_tee_snapshots() {
        let mut deps = mock_dependencies();
        let mut env = mock_env();
        env.block.chain_id = "cosmos-mirror-1".to_string();
        env.block.time = Timestamp::from_seconds(1_800_000_000);

        let hkey = hub_key();
        let rogue_key = EdSigningKey::from_bytes(&[0x99u8; 32]);
        let tkey = tee_key();
        let info = message_info(&Addr::unchecked("relayer"), &[]);

        instantiate(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            InstantiateMsg {
                governance: None,
                evm_hub_chain_id: EVM_HUB_CHAIN_ID,
                evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
                hub_signer_pubkey: Binary::from(hkey.verifying_key().to_bytes().to_vec()),
                max_tee_age_secs: 3600,
                pinned_tee_measurements_hex: vec![MEASUREMENT_HEX.to_string()],
                authorized_tee_pubkeys_hex: vec![tee_pubkey_hex(&tkey)],
            },
        )
        .unwrap();

        let mut inp0 = [0u8; 32];
        inp0[31] = 7;
        let mut inp1 = [0u8; 32];
        inp1[31] = 9;
        let (bls_vk, bls_proof) = make_bls12_381_test_vk_and_proof(&inp0, &inp1);
        let bls_inputs_hex = vec![to_hex(&inp0), to_hex(&inp1)];

        let base = EvmProofPolicySnapshot {
            evm_hub_chain_id: EVM_HUB_CHAIN_ID,
            evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
            target_chain_id: env.block.chain_id.clone(),
            snapshot_nonce: 1,
            issued_at: env.block.time.seconds(),
            expires_at: env.block.time.seconds() + 3600,
            scheme_policies: vec![ProofSchemePolicy {
                scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                backend: VerifierBackend::Bls12381Groth16,
                status: ProofSchemeStatus::Active,
                sunset_timestamp: 0,
                requires_tee_co_attestation: true,
                pinned_image_id_hex: String::new(),
                verifying_key: Some(bls_vk.clone()),
            }],
            model_bindings: vec![ModelSchemeBinding {
                model_id: "model-bls-registered".to_string(),
                scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
            }],
        };

        // 1. Rejeita chainId EVM fora de domínio.
        let mut bad_chain = base.clone();
        bad_chain.evm_hub_chain_id = 137;
        let err = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::SyncProofPolicySnapshot {
                signature: sign_policy_snapshot(&hkey, &bad_chain),
                snapshot: bad_chain,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::OutOfDomainSnapshot { .. }));

        // 2. Rejeita target_chain_id fora de domínio.
        let mut bad_target = base.clone();
        bad_target.target_chain_id = "cadeia-errada-1".to_string();
        let err = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::SyncProofPolicySnapshot {
                signature: sign_policy_snapshot(&hkey, &bad_target),
                snapshot: bad_target,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::OutOfDomainSnapshot { .. }));

        // 3. Rejeita assinatura forjada.
        let err = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::SyncProofPolicySnapshot {
                signature: sign_policy_snapshot(&rogue_key, &base),
                snapshot: base.clone(),
            },
        )
        .unwrap_err();
        assert_eq!(err, ContractError::InvalidSignature {});

        // 4. Rejeita BN254 sem co-atestação TEE mesmo se assinado pelo hub.
        let mut bad_bn = base.clone();
        bad_bn.scheme_policies = vec![ProofSchemePolicy {
            scheme_id: SCHEME_BN254_GROTH16.to_string(),
            backend: VerifierBackend::Bn254Groth16,
            status: ProofSchemeStatus::Active,
            sunset_timestamp: 0,
            requires_tee_co_attestation: false,
            pinned_image_id_hex: String::new(),
            verifying_key: None,
            stark_params: None,
        }];
        let err = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::SyncProofPolicySnapshot {
                signature: sign_policy_snapshot(&hkey, &bad_bn),
                snapshot: bad_bn,
            },
        )
        .unwrap_err();
        assert_eq!(err, ContractError::Bn254RequiresTeeCoAttestation {});

        // 5. Rejeita esquema Groth16 ativo sem chave de verificação fixada.
        let mut no_vk = base.clone();
        no_vk.scheme_policies[0].verifying_key = None;
        let err_no_vk = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::SyncProofPolicySnapshot {
                signature: sign_policy_snapshot(&hkey, &no_vk),
                snapshot: no_vk,
            },
        )
        .unwrap_err();
        assert!(matches!(
            err_no_vk,
            ContractError::InvalidVerifyingKey { .. }
        ));

        // Sincroniza snapshot válido para testar rejeições em VerifyCoAttestedAction.
        execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::SyncProofPolicySnapshot {
                signature: sign_policy_snapshot(&hkey, &base),
                snapshot: base,
            },
        )
        .unwrap();

        let action_digest = [0x88u8; 32];
        let action_digest_hex = to_hex(&action_digest);
        let valid_tee = make_tee_envelope(
            &tkey,
            &env.block.chain_id,
            env.contract.address.as_str(),
            SCHEME_BLS12_381_GROTH16,
            &action_digest,
            bls_proof.as_slice(),
            env.block.time.seconds(),
        );

        // 6. Rejeita model_id não registrado (impede bypass de vínculo de esquema).
        let err_unknown_model = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-nao-registrado".to_string(),
                proof_scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                action_digest_hex: action_digest_hex.clone(),
                proof_envelope: bls_proof.clone(),
                public_inputs_hex: bls_inputs_hex.clone(),
                tee_attestation: Some(valid_tee.clone()),
            },
        )
        .unwrap_err();
        assert_eq!(
            err_unknown_model,
            ContractError::UnknownModel {
                model_id: "model-nao-registrado".to_string(),
            }
        );

        // 7. Rejeita assinatura TEE high-s maleável antes de `secp256k1_verify`.
        let config = CONFIG.load(deps.as_ref().storage).unwrap();
        let proof_digest: [u8; 32] = *blake3::hash(bls_proof.as_slice()).as_bytes();
        let mut high_s_sig = valid_tee.signature.to_vec();
        let mut borrow: u16 = 0;
        for i in (0..32).rev() {
            let n_byte = u16::from(crate::verifiers::SECP256K1_N[i]);
            let s_byte = u16::from(high_s_sig[32 + i]) + borrow;
            if n_byte >= s_byte {
                high_s_sig[32 + i] = (n_byte - s_byte) as u8;
                borrow = 0;
            } else {
                high_s_sig[32 + i] = (n_byte + 256 - s_byte) as u8;
                borrow = 1;
            }
        }
        let mut high_s_tee = valid_tee.clone();
        high_s_tee.signature = Binary::from(high_s_sig);
        let err_high_s = verify_tee_co_attestation(
            deps.as_ref().api,
            &config,
            &env.block.chain_id,
            env.contract.address.as_str(),
            env.block.time.seconds(),
            SCHEME_BLS12_381_GROTH16,
            &action_digest,
            &proof_digest,
            &high_s_tee,
        )
        .unwrap_err();
        assert!(err_high_s.to_string().contains("REJECTED_HIGH_S_SIGNATURE"));

        // 8. Rejeita replay de atestação TEE assinada para outra chain_id.
        let cross_chain_tee = make_tee_envelope(
            &tkey,
            "outra-chain-99",
            env.contract.address.as_str(),
            SCHEME_BLS12_381_GROTH16,
            &action_digest,
            bls_proof.as_slice(),
            env.block.time.seconds(),
        );
        let err_replay_chain = verify_tee_co_attestation(
            deps.as_ref().api,
            &config,
            &env.block.chain_id,
            env.contract.address.as_str(),
            env.block.time.seconds(),
            SCHEME_BLS12_381_GROTH16,
            &action_digest,
            &proof_digest,
            &cross_chain_tee,
        )
        .unwrap_err();
        assert!(matches!(
            err_replay_chain,
            ContractError::InvalidTeeAttestation { .. }
        ));

        // 9. Rejeita replay de atestação TEE assinada para outro contract_addr.
        let cross_contract_tee = make_tee_envelope(
            &tkey,
            &env.block.chain_id,
            "juno1outrocontrato",
            SCHEME_BLS12_381_GROTH16,
            &action_digest,
            bls_proof.as_slice(),
            env.block.time.seconds(),
        );
        let err_replay_contract = verify_tee_co_attestation(
            deps.as_ref().api,
            &config,
            &env.block.chain_id,
            env.contract.address.as_str(),
            env.block.time.seconds(),
            SCHEME_BLS12_381_GROTH16,
            &action_digest,
            &proof_digest,
            &cross_contract_tee,
        )
        .unwrap_err();
        assert!(matches!(
            err_replay_contract,
            ContractError::InvalidTeeAttestation { .. }
        ));
    }

    #[test]
    fn seam_verify_co_attested_action_enforces_scheme_binding_and_tee_requirement() {
        let mut deps = mock_dependencies();
        let mut env = mock_env();
        env.block.chain_id = "cosmos-mirror-1".to_string();
        env.block.time = Timestamp::from_seconds(1_800_000_000);

        let hkey = hub_key();
        let tkey = tee_key();
        let info = message_info(&Addr::unchecked("relayer"), &[]);

        instantiate(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            InstantiateMsg {
                governance: None,
                evm_hub_chain_id: EVM_HUB_CHAIN_ID,
                evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
                hub_signer_pubkey: Binary::from(hkey.verifying_key().to_bytes().to_vec()),
                max_tee_age_secs: 3600,
                pinned_tee_measurements_hex: vec![MEASUREMENT_HEX.to_string()],
                authorized_tee_pubkeys_hex: vec![tee_pubkey_hex(&tkey)],
            },
        )
        .unwrap();

        let (bls_vk, _) = make_bls12_381_test_vk_and_proof(&[0x01u8; 32], &[0x02u8; 32]);
        let snap = EvmProofPolicySnapshot {
            evm_hub_chain_id: EVM_HUB_CHAIN_ID,
            evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
            target_chain_id: env.block.chain_id.clone(),
            snapshot_nonce: 1,
            issued_at: env.block.time.seconds(),
            expires_at: env.block.time.seconds() + 3600,
            scheme_policies: vec![ProofSchemePolicy {
                scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                backend: VerifierBackend::Bls12381Groth16,
                status: ProofSchemeStatus::Active,
                sunset_timestamp: 0,
                requires_tee_co_attestation: true,
                pinned_image_id_hex: String::new(),
                verifying_key: Some(bls_vk),
                stark_params: None,
            }],
            model_bindings: vec![ModelSchemeBinding {
                model_id: "model-bls-seam".to_string(),
                scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
            }],
        };
        execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::SyncProofPolicySnapshot {
                signature: sign_policy_snapshot(&hkey, &snap),
                snapshot: snap,
            },
        )
        .unwrap();

        // Esquema divergente do vínculo do modelo falha fechado.
        let err_mismatch = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bls-seam".to_string(),
                proof_scheme_id: SCHEME_BN254_GROTH16.to_string(),
                action_digest_hex: "11".repeat(32),
                proof_envelope: Binary::from(vec![0u8; 4]),
                public_inputs_hex: vec![],
                tee_attestation: None,
            },
        )
        .unwrap_err();
        assert!(matches!(
            err_mismatch,
            ContractError::UnsupportedProofScheme { .. }
        ));

        // Ausência de co-atestação TEE falha fechado.
        let err_no_tee = execute(
            deps.as_mut(),
            env,
            info,
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bls-seam".to_string(),
                proof_scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                action_digest_hex: "11".repeat(32),
                proof_envelope: Binary::from(vec![0u8; 4]),
                public_inputs_hex: vec![],
                tee_attestation: None,
            },
        )
        .unwrap_err();
        assert_eq!(err_no_tee, ContractError::MissingTeeAttestation {});
    }

    #[test]
    fn rejects_forged_groth16_and_pq_stark_envelopes() {
        use ark_bls12_381::{Fr as BlsFr, G1Affine as BlsG1, G2Affine as BlsG2};
        use ark_bn254::{Fr as BnFr, G1Affine as BnG1, G2Affine as BnG2};
        use ark_ec::{AffineRepr, CurveGroup};
        use ark_ff::PrimeField;
        use ark_serialize::CanonicalSerialize;

        let mut deps = mock_dependencies();
        let mut env = mock_env();
        env.block.chain_id = "cosmos-mirror-1".to_string();
        env.block.time = Timestamp::from_seconds(1_800_000_000);

        let hkey = hub_key();
        let tkey = tee_key();
        let info = message_info(&Addr::unchecked("relayer"), &[]);

        instantiate(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            InstantiateMsg {
                governance: None,
                evm_hub_chain_id: EVM_HUB_CHAIN_ID,
                evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
                hub_signer_pubkey: Binary::from(hkey.verifying_key().to_bytes().to_vec()),
                max_tee_age_secs: 3600,
                pinned_tee_measurements_hex: vec![MEASUREMENT_HEX.to_string()],
                authorized_tee_pubkeys_hex: vec![tee_pubkey_hex(&tkey)],
            },
        )
        .unwrap();

        let inp0 = [0x01u8; 32];
        let inp1 = [0x02u8; 32];
        let (bn_vk, bn_valid_proof) = make_bn254_test_vk_and_proof(&inp0, &inp1);
        let (bls_vk, bls_valid_proof) = make_bls12_381_test_vk_and_proof(&inp0, &inp1);

        let bn_policy = ProofSchemePolicy {
            scheme_id: SCHEME_BN254_GROTH16.to_string(),
            backend: VerifierBackend::Bn254Groth16,
            status: ProofSchemeStatus::Active,
            sunset_timestamp: 0,
            requires_tee_co_attestation: true,
            pinned_image_id_hex: String::new(),
            verifying_key: Some(bn_vk.clone()),
            stark_params: None,
        };
        let bls_policy = ProofSchemePolicy {
            scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
            backend: VerifierBackend::Bls12381Groth16,
            status: ProofSchemeStatus::Active,
            sunset_timestamp: 0,
            requires_tee_co_attestation: true,
            pinned_image_id_hex: String::new(),
            verifying_key: Some(bls_vk.clone()),
            stark_params: None,
        };
        let pq_policy = ProofSchemePolicy {
            scheme_id: SCHEME_PQ_STARK_HASH.to_string(),
            backend: VerifierBackend::PqHashStark,
            status: ProofSchemeStatus::Active,
            sunset_timestamp: 0,
            requires_tee_co_attestation: true,
            pinned_image_id_hex: PQ_IMAGE_HEX.to_string(),
            verifying_key: None,
            stark_params: None,
        };

        let snap = EvmProofPolicySnapshot {
            evm_hub_chain_id: EVM_HUB_CHAIN_ID,
            evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
            target_chain_id: env.block.chain_id.clone(),
            snapshot_nonce: 1,
            issued_at: env.block.time.seconds(),
            expires_at: env.block.time.seconds() + 3600,
            scheme_policies: vec![bn_policy.clone(), bls_policy.clone(), pq_policy.clone()],
            model_bindings: vec![
                ModelSchemeBinding {
                    model_id: "model-bn-forged".to_string(),
                    scheme_id: SCHEME_BN254_GROTH16.to_string(),
                },
                ModelSchemeBinding {
                    model_id: "model-bls-forged".to_string(),
                    scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                },
                ModelSchemeBinding {
                    model_id: "model-pq-forged".to_string(),
                    scheme_id: SCHEME_PQ_STARK_HASH.to_string(),
                },
            ],
            model_bindings: vec![
                ModelSchemeBinding {
                    model_id: "model-bn-forged".to_string(),
                    scheme_id: SCHEME_BN254_GROTH16.to_string(),
                },
                ModelSchemeBinding {
                    model_id: "model-bls-forged".to_string(),
                    scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                },
                ModelSchemeBinding {
                    model_id: "model-pq-forged".to_string(),
                    scheme_id: SCHEME_PQ_STARK_HASH.to_string(),
                },
            ],
        };

        execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::SyncProofPolicySnapshot {
                signature: sign_policy_snapshot(&hkey, &snap),
                snapshot: snap,
            },
        )
        .unwrap();

        let public_inputs_hex = vec![
            inp0.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            inp1.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        ];
        let action_digest = [0x77u8; 32];
        let action_digest_hex: String = action_digest.iter().map(|b| format!("{b:02x}")).collect();

        // 1. Prova BN254 forjada contra chaves hardcoded: A = (6 + 5*x0 + 7*x1)*G1, B = G2, C = G1.
        let bn_x0 = BnFr::from_be_bytes_mod_order(&inp0);
        let bn_x1 = BnFr::from_be_bytes_mod_order(&inp1);
        let bn_g1 = BnG1::generator().into_group();
        let bn_a = (bn_g1
            * (BnFr::from(6u64) + BnFr::from(5u64) * bn_x0 + BnFr::from(7u64) * bn_x1))
            .into_affine();
        let mut bn_forged = Vec::with_capacity(128);
        bn_a.serialize_compressed(&mut bn_forged).unwrap();
        BnG2::generator()
            .serialize_compressed(&mut bn_forged)
            .unwrap();
        BnG1::generator()
            .serialize_compressed(&mut bn_forged)
            .unwrap();
        let bn_tee = make_tee_envelope(
            &tkey,
            &env.block.chain_id,
            env.contract.address.as_str(),
            SCHEME_BN254_GROTH16,
            &action_digest,
            &bn_forged,
            env.block.time.seconds(),
        );
        let err = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bn-forged".to_string(),
                proof_scheme_id: SCHEME_BN254_GROTH16.to_string(),
                action_digest_hex: action_digest_hex.clone(),
                proof_envelope: Binary::from(bn_forged),
                public_inputs_hex: public_inputs_hex.clone(),
                tee_attestation: Some(bn_tee),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::UnsupportedProofScheme { .. }));

        // 2. Prova BLS12-381 forjada contra chaves hardcoded: A = (6 + 5*x0 + 7*x1)*G1, B = G2, C = G1.
        let bls_x0 = BlsFr::from_be_bytes_mod_order(&inp0);
        let bls_x1 = BlsFr::from_be_bytes_mod_order(&inp1);
        let bls_g1 = BlsG1::generator().into_group();
        let bls_a = (bls_g1
            * (BlsFr::from(6u64) + BlsFr::from(5u64) * bls_x0 + BlsFr::from(7u64) * bls_x1))
            .into_affine();
        let mut bls_forged = Vec::with_capacity(192);
        bls_a.serialize_compressed(&mut bls_forged).unwrap();
        BlsG2::generator()
            .serialize_compressed(&mut bls_forged)
            .unwrap();
        BlsG1::generator()
            .serialize_compressed(&mut bls_forged)
            .unwrap();
        let bls_tee = make_tee_envelope(
            &tkey,
            &env.block.chain_id,
            env.contract.address.as_str(),
            SCHEME_BLS12_381_GROTH16,
            &action_digest,
            &bls_forged,
            env.block.time.seconds(),
        );
        let err = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bls-forged".to_string(),
                proof_scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                action_digest_hex: action_digest_hex.clone(),
                proof_envelope: Binary::from(bls_forged),
                public_inputs_hex: public_inputs_hex.clone(),
                tee_attestation: Some(bls_tee),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::UnsupportedProofScheme { .. }));

        // 3. Envelope PQ STARK fabricado localmente via hash-only deve falhar fechado.
        let pq_forged = Binary::from(vec![0xaa; 128]);
        let pq_tee = make_tee_envelope(
            &tkey,
            &env.block.chain_id,
            env.contract.address.as_str(),
            SCHEME_PQ_STARK_HASH,
            &action_digest,
            pq_forged.as_slice(),
            env.block.time.seconds(),
        );
        let err = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-pq-forged".to_string(),
                proof_scheme_id: SCHEME_PQ_STARK_HASH.to_string(),
                action_digest_hex: action_digest_hex.clone(),
                proof_envelope: pq_forged.clone(),
                public_inputs_hex: public_inputs_hex.clone(),
                tee_attestation: Some(pq_tee),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::UnsupportedProofScheme { .. }));

        // 4. Escalar público não canônico (>= r) rejeitado em BN254 e BLS12-381.
        let non_canonical_inputs = vec!["ff".repeat(32), public_inputs_hex[1].clone()];
        let err = verify_proof_by_backend(
            &VerifierBackend::Bn254Groth16,
            bn_valid_proof.as_slice(),
            &non_canonical_inputs,
            "",
            Some(&bn_vk),
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::UnsupportedProofScheme { .. }));

        let err = verify_proof_by_backend(
            &bls_policy,
            bls_valid_proof.as_slice(),
            &non_canonical_inputs,
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::UnsupportedProofScheme { .. }));

        // 5. Rejeita prova Groth16 quando nenhuma VK está configurada.
        let err = verify_proof_by_backend(
            &VerifierBackend::Bn254Groth16,
            bn_valid_proof.as_slice(),
            &public_inputs_hex,
            "",
            None,
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::UnsupportedProofScheme { .. }));

        let err = verify_proof_by_backend(
            &VerifierBackend::Bls12381Groth16,
            bls_valid_proof.as_slice(),
            &public_inputs_hex,
            "",
            None,
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::UnsupportedProofScheme { .. }));

        // 6. Rejeita PQ STARK com pinned_image_id_hex vazio tanto na verificação quanto no sync.
        let err = verify_proof_by_backend(
            &VerifierBackend::PqHashStark,
            pq_forged.as_slice(),
            &public_inputs_hex,
            "",
            None,
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::UnsupportedProofScheme { .. }));

        let bad_pq_snap = EvmProofPolicySnapshot {
            evm_hub_chain_id: EVM_HUB_CHAIN_ID,
            evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
            target_chain_id: env.block.chain_id.clone(),
            snapshot_nonce: 2,
            issued_at: env.block.time.seconds(),
            expires_at: env.block.time.seconds() + 3600,
            scheme_policies: vec![ProofSchemePolicy {
                scheme_id: SCHEME_PQ_STARK_HASH.to_string(),
                backend: VerifierBackend::PqHashStark,
                status: ProofSchemeStatus::Active,
                sunset_timestamp: 0,
                requires_tee_co_attestation: true,
                pinned_image_id_hex: String::new(),
                verifying_key: None,
                stark_params: None,
            }],
            model_bindings: vec![],
        };
        let err = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::SyncProofPolicySnapshot {
                signature: sign_policy_snapshot(&hkey, &bad_pq_snap),
                snapshot: bad_pq_snap,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::InvalidSchemePolicy { .. }));

        // 7. Rejeita VK degenerada (ponto zero) ou ausente em esquema Groth16 ativo durante sync.
        let mut zero_g1 = Vec::new();
        BnG1::zero().serialize_compressed(&mut zero_g1).unwrap();
        let mut bad_vk = bn_vk;
        bad_vk.alpha_g1 = Binary::from(zero_g1);
        let bad_vk_snap = EvmProofPolicySnapshot {
            evm_hub_chain_id: EVM_HUB_CHAIN_ID,
            evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
            target_chain_id: env.block.chain_id.clone(),
            snapshot_nonce: 2,
            issued_at: env.block.time.seconds(),
            expires_at: env.block.time.seconds() + 3600,
            scheme_policies: vec![ProofSchemePolicy {
                scheme_id: SCHEME_BN254_GROTH16.to_string(),
                backend: VerifierBackend::Bn254Groth16,
                status: ProofSchemeStatus::Active,
                sunset_timestamp: 0,
                requires_tee_co_attestation: true,
                pinned_image_id_hex: String::new(),
                verifying_key: Some(bad_vk),
                stark_params: None,
            }],
            model_bindings: vec![],
        };
        let err = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::SyncProofPolicySnapshot {
                signature: sign_policy_snapshot(&hkey, &bad_vk_snap),
                snapshot: bad_vk_snap,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::InvalidVerifyingKey { .. }));

        let missing_vk_snap = EvmProofPolicySnapshot {
            evm_hub_chain_id: EVM_HUB_CHAIN_ID,
            evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
            target_chain_id: env.block.chain_id.clone(),
            snapshot_nonce: 2,
            issued_at: env.block.time.seconds(),
            expires_at: env.block.time.seconds() + 3600,
            scheme_policies: vec![ProofSchemePolicy {
                scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                backend: VerifierBackend::Bls12381Groth16,
                status: ProofSchemeStatus::Active,
                sunset_timestamp: 0,
                requires_tee_co_attestation: true,
                pinned_image_id_hex: String::new(),
                verifying_key: None,
                stark_params: None,
            }],
            model_bindings: vec![],
        };
        let err = execute(
            deps.as_mut(),
            env,
            info,
            ExecuteMsg::SyncProofPolicySnapshot {
                signature: sign_policy_snapshot(&hkey, &missing_vk_snap),
                snapshot: missing_vk_snap,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::InvalidVerifyingKey { .. }));
    }

    #[test]
    fn policy_verifying_key_serialization_and_digest_binding_seam() {
        use crate::state::Groth16VerifyingKey;

        assert_eq!(
            POLICY_SNAPSHOT_DOMAIN_PREFIX,
            "ARKHE-EVM-HUB-PROOF-POLICY-SNAPSHOT-V2"
        );

        let vk = Groth16VerifyingKey {
            alpha_g1: Binary::from(vec![0x01; 32]),
            beta_g2: Binary::from(vec![0x02; 64]),
            gamma_g2: Binary::from(vec![0x03; 64]),
            delta_g2: Binary::from(vec![0x04; 64]),
            ic: vec![
                Binary::from(vec![0x05; 32]),
                Binary::from(vec![0x06; 32]),
                Binary::from(vec![0x07; 32]),
            ],
        };

        let policy_with_vk = ProofSchemePolicy {
            scheme_id: SCHEME_BN254_GROTH16.to_string(),
            backend: VerifierBackend::Bn254Groth16,
            status: ProofSchemeStatus::Active,
            sunset_timestamp: 0,
            requires_tee_co_attestation: true,
            pinned_image_id_hex: String::new(),
            verifying_key: Some(vk.clone()),
            stark_params: None,
        };

        // Round-trip JSON da política com chave de verificação.
        let encoded = to_json_binary(&policy_with_vk).unwrap();
        let decoded: ProofSchemePolicy = from_json(&encoded).unwrap();
        assert_eq!(decoded, policy_with_vk);

        let base_snap = EvmProofPolicySnapshot {
            evm_hub_chain_id: EVM_HUB_CHAIN_ID,
            evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
            target_chain_id: "cosmos-mirror-1".to_string(),
            snapshot_nonce: 1,
            issued_at: 1_800_000_000,
            expires_at: 1_800_003_600,
            scheme_policies: vec![policy_with_vk],
            model_bindings: vec![],
        };
        let base_digest = compute_policy_snapshot_digest(&base_snap);

        // Remover a VK deve alterar o digest do snapshot.
        let mut snap_none = base_snap.clone();
        snap_none.scheme_policies[0].verifying_key = None;
        assert_ne!(base_digest, compute_policy_snapshot_digest(&snap_none));

        // Alterar alpha_g1 deve alterar o digest do snapshot.
        let mut snap_alpha = base_snap.clone();
        let mut vk_alpha = vk.clone();
        vk_alpha.alpha_g1 = Binary::from(vec![0xff; 32]);
        snap_alpha.scheme_policies[0].verifying_key = Some(vk_alpha);
        assert_ne!(base_digest, compute_policy_snapshot_digest(&snap_alpha));

        // Alterar delta_g2 deve alterar o digest do snapshot.
        let mut snap_delta = base_snap.clone();
        let mut vk_delta = vk.clone();
        vk_delta.delta_g2 = Binary::from(vec![0xfe; 64]);
        snap_delta.scheme_policies[0].verifying_key = Some(vk_delta);
        assert_ne!(base_digest, compute_policy_snapshot_digest(&snap_delta));

        // Alterar um ponto IC deve alterar o digest do snapshot.
        let mut snap_ic = base_snap;
        let mut vk_ic = vk;
        vk_ic.ic[1] = Binary::from(vec![0xfd; 32]);
        snap_ic.scheme_policies[0].verifying_key = Some(vk_ic);
        assert_ne!(base_digest, compute_policy_snapshot_digest(&snap_ic));
    }

    #[test]
    fn verifies_real_bls12_381_and_stark_fri_and_rejects_tampered_fri_unregistered_model_and_high_s_tee(
    ) {
        let mut deps = mock_dependencies();
        let mut env = mock_env();
        env.block.chain_id = "juno-1".to_string();
        env.block.time = Timestamp::from_seconds(1_800_000_000);

        let hkey = hub_key();
        let tkey = tee_key();
        let info = message_info(&Addr::unchecked("relayer"), &[]);

        instantiate(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            InstantiateMsg {
                governance: None,
                evm_hub_chain_id: EVM_HUB_CHAIN_ID,
                evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
                hub_signer_pubkey: Binary::from(hkey.verifying_key().to_bytes().to_vec()),
                max_tee_age_secs: 3600,
                pinned_tee_measurements_hex: vec![MEASUREMENT_HEX.to_string()],
                authorized_tee_pubkeys_hex: vec![tee_pubkey_hex(&tkey)],
            },
        )
        .unwrap();

        let (bls_vk, bls_proof, bls_inputs) = make_bls12_381_vk_and_proof(42, 99);
        let snap = EvmProofPolicySnapshot {
            evm_hub_chain_id: EVM_HUB_CHAIN_ID,
            evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
            target_chain_id: env.block.chain_id.clone(),
            snapshot_nonce: 1,
            issued_at: env.block.time.seconds(),
            expires_at: env.block.time.seconds() + 3600,
            scheme_policies: vec![
                ProofSchemePolicy {
                    scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                    backend: VerifierBackend::Bls12381Groth16,
                    status: ProofSchemeStatus::Active,
                    sunset_timestamp: 0,
                    requires_tee_co_attestation: true,
                    pinned_image_id_hex: String::new(),
                    verifying_key: Some(bls_vk),
                    stark_params: None,
                },
                ProofSchemePolicy {
                    scheme_id: SCHEME_PQ_STARK_HASH.to_string(),
                    backend: VerifierBackend::PqHashStark,
                    status: ProofSchemeStatus::Active,
                    sunset_timestamp: 0,
                    requires_tee_co_attestation: true,
                    pinned_image_id_hex: PQ_IMAGE_HEX.to_string(),
                    verifying_key: None,
                    stark_params: Some(StarkParams {
                        min_fri_layers: 3,
                        min_fri_queries: 4,
                        min_log_blowup: 2,
                    }),
                },
            ],
            model_bindings: vec![
                ModelSchemeBinding {
                    model_id: "model-bls-1".to_string(),
                    scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                },
                ModelSchemeBinding {
                    model_id: "model-pq-1".to_string(),
                    scheme_id: SCHEME_PQ_STARK_HASH.to_string(),
                },
            ],
        };

        execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::SyncProofPolicySnapshot {
                signature: sign_policy_snapshot(&hkey, &snap),
                snapshot: snap,
            },
        )
        .unwrap();

        let action_digest = [0x77u8; 32];
        let action_digest_hex: String = action_digest.iter().map(|b| format!("{b:02x}")).collect();

        // 1. Prova BLS12-381 Groth16 real + TEE válido deve passar.
        let bls_tee = make_tee_envelope(
            &tkey,
            &env.block.chain_id,
            env.contract.address.as_str(),
            SCHEME_BLS12_381_GROTH16,
            &action_digest,
            bls_proof.as_slice(),
            env.block.time.seconds(),
        );
        execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bls-1".to_string(),
                proof_scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                action_digest_hex: action_digest_hex.clone(),
                proof_envelope: bls_proof.clone(),
                public_inputs_hex: bls_inputs.clone(),
                tee_attestation: Some(bls_tee.clone()),
            },
        )
        .expect("prova BLS12-381 Groth16 válida com VK espelhada deve passar");

        // 2. Modelo não registrado (`unregistered-model`) deve falhar fechado.
        let err_unregistered = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "unregistered-model".to_string(),
                proof_scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                action_digest_hex: action_digest_hex.clone(),
                proof_envelope: bls_proof.clone(),
                public_inputs_hex: bls_inputs.clone(),
                tee_attestation: Some(bls_tee.clone()),
            },
        )
        .unwrap_err();
        assert!(matches!(
            err_unregistered,
            ContractError::UnknownModel { .. }
        ));

        // 3. Assinatura TEE secp256k1 high-s maleável deve ser rejeitada antes de secp256k1_verify.
        let mut high_s_tee = bls_tee.clone();
        high_s_tee.signature = make_high_s_signature(bls_tee.signature.as_slice());
        let err_high_s = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bls-1".to_string(),
                proof_scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                action_digest_hex: action_digest_hex.clone(),
                proof_envelope: bls_proof.clone(),
                public_inputs_hex: bls_inputs.clone(),
                tee_attestation: Some(high_s_tee),
            },
        )
        .unwrap_err();
        assert!(matches!(err_high_s, ContractError::HighSSignature { .. }));

        // 4. Replay de assinatura TEE emitida para outro `chain_id` deve falhar fechado.
        let wrong_chain_tee = make_tee_envelope(
            &tkey,
            "other-chain-9",
            env.contract.address.as_str(),
            SCHEME_BLS12_381_GROTH16,
            &action_digest,
            bls_proof.as_slice(),
            env.block.time.seconds(),
        );
        let err_wrong_chain = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bls-1".to_string(),
                proof_scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                action_digest_hex: action_digest_hex.clone(),
                proof_envelope: bls_proof,
                public_inputs_hex: bls_inputs,
                tee_attestation: Some(wrong_chain_tee),
            },
        )
        .unwrap_err();
        assert!(matches!(
            err_wrong_chain,
            ContractError::InvalidTeeAttestation { .. }
        ));

        // 5. Prova PQ-STARK/FRI com camada FRI adulterada deve falhar fechado.
        let inp0 = [0x12u8; 32];
        let inp1 = [0x34u8; 32];
        let pq_proof = make_pq_proof(&[inp0, inp1]);
        let mut tampered_fri = pq_proof.to_vec();
        tampered_fri[164] ^= 0x01; // 1 bit na raiz da camada FRI 0
        let tampered_fri_bin = Binary::from(tampered_fri);
        let pq_tee = make_tee_envelope(
            &tkey,
            &env.block.chain_id,
            env.contract.address.as_str(),
            SCHEME_PQ_STARK_HASH,
            &action_digest,
            tampered_fri_bin.as_slice(),
            env.block.time.seconds(),
        );
        let err_fri = execute(
            deps.as_mut(),
            env,
            info,
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-pq-1".to_string(),
                proof_scheme_id: SCHEME_PQ_STARK_HASH.to_string(),
                action_digest_hex,
                proof_envelope: tampered_fri_bin,
                public_inputs_hex: vec![
                    inp0.iter().map(|b| format!("{b:02x}")).collect(),
                    inp1.iter().map(|b| format!("{b:02x}")).collect(),
                ],
                tee_attestation: Some(pq_tee),
            },
        )
        .unwrap_err();
        assert!(matches!(err_fri, ContractError::InvalidProof { .. }));
    }
}
