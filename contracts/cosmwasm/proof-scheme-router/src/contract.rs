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
    canonical_scheme_id, Config, ProofSchemePolicy, ProofSchemeStatus, VerifierBackend, CONFIG,
    MODEL_SCHEMES, SCHEME_BN254_GROTH16, SCHEME_POLICIES, SCHEME_VERIFIERS,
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
                let canon_id = canonical_scheme_id(&policy.scheme_id);
                if canon_id == SCHEME_BN254_GROTH16 && !policy.requires_tee_co_attestation {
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
                let mut stored = policy.clone();
                stored.scheme_id = canon_id.clone();
                SCHEME_POLICIES.save(deps.storage, &canon_id, &stored)?;
            }

            for binding in &snapshot.model_bindings {
                let canon_id = canonical_scheme_id(&binding.scheme_id);
                let policy = SCHEME_POLICIES
                    .may_load(deps.storage, &canon_id)?
                    .ok_or_else(|| ContractError::UnsupportedProofScheme {
                        scheme_id: binding.scheme_id.clone(),
                    })?;
                let eval = evaluate_policy(&policy, now);
                if !eval.active {
                    return Err(ContractError::DeprecatedProofScheme {
                        scheme_id: binding.scheme_id.clone(),
                    });
                }
                MODEL_SCHEMES.save(deps.storage, &binding.model_id, &canon_id)?;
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
            let canon_scheme_id = canonical_scheme_id(&proof_scheme_id);
            let bound = MODEL_SCHEMES
                .may_load(deps.storage, &model_id)?
                .ok_or_else(|| ContractError::UnknownModel {
                    model_id: model_id.clone(),
                })?;
            if bound != canon_scheme_id {
                return Err(ContractError::UnsupportedProofScheme {
                    scheme_id: proof_scheme_id,
                });
            }
            let policy = SCHEME_POLICIES
                .may_load(deps.storage, &canon_scheme_id)?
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

            let verifier_addr = SCHEME_VERIFIERS
                .may_load(deps.storage, &proof_scheme_id)?
                .ok_or_else(|| ContractError::UnsupportedProofScheme {
                    scheme_id: proof_scheme_id.clone(),
                })?;

            verify_proof_via_contract(
                &deps.querier,
                &verifier_addr,
                &proof_scheme_id,
                &proof_envelope,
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
            let canon = canonical_scheme_id(&scheme_id);
            to_json_binary(&SCHEME_POLICIES.may_load(deps.storage, &canon)?)
        }
        QueryMsg::EvaluateScheme { scheme_id } => {
            let canon = canonical_scheme_id(&scheme_id);
            let resp = match SCHEME_POLICIES.may_load(deps.storage, &canon)? {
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
    use crate::verifiers::{compute_tee_signing_hash, derive_co_attestation_report_data};
    use cosmwasm_std::testing::{message_info, mock_dependencies, mock_env};
    use cosmwasm_std::{from_json, Addr, Timestamp};
    use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
    use k256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};

    const EVM_HUB_CHAIN_ID: u64 = 42161;
    const EVM_HUB_CONTRACT: &str = "0x1111111111111111111111111111111111111111";
    const MEASUREMENT_HEX: &str =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const PQ_IMAGE_HEX: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    fn hub_key() -> EdSigningKey {
        EdSigningKey::from_bytes(&[0x55u8; 32])
    }

    fn tee_key() -> SigningKey {
        SigningKey::from_bytes(&[0x42u8; 32].into()).unwrap()
    }

    fn tee_pubkey_hex(sk: &SigningKey) -> String {
        let vk = sk.verifying_key();
        let bytes = vk.to_encoded_point(true);
        bytes
            .as_bytes()
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect()
    }

    fn sign_policy_snapshot(key: &EdSigningKey, snapshot: &EvmProofPolicySnapshot) -> Binary {
        let digest = compute_policy_snapshot_digest(snapshot);
        Binary::from(key.sign(&digest).to_bytes().to_vec())
    }

    fn make_valid_bn254_vk() -> crate::state::Groth16VerifyingKey {
        use ark_bn254::{G1Affine as BnG1, G2Affine as BnG2};
        use ark_ec::AffineRepr;
        use ark_serialize::CanonicalSerialize;
        let mut g1 = Vec::new();
        BnG1::generator().serialize_compressed(&mut g1).unwrap();
        let mut g2 = Vec::new();
        BnG2::generator().serialize_compressed(&mut g2).unwrap();
        let g1_bin = Binary::from(g1);
        let g2_bin = Binary::from(g2);
        crate::state::Groth16VerifyingKey {
            alpha_g1: g1_bin.clone(),
            beta_g2: g2_bin.clone(),
            gamma_g2: g2_bin.clone(),
            delta_g2: g2_bin,
            ic: vec![g1_bin.clone(), g1_bin],
        }
    }

    fn make_valid_bls12_381_vk() -> crate::state::Groth16VerifyingKey {
        use ark_bls12_381::{G1Affine as BlsG1, G2Affine as BlsG2};
        use ark_ec::AffineRepr;
        use ark_serialize::CanonicalSerialize;
        let mut g1 = Vec::new();
        BlsG1::generator().serialize_compressed(&mut g1).unwrap();
        let mut g2 = Vec::new();
        BlsG2::generator().serialize_compressed(&mut g2).unwrap();
        let g1_bin = Binary::from(g1);
        let g2_bin = Binary::from(g2);
        crate::state::Groth16VerifyingKey {
            alpha_g1: g1_bin.clone(),
            beta_g2: g2_bin.clone(),
            gamma_g2: g2_bin.clone(),
            delta_g2: g2_bin,
            ic: vec![g1_bin.clone(), g1_bin],
        }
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

    #[test]
    fn signed_evm_policy_snapshot_syncs_and_verifies_co_attested_pq_action() {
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

        let snap = EvmProofPolicySnapshot {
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
                    status: ProofSchemeStatus::Deprecated,
                    sunset_timestamp: env.block.time.seconds(),
                    requires_tee_co_attestation: true,
                    pinned_image_id_hex: String::new(),
                    verifying_key: None,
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
            model_bindings: vec![ModelSchemeBinding {
                model_id: "model-pq-1".to_string(),
                scheme_id: SCHEME_PQ_STARK_HASH.to_string(),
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
        .expect("snapshot assinado do hub EVM deve ser sincronizado");

        // Consulta confirma depreciação de BN254 e ativação de PQ STARK.
        let bn_eval: EvaluateSchemeResponse = from_json(
            query(
                deps.as_ref(),
                env.clone(),
                QueryMsg::EvaluateScheme {
                    scheme_id: SCHEME_BN254_GROTH16.to_string(),
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert!(!bn_eval.active);
        assert_eq!(bn_eval.reason_code, "REJECTED_DEPRECATED_PROOF_SCHEME");

        // Sem contrato verificador registrado para PQ STARK, a verificação falha fechado
        // com UnsupportedProofScheme (sem fallback para stub hash-only embutido).
        let inp0 = [0x12u8; 32];
        let inp1 = [0x34u8; 32];
        let pq_proof = Binary::from(vec![0xabu8; 128]);
        let action_digest = [0x99u8; 32];
        let tee = make_tee_envelope(
            &tkey,
            &env.block.chain_id,
            env.contract.address.as_str(),
            SCHEME_PQ_STARK_HASH,
            &action_digest,
            pq_proof.as_slice(),
            env.block.time.seconds(),
        );

        let err = execute(
            deps.as_mut(),
            env,
            info,
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-pq-1".to_string(),
                proof_scheme_id: SCHEME_PQ_STARK_HASH.to_string(),
                action_digest_hex: action_digest.iter().map(|b| format!("{b:02x}")).collect(),
                proof_envelope: pq_proof,
                public_inputs_hex: vec![
                    inp0.iter().map(|b| format!("{b:02x}")).collect(),
                    inp1.iter().map(|b| format!("{b:02x}")).collect(),
                ],
                tee_attestation: Some(tee),
            },
        )
        .unwrap_err();
        assert_eq!(
            err,
            ContractError::UnsupportedProofScheme {
                scheme_id: SCHEME_PQ_STARK_HASH.to_string(),
            }
        );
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
                verifying_key: Some(make_valid_bls12_381_vk()),
                stark_params: None,
            }],
            model_bindings: vec![],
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
        let mut bad_bn = base;
        bad_bn.scheme_policies = vec![ProofSchemePolicy {
            scheme_id: SCHEME_BN254_GROTH16.to_string(),
            backend: VerifierBackend::Bn254Groth16,
            status: ProofSchemeStatus::Active,
            sunset_timestamp: 0,
            requires_tee_co_attestation: false,
            pinned_image_id_hex: String::new(),
            verifying_key: Some(make_valid_bn254_vk()),
            stark_params: None,
        }];
        let err = execute(
            deps.as_mut(),
            env,
            info,
            ExecuteMsg::SyncProofPolicySnapshot {
                signature: sign_policy_snapshot(&hkey, &bad_bn),
                snapshot: bad_bn,
            },
        )
        .unwrap_err();
        assert_eq!(err, ContractError::Bn254RequiresTeeCoAttestation {});
    }

    #[test]
    fn verifier_registry_enforces_governance_and_rejects_forged_proofs() {
        let mut deps = mock_dependencies();
        let mut env = mock_env();
        env.block.chain_id = "cosmos-mirror-1".to_string();
        env.block.time = Timestamp::from_seconds(1_800_000_000);

        let hkey = hub_key();
        let tkey = tee_key();
        let gov_addr = deps.api.addr_make("governance");
        let attacker_addr = deps.api.addr_make("attacker");
        let verifier_addr = deps.api.addr_make("bn254-verifier");
        let gov_info = message_info(&gov_addr, &[]);
        let attacker_info = message_info(&attacker_addr, &[]);

        instantiate(
            deps.as_mut(),
            env.clone(),
            gov_info.clone(),
            InstantiateMsg {
                governance: Some(gov_addr.to_string()),
                evm_hub_chain_id: EVM_HUB_CHAIN_ID,
                evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
                hub_signer_pubkey: Binary::from(hkey.verifying_key().to_bytes().to_vec()),
                max_tee_age_secs: 3600,
                pinned_tee_measurements_hex: vec![MEASUREMENT_HEX.to_string()],
                authorized_tee_pubkeys_hex: vec![tee_pubkey_hex(&tkey)],
            },
        )
        .unwrap();

        // Não-governança não pode registrar nem remover verificadores.
        let err = execute(
            deps.as_mut(),
            env.clone(),
            attacker_info.clone(),
            ExecuteMsg::RegisterSchemeVerifier {
                scheme_id: SCHEME_BN254_GROTH16.to_string(),
                verifier: verifier_addr.to_string(),
            },
        )
        .unwrap_err();
        assert_eq!(err, ContractError::Unauthorized {});

        // Governança registra verificador validado e consulta confirma o registro.
        execute(
            deps.as_mut(),
            env.clone(),
            gov_info.clone(),
            ExecuteMsg::RegisterSchemeVerifier {
                scheme_id: SCHEME_BN254_GROTH16.to_string(),
                verifier: verifier_addr.to_string(),
            },
        )
        .unwrap();
        let resolved: Option<String> = from_json(
            query(
                deps.as_ref(),
                env.clone(),
                QueryMsg::ResolveSchemeVerifier {
                    scheme_id: SCHEME_BN254_GROTH16.to_string(),
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(resolved, Some(verifier_addr.to_string()));

        // Remoção por governança limpa o registro para falhar fechado.
        execute(
            deps.as_mut(),
            env.clone(),
            gov_info.clone(),
            ExecuteMsg::RemoveSchemeVerifier {
                scheme_id: SCHEME_BN254_GROTH16.to_string(),
            },
        )
        .unwrap();
        let resolved_after: Option<String> = from_json(
            query(
                deps.as_ref(),
                env.clone(),
                QueryMsg::ResolveSchemeVerifier {
                    scheme_id: SCHEME_BN254_GROTH16.to_string(),
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(resolved_after, None);

        // Esquema sem política ou verificador registrado falha fechado.
        let action_digest = [0x99u8; 32];
        let forged_proof = Binary::from(vec![0xabu8; 128]);
        let tee = make_tee_envelope(
            &tkey,
            &env.block.chain_id,
            env.contract.address.as_str(),
            SCHEME_BN254_GROTH16,
            &action_digest,
            forged_proof.as_slice(),
            env.block.time.seconds(),
        );
        let err_unregistered = execute(
            deps.as_mut(),
            env.clone(),
            attacker_info,
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bn254-1".to_string(),
                proof_scheme_id: SCHEME_BN254_GROTH16.to_string(),
                action_digest_hex: action_digest.iter().map(|b| format!("{b:02x}")).collect(),
                proof_envelope: forged_proof,
                public_inputs_hex: vec!["01".repeat(32), "02".repeat(32)],
                tee_attestation: Some(tee),
            },
        )
        .unwrap_err();
        assert!(matches!(
            err_unregistered,
            ContractError::UnknownModel { .. } | ContractError::UnsupportedProofScheme { .. }
        ));
    }

    /// Contrato verificador simulado mantido estritamente sob `#[cfg(test)]` para validar que
    /// erros de `WasmQuery::Smart` nunca são ignorados pelo roteador.
    #[cfg(test)]
    mod failing_mock_verifier {
        use cosmwasm_std::{
            Binary, Deps, DepsMut, Empty, Env, MessageInfo, Response, StdError, StdResult,
        };

        pub fn instantiate(
            _deps: DepsMut,
            _env: Env,
            _info: MessageInfo,
            _msg: Empty,
        ) -> StdResult<Response> {
            Ok(Response::new())
        }

        pub fn execute(
            _deps: DepsMut,
            _env: Env,
            _info: MessageInfo,
            _msg: Empty,
        ) -> StdResult<Response> {
            Ok(Response::new())
        }

        pub fn query(
            _deps: Deps,
            _env: Env,
            _msg: crate::verifiers::VerifierQueryMsg,
        ) -> StdResult<Binary> {
            Err(StdError::generic_err(
                "falha simulada no contrato verificador externo",
            ))
        }
    }

    fn fq_to_hex(f: ark_bn254::Fq) -> String {
        use ark_ff::{BigInteger, PrimeField};
        format!("0x{}", hex::encode(f.into_bigint().to_bytes_be()))
    }

    fn fr_to_hex(f: ark_bn254::Fr) -> String {
        use ark_ff::{BigInteger, PrimeField};
        format!("0x{}", hex::encode(f.into_bigint().to_bytes_be()))
    }

    fn g1_to_hex(p: ark_bn254::G1Affine) -> bn254_groth16_verifier::state::G1PointHex {
        bn254_groth16_verifier::state::G1PointHex {
            x: fq_to_hex(p.x),
            y: fq_to_hex(p.y),
        }
    }

    fn g2_to_hex(p: ark_bn254::G2Affine) -> bn254_groth16_verifier::state::G2PointHex {
        bn254_groth16_verifier::state::G2PointHex {
            x: [fq_to_hex(p.x.c1), fq_to_hex(p.x.c0)],
            y: [fq_to_hex(p.y.c1), fq_to_hex(p.y.c0)],
        }
    }

    /// Gera um par determinístico e matematicamente válido (VK, prova Groth16 BN254)
    /// para testar a delegação real de `proof-scheme-router` para `bn254-groth16-verifier`.
    fn deterministic_bn254_groth16_fixture(
        in0: ark_bn254::Fr,
        in1: ark_bn254::Fr,
    ) -> (
        bn254_groth16_verifier::state::VerifyingKeyHex,
        bn254_groth16_verifier::bn254::Groth16ProofHex,
        [String; 2],
    ) {
        use ark_bn254::{Fr, G1Affine, G2Affine};
        use ark_ec::{AffineRepr, CurveGroup};
        use ark_ff::Field;

        let g1 = G1Affine::generator();
        let g2 = G2Affine::generator();

        let tau_alpha = Fr::from(7u64);
        let tau_beta = Fr::from(11u64);
        let tau_gamma = Fr::from(13u64);
        let tau_delta = Fr::from(17u64);

        let c0 = Fr::from(19u64);
        let c1 = Fr::from(23u64);
        let c2 = Fr::from(29u64);

        let vk = bn254_groth16_verifier::state::VerifyingKeyHex {
            alpha1: g1_to_hex((g1 * tau_alpha).into_affine()),
            beta2: g2_to_hex((g2 * tau_beta).into_affine()),
            gamma2: g2_to_hex((g2 * tau_gamma).into_affine()),
            delta2: g2_to_hex((g2 * tau_delta).into_affine()),
            ic: [
                g1_to_hex((g1 * c0).into_affine()),
                g1_to_hex((g1 * c1).into_affine()),
                g1_to_hex((g1 * c2).into_affine()),
            ],
        };

        let a_scalar = Fr::from(37u64);
        let b_scalar = Fr::from(41u64);
        let vk_x_scalar = c0 + c1 * in0 + c2 * in1;
        let c_scalar = (a_scalar * b_scalar - tau_alpha * tau_beta - vk_x_scalar * tau_gamma)
            * tau_delta.inverse().unwrap();

        let proof = bn254_groth16_verifier::bn254::Groth16ProofHex {
            a: g1_to_hex((g1 * a_scalar).into_affine()),
            b: g2_to_hex((g2 * b_scalar).into_affine()),
            c: g1_to_hex((g1 * c_scalar).into_affine()),
        };

        (vk, proof, [fr_to_hex(in0), fr_to_hex(in1)])
    }

    #[test]
    fn delegated_verifier_rejects_forged_proofs_and_unregistered_schemes() {
        use ark_bn254::Fr;
        use cosmwasm_std::Empty;
        use cw_multi_test::{App, ContractWrapper, Executor};

        let mut app = App::default();
        app.update_block(|b| {
            b.chain_id = "juno-1".to_string();
            b.time = Timestamp::from_seconds(1_800_000_000);
        });

        let gov = app.api().addr_make("governance");
        let relayer = app.api().addr_make("relayer");
        let hkey = hub_key();
        let tkey = tee_key();

        // 1. Implanta e configura o contrato real `bn254-groth16-verifier`.
        let bn254_code = ContractWrapper::new(
            bn254_groth16_verifier::contract::execute,
            bn254_groth16_verifier::contract::instantiate,
            bn254_groth16_verifier::contract::query,
        );
        let bn254_code_id = app.store_code(Box::new(bn254_code));
        let bn254_verifier_addr = app
            .instantiate_contract(
                bn254_code_id,
                gov.clone(),
                &bn254_groth16_verifier::msg::InstantiateMsg {
                    governance: Some(gov.to_string()),
                    max_bn254_gas_budget: Some(
                        bn254_groth16_verifier::state::DEFAULT_JUNO_BN254_GAS_BUDGET,
                    ),
                    tee_policy: bn254_groth16_verifier::state::TeePolicy {
                        quorum_threshold: 1,
                        max_collateral_age_secs: 3600,
                        pinned_measurements: vec![MEASUREMENT_HEX.to_string()],
                        wavs_signers: vec![tee_pubkey_hex(&tkey)],
                        allowed_tcb_statuses: vec!["UpToDate".to_string()],
                    },
                },
                &[],
                "bn254-groth16-verifier",
                None,
            )
            .unwrap();

        let (vk, valid_proof, public_inputs) =
            deterministic_bn254_groth16_fixture(Fr::from(0x1234_5678u64), Fr::from(42u64));
        app.execute_contract(
            gov.clone(),
            bn254_verifier_addr.clone(),
            &bn254_groth16_verifier::msg::ExecuteMsg::SetVerifyingKey { vk },
            &[],
        )
        .unwrap();

        // 2. Implanta o `proof-scheme-router` e sincroniza políticas assinadas do hub EVM.
        let router_code = ContractWrapper::new(execute, instantiate, query);
        let router_code_id = app.store_code(Box::new(router_code));
        let router_addr = app
            .instantiate_contract(
                router_code_id,
                gov.clone(),
                &InstantiateMsg {
                    governance: Some(gov.to_string()),
                    evm_hub_chain_id: EVM_HUB_CHAIN_ID,
                    evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
                    hub_signer_pubkey: Binary::from(hkey.verifying_key().to_bytes().to_vec()),
                    max_tee_age_secs: 3600,
                    pinned_tee_measurements_hex: vec![MEASUREMENT_HEX.to_string()],
                    authorized_tee_pubkeys_hex: vec![tee_pubkey_hex(&tkey)],
                },
                &[],
                "proof-scheme-router",
                None,
            )
            .unwrap();

        let now = app.block_info().time.seconds();
        let snap = EvmProofPolicySnapshot {
            evm_hub_chain_id: EVM_HUB_CHAIN_ID,
            evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
            target_chain_id: "juno-1".to_string(),
            snapshot_nonce: 1,
            issued_at: now,
            expires_at: now + 3600,
            scheme_policies: vec![
                ProofSchemePolicy {
                    scheme_id: SCHEME_BN254_GROTH16.to_string(),
                    backend: VerifierBackend::Bn254Groth16,
                    status: ProofSchemeStatus::Active,
                    sunset_timestamp: 0,
                    requires_tee_co_attestation: true,
                    pinned_image_id_hex: String::new(),
                    verifying_key: Some(make_valid_bn254_vk()),
                    stark_params: None,
                },
                ProofSchemePolicy {
                    scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                    backend: VerifierBackend::Bls12381Groth16,
                    status: ProofSchemeStatus::Active,
                    sunset_timestamp: 0,
                    requires_tee_co_attestation: true,
                    pinned_image_id_hex: String::new(),
                    verifying_key: Some(make_valid_bls12_381_vk()),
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
                    model_id: "model-bn254-1".to_string(),
                    scheme_id: SCHEME_BN254_GROTH16.to_string(),
                },
                ModelSchemeBinding {
                    model_id: "model-pq-unregistered".to_string(),
                    scheme_id: SCHEME_PQ_STARK_HASH.to_string(),
                },
                ModelSchemeBinding {
                    model_id: "model-bls-1".to_string(),
                    scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                },
            ],
        };
        app.execute_contract(
            relayer.clone(),
            router_addr.clone(),
            &ExecuteMsg::SyncProofPolicySnapshot {
                signature: sign_policy_snapshot(&hkey, &snap),
                snapshot: snap,
            },
            &[],
        )
        .unwrap();

        let action_digest = [0x99u8; 32];
        let action_digest_hex = hex::encode(action_digest);
        let valid_envelope = to_json_binary(&valid_proof).unwrap();
        let valid_tee = make_tee_envelope(
            &tkey,
            "juno-1",
            router_addr.as_str(),
            SCHEME_BN254_GROTH16,
            &action_digest,
            valid_envelope.as_slice(),
            now,
        );

        // 3. Antes de registrar verificador para BN254, falha fechado com UnsupportedProofScheme.
        let err_unregistered_bn = app
            .execute_contract(
                relayer.clone(),
                router_addr.clone(),
                &ExecuteMsg::VerifyCoAttestedAction {
                    model_id: "model-bn254-1".to_string(),
                    proof_scheme_id: SCHEME_BN254_GROTH16.to_string(),
                    action_digest_hex: action_digest_hex.clone(),
                    proof_envelope: valid_envelope.clone(),
                    public_inputs_hex: public_inputs.to_vec(),
                    tee_attestation: Some(valid_tee.clone()),
                },
                &[],
            )
            .unwrap_err();
        assert!(err_unregistered_bn
            .root_cause()
            .to_string()
            .contains("REJECTED_UNSUPPORTED_PROOF_SCHEME"));

        // Esquema PQ STARK sem contrato verificador registrado também falha fechado.
        let forged_pq = Binary::from(vec![0x55u8; 128]);
        let pq_tee = make_tee_envelope(
            &tkey,
            "juno-1",
            router_addr.as_str(),
            SCHEME_PQ_STARK_HASH,
            &action_digest,
            forged_pq.as_slice(),
            now,
        );
        let err_unregistered_pq = app
            .execute_contract(
                relayer.clone(),
                router_addr.clone(),
                &ExecuteMsg::VerifyCoAttestedAction {
                    model_id: "model-pq-unregistered".to_string(),
                    proof_scheme_id: SCHEME_PQ_STARK_HASH.to_string(),
                    action_digest_hex: action_digest_hex.clone(),
                    proof_envelope: forged_pq,
                    public_inputs_hex: public_inputs.to_vec(),
                    tee_attestation: Some(pq_tee),
                },
                &[],
            )
            .unwrap_err();
        assert!(err_unregistered_pq
            .root_cause()
            .to_string()
            .contains("REJECTED_UNSUPPORTED_PROOF_SCHEME"));

        // 4. Governança registra o contrato real `bn254-groth16-verifier` para BN254.
        app.execute_contract(
            gov.clone(),
            router_addr.clone(),
            &ExecuteMsg::RegisterSchemeVerifier {
                scheme_id: SCHEME_BN254_GROTH16.to_string(),
                verifier: bn254_verifier_addr.to_string(),
            },
            &[],
        )
        .unwrap();

        // 5. Prova BN254 válida + TEE válida é aprovada via delegação `query_wasm_smart`.
        let approved = app
            .execute_contract(
                relayer.clone(),
                router_addr.clone(),
                &ExecuteMsg::VerifyCoAttestedAction {
                    model_id: "model-bn254-1".to_string(),
                    proof_scheme_id: SCHEME_BN254_GROTH16.to_string(),
                    action_digest_hex: action_digest_hex.clone(),
                    proof_envelope: valid_envelope.clone(),
                    public_inputs_hex: public_inputs.to_vec(),
                    tee_attestation: Some(valid_tee.clone()),
                },
                &[],
            )
            .expect("prova BN254 válida deve ser aprovada pelo contrato verificador delegado");
        assert!(approved
            .events
            .iter()
            .flat_map(|e| &e.attributes)
            .any(|a| a.key == "decision" && a.value == "APPROVED"));

        // 6. Prova adulterada (1 bit em A.x) é rejeitada com REJECTED_INVALID_PROOF.
        let mut tampered_proof = valid_proof.clone();
        let mut ax_bytes = decode_hex32(&tampered_proof.a.x).unwrap();
        ax_bytes[31] ^= 0x01;
        tampered_proof.a.x = format!("0x{}", hex::encode(ax_bytes));
        let tampered_envelope = to_json_binary(&tampered_proof).unwrap();
        let tampered_tee = make_tee_envelope(
            &tkey,
            "juno-1",
            router_addr.as_str(),
            SCHEME_BN254_GROTH16,
            &action_digest,
            tampered_envelope.as_slice(),
            now,
        );
        let err_tampered_proof = app
            .execute_contract(
                relayer.clone(),
                router_addr.clone(),
                &ExecuteMsg::VerifyCoAttestedAction {
                    model_id: "model-bn254-1".to_string(),
                    proof_scheme_id: SCHEME_BN254_GROTH16.to_string(),
                    action_digest_hex: action_digest_hex.clone(),
                    proof_envelope: tampered_envelope,
                    public_inputs_hex: public_inputs.to_vec(),
                    tee_attestation: Some(tampered_tee),
                },
                &[],
            )
            .unwrap_err();
        assert!(err_tampered_proof
            .root_cause()
            .to_string()
            .contains("REJECTED_INVALID_PROOF"));

        // 7. Entradas públicas adulteradas são rejeitadas com REJECTED_INVALID_PROOF.
        let err_tampered_inputs = app
            .execute_contract(
                relayer.clone(),
                router_addr.clone(),
                &ExecuteMsg::VerifyCoAttestedAction {
                    model_id: "model-bn254-1".to_string(),
                    proof_scheme_id: SCHEME_BN254_GROTH16.to_string(),
                    action_digest_hex: action_digest_hex.clone(),
                    proof_envelope: valid_envelope.clone(),
                    public_inputs_hex: vec![public_inputs[0].clone(), fr_to_hex(Fr::from(43u64))],
                    tee_attestation: Some(valid_tee.clone()),
                },
                &[],
            )
            .unwrap_err();
        assert!(err_tampered_inputs
            .root_cause()
            .to_string()
            .contains("REJECTED_INVALID_PROOF"));

        // 8. Erros de `query_wasm_smart` retornados por verificador externo nunca são ignorados.
        let failing_code = ContractWrapper::new(
            failing_mock_verifier::execute,
            failing_mock_verifier::instantiate,
            failing_mock_verifier::query,
        );
        let failing_code_id = app.store_code(Box::new(failing_code));
        let failing_verifier_addr = app
            .instantiate_contract(
                failing_code_id,
                gov.clone(),
                &Empty {},
                &[],
                "failing-mock-verifier",
                None,
            )
            .unwrap();
        app.execute_contract(
            gov.clone(),
            router_addr.clone(),
            &ExecuteMsg::RegisterSchemeVerifier {
                scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                verifier: failing_verifier_addr.to_string(),
            },
            &[],
        )
        .unwrap();

        let bls_envelope = Binary::from(vec![0x77u8; 192]);
        let bls_tee = make_tee_envelope(
            &tkey,
            "juno-1",
            router_addr.as_str(),
            SCHEME_BLS12_381_GROTH16,
            &action_digest,
            bls_envelope.as_slice(),
            now,
        );
        let err_query_fail = app
            .execute_contract(
                relayer.clone(),
                router_addr.clone(),
                &ExecuteMsg::VerifyCoAttestedAction {
                    model_id: "model-bls-1".to_string(),
                    proof_scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                    action_digest_hex: action_digest_hex.clone(),
                    proof_envelope: bls_envelope,
                    public_inputs_hex: public_inputs.to_vec(),
                    tee_attestation: Some(bls_tee),
                },
                &[],
            )
            .unwrap_err();
        assert!(err_query_fail
            .root_cause()
            .to_string()
            .contains("REJECTED_INVALID_PROOF"));

        // 9. Após remover o verificador de BN254 via governança, chamadas futuras falham fechado.
        app.execute_contract(
            gov,
            router_addr.clone(),
            &ExecuteMsg::RemoveSchemeVerifier {
                scheme_id: SCHEME_BN254_GROTH16.to_string(),
            },
            &[],
        )
        .unwrap();
        let err_after_remove = app
            .execute_contract(
                relayer,
                router_addr,
                &ExecuteMsg::VerifyCoAttestedAction {
                    model_id: "model-bn254-1".to_string(),
                    proof_scheme_id: SCHEME_BN254_GROTH16.to_string(),
                    action_digest_hex,
                    proof_envelope: valid_envelope,
                    public_inputs_hex: public_inputs.to_vec(),
                    tee_attestation: Some(valid_tee),
                },
                &[],
            )
            .unwrap_err();
        assert!(err_after_remove
            .root_cause()
            .to_string()
            .contains("REJECTED_UNSUPPORTED_PROOF_SCHEME"));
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
}
