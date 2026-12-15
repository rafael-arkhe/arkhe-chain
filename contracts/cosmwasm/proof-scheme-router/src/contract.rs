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
    SCHEME_BN254_GROTH16, SCHEME_POLICIES,
};
use crate::verifiers::{
    decode_hex32, validate_groth16_verifying_key, verify_proof_by_backend,
    verify_tee_co_attestation,
};

const CONTRACT_NAME: &str = "crates.io:proof-scheme-router";
const CONTRACT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Separador de domínio canônico para snapshots de política de esquemas do hub EVM.
pub const POLICY_SNAPSHOT_DOMAIN_PREFIX: &str = "ARKHE-EVM-HUB-PROOF-POLICY-SNAPSHOT-V1";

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
            Some(vk) => {
                hasher.update(b"|vk:");
                hasher.update(vk.alpha1_hex.to_ascii_lowercase().as_bytes());
                hasher.update(b",");
                hasher.update(vk.beta2_hex.to_ascii_lowercase().as_bytes());
                hasher.update(b",");
                hasher.update(vk.gamma2_hex.to_ascii_lowercase().as_bytes());
                hasher.update(b",");
                hasher.update(vk.delta2_hex.to_ascii_lowercase().as_bytes());
                hasher.update(b",");
                hasher.update((vk.ic_hex.len() as u64).to_be_bytes());
                for ic in &vk.ic_hex {
                    hasher.update(b",");
                    hasher.update(ic.to_ascii_lowercase().as_bytes());
                }
            }
            None => {
                hasher.update(b"|vk:none");
            }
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
    _info: MessageInfo,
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

    set_contract_version(deps.storage, CONTRACT_NAME, CONTRACT_VERSION)?;
    let config = Config {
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

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn execute(
    deps: DepsMut,
    env: Env,
    _info: MessageInfo,
    msg: ExecuteMsg,
) -> Result<Response, ContractError> {
    match msg {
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
                            validate_groth16_verifying_key(&policy.backend, vk)?;
                        } else if policy.status == ProofSchemeStatus::Active {
                            return Err(ContractError::InvalidVerifyingKey {
                                reason: format!(
                                    "esquema ativo {} exige chave de verificação Groth16 fixada",
                                    policy.scheme_id
                                ),
                            });
                        }
                    }
                    VerifierBackend::PqHashStark => {}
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

            verify_proof_by_backend(&policy, proof_envelope.as_slice(), &public_inputs_hex)?;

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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msg::{ModelSchemeBinding, TeeAttestationEnvelope};
    use crate::state::{Groth16VerifyingKeyHex, SCHEME_BLS12_381_GROTH16, SCHEME_PQ_STARK_HASH};
    use crate::verifiers::{compute_tee_signing_hash, derive_co_attestation_report_data, is_low_s};
    use ark_bls12_381::{Fr as BlsFr, G1Affine as BlsG1, G2Affine as BlsG2};
    use ark_ec::{AffineRepr, CurveGroup};
    use ark_ff::{BigInteger, Field, PrimeField};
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

    fn bls_g1_hex(p: BlsG1) -> String {
        let mut buf = Vec::with_capacity(48);
        p.serialize_compressed(&mut buf).unwrap();
        to_hex(&buf)
    }

    fn bls_g2_hex(p: BlsG2) -> String {
        let mut buf = Vec::with_capacity(96);
        p.serialize_compressed(&mut buf).unwrap();
        to_hex(&buf)
    }

    fn bls_fr_hex(f: BlsFr) -> String {
        to_hex(&f.into_bigint().to_bytes_be())
    }

    /// Constrói uma VK BLS12-381 fixada sob governança e uma prova Groth16 matematicamente válida
    /// satisfazendo `e(-A, B) * e(alpha1, beta2) * e(vk_x, gamma2) * e(C, delta2) == 1`.
    fn deterministic_bls12_381_fixture(
        in0: BlsFr,
        in1: BlsFr,
    ) -> (Groth16VerifyingKeyHex, Binary, Vec<String>) {
        let g1 = BlsG1::generator();
        let g2 = BlsG2::generator();

        let tau_alpha = BlsFr::from(11u64);
        let tau_beta = BlsFr::from(13u64);
        let tau_gamma = BlsFr::from(17u64);
        let tau_delta = BlsFr::from(19u64);
        let c0 = BlsFr::from(23u64);
        let c1 = BlsFr::from(29u64);
        let c2 = BlsFr::from(31u64);

        let vk = Groth16VerifyingKeyHex {
            alpha1_hex: bls_g1_hex((g1 * tau_alpha).into_affine()),
            beta2_hex: bls_g2_hex((g2 * tau_beta).into_affine()),
            gamma2_hex: bls_g2_hex((g2 * tau_gamma).into_affine()),
            delta2_hex: bls_g2_hex((g2 * tau_delta).into_affine()),
            ic_hex: vec![
                bls_g1_hex((g1 * c0).into_affine()),
                bls_g1_hex((g1 * c1).into_affine()),
                bls_g1_hex((g1 * c2).into_affine()),
            ],
        };

        let a_scalar = BlsFr::from(37u64);
        let b_scalar = BlsFr::from(41u64);
        let vk_x_scalar = c0 + c1 * in0 + c2 * in1;
        let c_scalar = (a_scalar * b_scalar - tau_alpha * tau_beta - vk_x_scalar * tau_gamma)
            * tau_delta.inverse().unwrap();

        let mut env_bytes = Vec::with_capacity(192);
        (g1 * a_scalar)
            .into_affine()
            .serialize_compressed(&mut env_bytes)
            .unwrap();
        (g2 * b_scalar)
            .into_affine()
            .serialize_compressed(&mut env_bytes)
            .unwrap();
        (g1 * c_scalar)
            .into_affine()
            .serialize_compressed(&mut env_bytes)
            .unwrap();

        (
            vk,
            Binary::from(env_bytes),
            vec![bls_fr_hex(in0), bls_fr_hex(in1)],
        )
    }

    /// Constrói uma prova forjada usando as antigas chaves hardcoded (alpha=2, IC=[3,5,7]).
    fn make_legacy_trapdoor_bls_proof(in0: BlsFr, in1: BlsFr) -> Binary {
        let g1 = BlsG1::generator();
        let g2 = BlsG2::generator();
        let c_scalar = BlsFr::from(13u64);
        let a_scalar = BlsFr::from(2u64)
            + BlsFr::from(3u64)
            + BlsFr::from(5u64) * in0
            + BlsFr::from(7u64) * in1
            + c_scalar;
        let mut out = Vec::with_capacity(192);
        (g1 * a_scalar)
            .into_affine()
            .serialize_compressed(&mut out)
            .unwrap();
        g2.serialize_compressed(&mut out).unwrap();
        (g1 * c_scalar)
            .into_affine()
            .serialize_compressed(&mut out)
            .unwrap();
        Binary::from(out)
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

    fn to_high_s(sig: &[u8]) -> Vec<u8> {
        let secp256k1_n: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c,
            0xd0, 0x36, 0x41, 0x41,
        ];
        let mut out = sig.to_vec();
        let mut borrow = 0u16;
        for i in (0..32).rev() {
            let n_b = secp256k1_n[i] as i16;
            let s_b = out[32 + i] as i16 + borrow as i16;
            if n_b >= s_b {
                out[32 + i] = (n_b - s_b) as u8;
                borrow = 0;
            } else {
                out[32 + i] = (n_b + 256 - s_b) as u8;
                borrow = 1;
            }
        }
        assert!(!is_low_s(&out));
        out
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
                evm_hub_chain_id: EVM_HUB_CHAIN_ID,
                evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
                hub_signer_pubkey: Binary::from(hkey.verifying_key().to_bytes().to_vec()),
                max_tee_age_secs: 3600,
                pinned_tee_measurements_hex: vec![MEASUREMENT_HEX.to_string()],
                authorized_tee_pubkeys_hex: vec![tee_pubkey_hex(&tkey)],
            },
        )
        .unwrap();

        let in0 = BlsFr::from(0x1234_5678u64);
        let in1 = BlsFr::from(42u64);
        let (bls_vk, bls_proof, bls_inputs_hex) = deterministic_bls12_381_fixture(in0, in1);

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
                },
                ProofSchemePolicy {
                    scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                    backend: VerifierBackend::Bls12381Groth16,
                    status: ProofSchemeStatus::Active,
                    sunset_timestamp: 0,
                    requires_tee_co_attestation: true,
                    pinned_image_id_hex: String::new(),
                    verifying_key: Some(bls_vk),
                },
                ProofSchemePolicy {
                    scheme_id: SCHEME_PQ_STARK_HASH.to_string(),
                    backend: VerifierBackend::PqHashStark,
                    status: ProofSchemeStatus::Active,
                    sunset_timestamp: 0,
                    requires_tee_co_attestation: true,
                    pinned_image_id_hex: PQ_IMAGE_HEX.to_string(),
                    verifying_key: None,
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
        .expect("snapshot assinado do hub EVM deve ser sincronizado");

        // Consulta confirma depreciação de BN254 e ativação de BLS12-381.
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

        // 1. Verifica ação co-atestada BLS12-381 Groth16 + TEE com VK fixada pela governança.
        let action_digest = [0x99u8; 32];
        let action_digest_hex = to_hex(&action_digest);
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
                public_inputs_hex: bls_inputs_hex.clone(),
                tee_attestation: Some(bls_tee.clone()),
            },
        )
        .expect("ação co-atestada BLS12-381 deve ser aprovada com VK fixada");

        // 2. Prova forjada com a antiga chave trapdoor hardcoded (alpha=2, IC=[3,5,7]) é rejeitada.
        let forged_trapdoor = make_legacy_trapdoor_bls_proof(in0, in1);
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
                public_inputs_hex: bls_inputs_hex.clone(),
                tee_attestation: Some(forged_tee),
            },
        )
        .unwrap_err();
        assert!(matches!(err_trapdoor, ContractError::InvalidProof { .. }));

        // 3. Adulteração de entrada pública BLS12-381 falha fechado.
        let mut tampered_inputs = bls_inputs_hex.clone();
        tampered_inputs[1] = bls_fr_hex(BlsFr::from(43u64));
        let err_tampered = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bls-1".to_string(),
                proof_scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                action_digest_hex: action_digest_hex.clone(),
                proof_envelope: bls_proof,
                public_inputs_hex: tampered_inputs,
                tee_attestation: Some(bls_tee),
            },
        )
        .unwrap_err();
        assert!(matches!(err_tampered, ContractError::InvalidProof { .. }));

        // 4. PQ-STARK falha fechado com REJECTED_UNSUPPORTED_PROOF_SCHEME mesmo com política ativa e TEE válido.
        let pq_payload = Binary::from(vec![0xaa; 128]);
        let pq_tee = make_tee_envelope(
            &tkey,
            &env.block.chain_id,
            env.contract.address.as_str(),
            SCHEME_PQ_STARK_HASH,
            &action_digest,
            pq_payload.as_slice(),
            env.block.time.seconds(),
        );
        let err_pq = execute(
            deps.as_mut(),
            env,
            info,
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-pq-1".to_string(),
                proof_scheme_id: SCHEME_PQ_STARK_HASH.to_string(),
                action_digest_hex,
                proof_envelope: pq_payload,
                public_inputs_hex: bls_inputs_hex,
                tee_attestation: Some(pq_tee),
            },
        )
        .unwrap_err();
        assert_eq!(
            err_pq,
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
                evm_hub_chain_id: EVM_HUB_CHAIN_ID,
                evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
                hub_signer_pubkey: Binary::from(hkey.verifying_key().to_bytes().to_vec()),
                max_tee_age_secs: 3600,
                pinned_tee_measurements_hex: vec![MEASUREMENT_HEX.to_string()],
                authorized_tee_pubkeys_hex: vec![tee_pubkey_hex(&tkey)],
            },
        )
        .unwrap();

        let in0 = BlsFr::from(7u64);
        let in1 = BlsFr::from(9u64);
        let (bls_vk, bls_proof, bls_inputs_hex) = deterministic_bls12_381_fixture(in0, in1);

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
                verifying_key: Some(bls_vk),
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
        let mut high_s_tee = valid_tee.clone();
        high_s_tee.signature = Binary::from(to_high_s(valid_tee.signature.as_slice()));
        let err_high_s = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bls-registered".to_string(),
                proof_scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                action_digest_hex: action_digest_hex.clone(),
                proof_envelope: bls_proof.clone(),
                public_inputs_hex: bls_inputs_hex.clone(),
                tee_attestation: Some(high_s_tee),
            },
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
        let err_replay_chain = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bls-registered".to_string(),
                proof_scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                action_digest_hex: action_digest_hex.clone(),
                proof_envelope: bls_proof.clone(),
                public_inputs_hex: bls_inputs_hex.clone(),
                tee_attestation: Some(cross_chain_tee),
            },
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
        let err_replay_contract = execute(
            deps.as_mut(),
            env,
            info,
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bls-registered".to_string(),
                proof_scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                action_digest_hex,
                proof_envelope: bls_proof,
                public_inputs_hex: bls_inputs_hex,
                tee_attestation: Some(cross_contract_tee),
            },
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
                evm_hub_chain_id: EVM_HUB_CHAIN_ID,
                evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
                hub_signer_pubkey: Binary::from(hkey.verifying_key().to_bytes().to_vec()),
                max_tee_age_secs: 3600,
                pinned_tee_measurements_hex: vec![MEASUREMENT_HEX.to_string()],
                authorized_tee_pubkeys_hex: vec![tee_pubkey_hex(&tkey)],
            },
        )
        .unwrap();

        let (bls_vk, _, _) = deterministic_bls12_381_fixture(BlsFr::from(1u64), BlsFr::from(2u64));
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
}
