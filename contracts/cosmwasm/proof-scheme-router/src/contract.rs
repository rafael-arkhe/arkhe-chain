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
use crate::verifiers::{decode_hex32, verify_proof_by_backend, verify_tee_co_attestation};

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
        if let Some(vk) = &p.groth16_vk {
            hasher.update(b"|vk:");
            hasher.update(vk.alpha_g1.as_slice());
            hasher.update(vk.beta_g2.as_slice());
            hasher.update(vk.gamma_g2.as_slice());
            hasher.update(vk.delta_g2.as_slice());
            hasher.update((vk.ic.len() as u64).to_be_bytes());
            for ic_pt in &vk.ic {
                hasher.update(ic_pt.as_slice());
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
                .ok_or_else(|| ContractError::UnsupportedProofScheme {
                    scheme_id: format!("unregistered_model:{model_id}"),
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
    use crate::state::{
        Groth16VerifyingKey, StarkParams, SCHEME_BLS12_381_GROTH16, SCHEME_PQ_STARK_HASH,
    };
    use crate::verifiers::{
        derive_co_attestation_report_data, is_low_s, test_prover::prove_pq_stark_fri,
        CO_ATTESTATION_DOMAIN, SECP256K1_N,
    };
    use ark_bls12_381::{Fr as BlsFr, G1Affine as BlsG1, G2Affine as BlsG2};
    use ark_ec::{AffineRepr, CurveGroup};
    use ark_ff::Field;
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
        let mut h = Sha256::new();
        h.update(CO_ATTESTATION_DOMAIN);
        h.update(b"|");
        h.update(chain_id.as_bytes());
        h.update(b"|");
        h.update(contract_addr.as_bytes());
        h.update(b"|");
        h.update(MEASUREMENT_HEX.as_bytes());
        h.update(report_data);
        h.update(issued_at.to_be_bytes());
        let signing_digest: [u8; 32] = h.finalize().into();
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
                    groth16_vk: None,
                    stark_params: None,
                },
                ProofSchemePolicy {
                    scheme_id: SCHEME_PQ_STARK_HASH.to_string(),
                    backend: VerifierBackend::PqHashStark,
                    status: ProofSchemeStatus::Active,
                    sunset_timestamp: 0,
                    requires_tee_co_attestation: true,
                    pinned_image_id_hex: PQ_IMAGE_HEX.to_string(),
                    groth16_vk: None,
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

        // Verifica ação co-atestada PQ STARK + TEE com política espelhada.
        let inp0 = [0x12u8; 32];
        let inp1 = [0x34u8; 32];
        let pq_proof = make_pq_proof(&[inp0, inp1]);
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

        execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-pq-1".to_string(),
                proof_scheme_id: SCHEME_PQ_STARK_HASH.to_string(),
                action_digest_hex: action_digest.iter().map(|b| format!("{b:02x}")).collect(),
                proof_envelope: pq_proof.clone(),
                public_inputs_hex: vec![
                    inp0.iter().map(|b| format!("{b:02x}")).collect(),
                    inp1.iter().map(|b| format!("{b:02x}")).collect(),
                ],
                tee_attestation: Some(tee.clone()),
            },
        )
        .expect("ação co-atestada PQ STARK deve ser aprovada sob política espelhada");

        // Teste de costura: adulteração de 1 bit no envelope deve falhar fechado.
        let mut tampered_pq = pq_proof.to_vec();
        tampered_pq[0] ^= 0x01;
        let err_tampered = execute(
            deps.as_mut(),
            env,
            info,
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-pq-1".to_string(),
                proof_scheme_id: SCHEME_PQ_STARK_HASH.to_string(),
                action_digest_hex: action_digest.iter().map(|b| format!("{b:02x}")).collect(),
                proof_envelope: Binary::from(tampered_pq),
                public_inputs_hex: vec![
                    inp0.iter().map(|b| format!("{b:02x}")).collect(),
                    inp1.iter().map(|b| format!("{b:02x}")).collect(),
                ],
                tee_attestation: Some(tee),
            },
        )
        .unwrap_err();
        assert!(matches!(err_tampered, ContractError::InvalidProof { .. }));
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
                groth16_vk: None,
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
            groth16_vk: None,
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
                    groth16_vk: Some(bls_vk),
                    stark_params: None,
                },
                ProofSchemePolicy {
                    scheme_id: SCHEME_PQ_STARK_HASH.to_string(),
                    backend: VerifierBackend::PqHashStark,
                    status: ProofSchemeStatus::Active,
                    sunset_timestamp: 0,
                    requires_tee_co_attestation: true,
                    pinned_image_id_hex: PQ_IMAGE_HEX.to_string(),
                    groth16_vk: None,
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
            ContractError::UnsupportedProofScheme { .. }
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
        assert!(matches!(
            err_high_s,
            ContractError::InvalidTeeAttestation { ref reason } if reason.contains("low-s")
        ));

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
