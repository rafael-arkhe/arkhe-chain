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
    decode_hex32, validate_verifying_key, verify_proof_by_backend, verify_tee_co_attestation,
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
                hasher.update([1u8]);
                hasher.update((vk.len() as u64).to_be_bytes());
                hasher.update(vk.as_slice());
            }
            None => {
                hasher.update([0u8]);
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
                validate_verifying_key(&policy.backend, policy.verifying_key.as_ref())?;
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
            if let Some(bound) = MODEL_SCHEMES.may_load(deps.storage, &model_id)? {
                if bound != proof_scheme_id {
                    return Err(ContractError::UnsupportedProofScheme {
                        scheme_id: proof_scheme_id,
                    });
                }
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
    use crate::state::{SCHEME_BLS12_381_GROTH16, SCHEME_PQ_STARK_HASH};
    use crate::verifiers::{derive_co_attestation_report_data, CO_ATTESTATION_DOMAIN};
    use ark_bls12_381::{Bls12_381, Fr as BlsFr, G1Affine as BlsG1, G2Affine as BlsG2};
    use ark_bn254::{Bn254, Fr as BnFr, G1Affine as BnG1, G2Affine as BnG2};
    use ark_ec::{pairing::Pairing, AffineRepr, CurveGroup};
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

    fn to_hex32(bytes: [u8; 32]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn sign_policy_snapshot(key: &EdSigningKey, snapshot: &EvmProofPolicySnapshot) -> Binary {
        let digest = compute_policy_snapshot_digest(snapshot);
        Binary::from(key.sign(&digest).to_bytes().to_vec())
    }

    fn derive_scalar<F: PrimeField>(label: &[u8]) -> F {
        let digest = blake3::hash(label);
        let mut s = F::from_be_bytes_mod_order(digest.as_bytes());
        if s.is_zero() {
            s = F::ONE;
        }
        s
    }

    fn scalar_to_hex32<F: PrimeField>(scalar: F) -> String {
        let bytes = scalar.into_bigint().to_bytes_be();
        let mut out = [0u8; 32];
        let pad = 32usize.saturating_sub(bytes.len());
        out[pad..].copy_from_slice(&bytes[bytes.len().saturating_sub(32)..]);
        to_hex32(out)
    }

    struct TestGroth16Fixture<E: Pairing> {
        vk_bytes: Binary,
        alpha_g1: E::G1Affine,
        beta_g1: E::G1Affine,
        beta_g2: E::G2Affine,
        delta_g1: E::G1Affine,
        delta_g2: E::G2Affine,
        tau: E::ScalarField,
        l3_g1: E::G1Affine,
        l4_g1: E::G1Affine,
        h0_g1: E::G1Affine,
    }

    /// Setup Groth16 real para o circuito R1CS de 2 restrições:
    ///   (1) w1 * w2 = x0
    ///   (2) (w1 + w2) * 1 = x1
    /// com entradas públicas `(x0, x1)` e testemunha privada `(w1, w2)`.
    fn setup_real_groth16_circuit<E: Pairing>(domain_tag: &str) -> TestGroth16Fixture<E> {
        let tau: E::ScalarField = derive_scalar(format!("{domain_tag}:tau").as_bytes());
        let alpha: E::ScalarField = derive_scalar(format!("{domain_tag}:alpha").as_bytes());
        let beta: E::ScalarField = derive_scalar(format!("{domain_tag}:beta").as_bytes());
        let gamma: E::ScalarField = derive_scalar(format!("{domain_tag}:gamma").as_bytes());
        let delta: E::ScalarField = derive_scalar(format!("{domain_tag}:delta").as_bytes());

        let one = E::ScalarField::ONE;
        let two = one + one;
        let l1 = two - tau; // L_1(tau)
        let l2 = tau - one; // L_2(tau)
        let t_tau = (tau - one) * (tau - two);

        let inv_gamma = gamma.inverse().unwrap();
        let inv_delta = delta.inverse().unwrap();

        let g1 = E::G1Affine::generator().into_group();
        let g2 = E::G2Affine::generator().into_group();

        let alpha_g1 = (g1 * alpha).into_affine();
        let beta_g1 = (g1 * beta).into_affine();
        let beta_g2 = (g2 * beta).into_affine();
        let gamma_g2 = (g2 * gamma).into_affine();
        let delta_g1 = (g1 * delta).into_affine();
        let delta_g2 = (g2 * delta).into_affine();

        // IC[0..3] para (1, x0, x1)
        let ic0 = (g1 * ((alpha * l2) * inv_gamma)).into_affine();
        let ic1 = (g1 * (l1 * inv_gamma)).into_affine();
        let ic2 = (g1 * (l2 * inv_gamma)).into_affine();

        // Consultas de testemunha privada L_3 (w1) e L_4 (w2)
        let l3_g1 = (g1 * (beta * inv_delta)).into_affine();
        let l4_g1 = (g1 * ((beta * l2 + alpha * l1) * inv_delta)).into_affine();
        let h0_g1 = (g1 * (t_tau * inv_delta)).into_affine();

        let mut vk_raw = Vec::new();
        alpha_g1.serialize_compressed(&mut vk_raw).unwrap();
        beta_g2.serialize_compressed(&mut vk_raw).unwrap();
        gamma_g2.serialize_compressed(&mut vk_raw).unwrap();
        delta_g2.serialize_compressed(&mut vk_raw).unwrap();
        vk_raw.extend_from_slice(&3u32.to_be_bytes());
        ic0.serialize_compressed(&mut vk_raw).unwrap();
        ic1.serialize_compressed(&mut vk_raw).unwrap();
        ic2.serialize_compressed(&mut vk_raw).unwrap();

        TestGroth16Fixture {
            vk_bytes: Binary::from(vk_raw),
            alpha_g1,
            beta_g1,
            beta_g2,
            delta_g1,
            delta_g2,
            tau,
            l3_g1,
            l4_g1,
            h0_g1,
        }
    }

    fn prove_real_groth16<E: Pairing>(
        fixture: &TestGroth16Fixture<E>,
        w1: E::ScalarField,
        w2: E::ScalarField,
        blinding_tag: &str,
    ) -> (Binary, Vec<String>) {
        let one = E::ScalarField::ONE;
        let two = one + one;
        let x0 = w1 * w2;
        let x1 = w1 + w2;

        let l1 = two - fixture.tau;
        let l2 = fixture.tau - one;
        let a_tau = w1 + w2 * l2;
        let b_tau = l2 + w2 * l1;
        let h_const = w2 * (one - w2);

        let r: E::ScalarField = derive_scalar(format!("{blinding_tag}:r").as_bytes());
        let s: E::ScalarField = derive_scalar(format!("{blinding_tag}:s").as_bytes());

        let g1 = E::G1Affine::generator().into_group();
        let g2 = E::G2Affine::generator().into_group();

        let a_proj = fixture.alpha_g1.into_group() + g1 * a_tau + fixture.delta_g1.into_group() * r;
        let b_g1_proj =
            fixture.beta_g1.into_group() + g1 * b_tau + fixture.delta_g1.into_group() * s;
        let b_g2_proj =
            fixture.beta_g2.into_group() + g2 * b_tau + fixture.delta_g2.into_group() * s;
        let c_proj = fixture.l3_g1.into_group() * w1
            + fixture.l4_g1.into_group() * w2
            + fixture.h0_g1.into_group() * h_const
            + a_proj * s
            + b_g1_proj * r
            - fixture.delta_g1.into_group() * (r * s);

        let mut proof_raw = Vec::new();
        a_proj
            .into_affine()
            .serialize_compressed(&mut proof_raw)
            .unwrap();
        b_g2_proj
            .into_affine()
            .serialize_compressed(&mut proof_raw)
            .unwrap();
        c_proj
            .into_affine()
            .serialize_compressed(&mut proof_raw)
            .unwrap();

        (
            Binary::from(proof_raw),
            vec![scalar_to_hex32(x0), scalar_to_hex32(x1)],
        )
    }

    fn make_tee_envelope(
        sk: &SigningKey,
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
    fn signed_evm_policy_snapshot_syncs_and_verifies_real_groth16_and_fails_closed_pq_stark() {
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

        let bn_fixture = setup_real_groth16_circuit::<Bn254>("arkhe-bn254-ceremony-v1");
        let bls_fixture = setup_real_groth16_circuit::<Bls12_381>("arkhe-bls12-381-ceremony-v1");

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
                    status: ProofSchemeStatus::Active,
                    sunset_timestamp: 1_800_086_400,
                    requires_tee_co_attestation: true,
                    pinned_image_id_hex: String::new(),
                    verifying_key: Some(bn_fixture.vk_bytes.clone()),
                },
                ProofSchemePolicy {
                    scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                    backend: VerifierBackend::Bls12381Groth16,
                    status: ProofSchemeStatus::Active,
                    sunset_timestamp: 0,
                    requires_tee_co_attestation: true,
                    pinned_image_id_hex: String::new(),
                    verifying_key: Some(bls_fixture.vk_bytes.clone()),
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
                signature: sign_policy_snapshot(&hkey, &snap),
                snapshot: snap,
            },
        )
        .expect("snapshot assinado do hub EVM deve ser sincronizado");

        let action_digest = [0x55u8; 32];
        let (bn_proof, bn_inputs) = prove_real_groth16::<Bn254>(
            &bn_fixture,
            BnFr::from(7u64),
            BnFr::from(11u64),
            "bn254-proof-1",
        );
        let bn_tee = make_tee_envelope(
            &tkey,
            SCHEME_BN254_GROTH16,
            &action_digest,
            bn_proof.as_slice(),
            env.block.time.seconds(),
        );

        // Sem TEE falha fechado com MissingTeeAttestation.
        let err = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bn254".into(),
                proof_scheme_id: SCHEME_BN254_GROTH16.into(),
                action_digest_hex: to_hex32(action_digest),
                proof_envelope: bn_proof.clone(),
                public_inputs_hex: bn_inputs.clone(),
                tee_attestation: None,
            },
        )
        .unwrap_err();
        assert_eq!(err, ContractError::MissingTeeAttestation {});

        // Com prova Groth16 BN254 real + TEE aprova.
        execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bn254".into(),
                proof_scheme_id: SCHEME_BN254_GROTH16.into(),
                action_digest_hex: to_hex32(action_digest),
                proof_envelope: bn_proof.clone(),
                public_inputs_hex: bn_inputs.clone(),
                tee_attestation: Some(bn_tee.clone()),
            },
        )
        .expect("prova Groth16 BN254 real + TEE deve ser aprovada");

        // Cutover para BLS12-381 com prova Groth16 real + TEE aprova.
        let (bls_proof, bls_inputs) = prove_real_groth16::<Bls12_381>(
            &bls_fixture,
            BlsFr::from(13u64),
            BlsFr::from(19u64),
            "bls12-proof-1",
        );
        let bls_tee = make_tee_envelope(
            &tkey,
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
                model_id: "model-bls12".into(),
                proof_scheme_id: SCHEME_BLS12_381_GROTH16.into(),
                action_digest_hex: to_hex32(action_digest),
                proof_envelope: bls_proof,
                public_inputs_hex: bls_inputs.clone(),
                tee_attestation: Some(bls_tee),
            },
        )
        .expect("prova Groth16 BLS12-381 real + TEE deve ser aprovada");

        // PQ STARK falha fechado com UnsupportedProofScheme mesmo com política ativa e TEE válido.
        let pq_dummy = Binary::from(vec![0x11u8; 128]);
        let pq_tee = make_tee_envelope(
            &tkey,
            SCHEME_PQ_STARK_HASH,
            &action_digest,
            pq_dummy.as_slice(),
            env.block.time.seconds(),
        );
        let pq_err = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-pq-1".into(),
                proof_scheme_id: SCHEME_PQ_STARK_HASH.into(),
                action_digest_hex: to_hex32(action_digest),
                proof_envelope: pq_dummy,
                public_inputs_hex: bls_inputs,
                tee_attestation: Some(pq_tee),
            },
        )
        .unwrap_err();
        assert_eq!(
            pq_err,
            ContractError::UnsupportedProofScheme {
                scheme_id: SCHEME_PQ_STARK_HASH.into()
            }
        );

        // Após sunset de BN254, consulta e submissão BN254 falham fechadas com DeprecatedProofScheme.
        env.block.time = Timestamp::from_seconds(1_800_086_400);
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

        let err = execute(
            deps.as_mut(),
            env,
            info,
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bn254".into(),
                proof_scheme_id: SCHEME_BN254_GROTH16.into(),
                action_digest_hex: to_hex32(action_digest),
                proof_envelope: bn_proof,
                public_inputs_hex: bn_inputs,
                tee_attestation: Some(bn_tee),
            },
        )
        .unwrap_err();
        assert_eq!(
            err,
            ContractError::DeprecatedProofScheme {
                scheme_id: SCHEME_BN254_GROTH16.into()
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

        let bn_fixture = setup_real_groth16_circuit::<Bn254>("arkhe-bn254-domain-check");
        let bls_fixture = setup_real_groth16_circuit::<Bls12_381>("arkhe-bls12-domain-check");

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
                verifying_key: Some(bls_fixture.vk_bytes.clone()),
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
            verifying_key: Some(bn_fixture.vk_bytes),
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
    fn sync_policy_snapshot_rejects_missing_empty_identity_and_degenerate_vks() {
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

        let make_snap = |policy: ProofSchemePolicy| EvmProofPolicySnapshot {
            evm_hub_chain_id: EVM_HUB_CHAIN_ID,
            evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
            target_chain_id: env.block.chain_id.clone(),
            snapshot_nonce: 1,
            issued_at: env.block.time.seconds(),
            expires_at: env.block.time.seconds() + 3600,
            scheme_policies: vec![policy],
            model_bindings: vec![],
        };

        // 1. VK ausente e vazia para BN254 e BLS12-381 devem falhar.
        for (scheme_id, backend) in [
            (SCHEME_BN254_GROTH16, VerifierBackend::Bn254Groth16),
            (SCHEME_BLS12_381_GROTH16, VerifierBackend::Bls12381Groth16),
        ] {
            let snap_none = make_snap(ProofSchemePolicy {
                scheme_id: scheme_id.into(),
                backend: backend.clone(),
                status: ProofSchemeStatus::Active,
                sunset_timestamp: 0,
                requires_tee_co_attestation: true,
                pinned_image_id_hex: String::new(),
                verifying_key: None,
            });
            let err = execute(
                deps.as_mut(),
                env.clone(),
                info.clone(),
                ExecuteMsg::SyncProofPolicySnapshot {
                    signature: sign_policy_snapshot(&hkey, &snap_none),
                    snapshot: snap_none,
                },
            )
            .unwrap_err();
            assert!(matches!(err, ContractError::InvalidVerifyingKey { .. }));

            let snap_empty = make_snap(ProofSchemePolicy {
                scheme_id: scheme_id.into(),
                backend,
                status: ProofSchemeStatus::Active,
                sunset_timestamp: 0,
                requires_tee_co_attestation: true,
                pinned_image_id_hex: String::new(),
                verifying_key: Some(Binary::default()),
            });
            let err_empty = execute(
                deps.as_mut(),
                env.clone(),
                info.clone(),
                ExecuteMsg::SyncProofPolicySnapshot {
                    signature: sign_policy_snapshot(&hkey, &snap_empty),
                    snapshot: snap_empty,
                },
            )
            .unwrap_err();
            assert!(matches!(
                err_empty,
                ContractError::InvalidVerifyingKey { .. }
            ));
        }

        // 3. VK degenerada (beta == gamma == delta == G2) deve ser rejeitada.
        let mut deg_vk = Vec::new();
        let g1 = BnG1::generator();
        let g2 = BnG2::generator();
        g1.serialize_compressed(&mut deg_vk).unwrap();
        g2.serialize_compressed(&mut deg_vk).unwrap();
        g2.serialize_compressed(&mut deg_vk).unwrap();
        g2.serialize_compressed(&mut deg_vk).unwrap();
        deg_vk.extend_from_slice(&3u32.to_be_bytes());
        g1.serialize_compressed(&mut deg_vk).unwrap();
        g1.serialize_compressed(&mut deg_vk).unwrap();
        g1.serialize_compressed(&mut deg_vk).unwrap();

        let snap_deg = make_snap(ProofSchemePolicy {
            scheme_id: SCHEME_BN254_GROTH16.into(),
            backend: VerifierBackend::Bn254Groth16,
            status: ProofSchemeStatus::Active,
            sunset_timestamp: 0,
            requires_tee_co_attestation: true,
            pinned_image_id_hex: String::new(),
            verifying_key: Some(Binary::from(deg_vk)),
        });
        let err_deg = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::SyncProofPolicySnapshot {
                signature: sign_policy_snapshot(&hkey, &snap_deg),
                snapshot: snap_deg,
            },
        )
        .unwrap_err();
        assert!(matches!(err_deg, ContractError::InvalidVerifyingKey { .. }));

        // 4. VK com ponto identidade (alpha = 0) deve ser rejeitada.
        let mut id_vk = Vec::new();
        let bls_g1 = BlsG1::generator();
        let bls_g2 = BlsG2::generator().into_group();
        BlsG1::zero().serialize_compressed(&mut id_vk).unwrap();
        (bls_g2 * BlsFr::from(2u64))
            .into_affine()
            .serialize_compressed(&mut id_vk)
            .unwrap();
        (bls_g2 * BlsFr::from(3u64))
            .into_affine()
            .serialize_compressed(&mut id_vk)
            .unwrap();
        (bls_g2 * BlsFr::from(5u64))
            .into_affine()
            .serialize_compressed(&mut id_vk)
            .unwrap();
        id_vk.extend_from_slice(&2u32.to_be_bytes());
        bls_g1.serialize_compressed(&mut id_vk).unwrap();
        bls_g1.serialize_compressed(&mut id_vk).unwrap();

        let snap_id = make_snap(ProofSchemePolicy {
            scheme_id: SCHEME_BLS12_381_GROTH16.into(),
            backend: VerifierBackend::Bls12381Groth16,
            status: ProofSchemeStatus::Active,
            sunset_timestamp: 0,
            requires_tee_co_attestation: true,
            pinned_image_id_hex: String::new(),
            verifying_key: Some(Binary::from(id_vk)),
        });
        let err_id = execute(
            deps.as_mut(),
            env,
            info,
            ExecuteMsg::SyncProofPolicySnapshot {
                signature: sign_policy_snapshot(&hkey, &snap_id),
                snapshot: snap_id,
            },
        )
        .unwrap_err();
        assert!(matches!(err_id, ContractError::InvalidVerifyingKey { .. }));
    }

    #[test]
    fn rejects_forged_trapdoor_proofs_and_altered_public_inputs() {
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

        let bn_fixture = setup_real_groth16_circuit::<Bn254>("arkhe-bn254-ceremony-v2");
        let bls_fixture = setup_real_groth16_circuit::<Bls12_381>("arkhe-bls12-381-ceremony-v2");

        let snap = EvmProofPolicySnapshot {
            evm_hub_chain_id: EVM_HUB_CHAIN_ID,
            evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
            target_chain_id: env.block.chain_id.clone(),
            snapshot_nonce: 1,
            issued_at: env.block.time.seconds(),
            expires_at: env.block.time.seconds() + 3600,
            scheme_policies: vec![
                ProofSchemePolicy {
                    scheme_id: SCHEME_BN254_GROTH16.into(),
                    backend: VerifierBackend::Bn254Groth16,
                    status: ProofSchemeStatus::Active,
                    sunset_timestamp: 0,
                    requires_tee_co_attestation: true,
                    pinned_image_id_hex: String::new(),
                    verifying_key: Some(bn_fixture.vk_bytes.clone()),
                },
                ProofSchemePolicy {
                    scheme_id: SCHEME_BLS12_381_GROTH16.into(),
                    backend: VerifierBackend::Bls12381Groth16,
                    status: ProofSchemeStatus::Active,
                    sunset_timestamp: 0,
                    requires_tee_co_attestation: true,
                    pinned_image_id_hex: String::new(),
                    verifying_key: Some(bls_fixture.vk_bytes.clone()),
                },
            ],
            model_bindings: vec![],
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

        let action_digest = [0x99u8; 32];

        // 1. Prova forjada usando o antigo trapdoor (2, 3, 5, 7) deve falhar em BN254.
        let x0 = [0x01u8; 32];
        let x1 = [0x02u8; 32];
        let f0 = BnFr::from_be_bytes_mod_order(&x0);
        let f1 = BnFr::from_be_bytes_mod_order(&x1);
        let forged_a = (BnG1::generator().into_group()
            * (BnFr::from(5u64)
                + BnFr::from(5u64) * f0
                + BnFr::from(7u64) * f1
                + BnFr::from(13u64)))
        .into_affine();
        let forged_c = (BnG1::generator().into_group() * BnFr::from(13u64)).into_affine();
        let mut forged_bn = Vec::with_capacity(128);
        forged_a.serialize_compressed(&mut forged_bn).unwrap();
        BnG2::generator()
            .serialize_compressed(&mut forged_bn)
            .unwrap();
        forged_c.serialize_compressed(&mut forged_bn).unwrap();
        let forged_bn_bin = Binary::from(forged_bn);
        let forged_bn_tee = make_tee_envelope(
            &tkey,
            SCHEME_BN254_GROTH16,
            &action_digest,
            forged_bn_bin.as_slice(),
            1_800_000_000,
        );

        let err = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bn254".into(),
                proof_scheme_id: SCHEME_BN254_GROTH16.into(),
                action_digest_hex: to_hex32(action_digest),
                proof_envelope: forged_bn_bin,
                public_inputs_hex: vec![to_hex32(x0), to_hex32(x1)],
                tee_attestation: Some(forged_bn_tee),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::InvalidProof { .. }));

        // 2. Prova BLS12-381 válida com entrada pública adulterada deve falhar.
        let (bls_proof, mut bls_inputs) = prove_real_groth16::<Bls12_381>(
            &bls_fixture,
            BlsFr::from(5u64),
            BlsFr::from(9u64),
            "bls12-proof-tamper",
        );
        bls_inputs[0] = scalar_to_hex32(BlsFr::from(999u64));
        let bls_tee = make_tee_envelope(
            &tkey,
            SCHEME_BLS12_381_GROTH16,
            &action_digest,
            bls_proof.as_slice(),
            1_800_000_000,
        );
        let err = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bls12".into(),
                proof_scheme_id: SCHEME_BLS12_381_GROTH16.into(),
                action_digest_hex: to_hex32(action_digest),
                proof_envelope: bls_proof.clone(),
                public_inputs_hex: bls_inputs,
                tee_attestation: Some(bls_tee.clone()),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::InvalidProof { .. }));

        // 3. Entrada pública >= módulo escalar Fr de BLS12-381 deve falhar (sem wrap silencioso).
        let err_overflow = execute(
            deps.as_mut(),
            env,
            info,
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bls12".into(),
                proof_scheme_id: SCHEME_BLS12_381_GROTH16.into(),
                action_digest_hex: to_hex32(action_digest),
                proof_envelope: bls_proof,
                public_inputs_hex: vec![
                    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".into(),
                    scalar_to_hex32(BlsFr::from(14u64)),
                ],
                tee_attestation: Some(bls_tee),
            },
        )
        .unwrap_err();
        assert!(matches!(err_overflow, ContractError::InvalidProof { .. }));
    }
}
