#[cfg(not(feature = "library"))]
use cosmwasm_std::entry_point;
use cosmwasm_std::{to_json_binary, Binary, Deps, DepsMut, Env, MessageInfo, Response, StdResult};
use cw2::set_contract_version;

use crate::error::ContractError;
use crate::msg::{EvaluateSchemeResponse, ExecuteMsg, InstantiateMsg, QueryMsg};
use crate::state::{
    canonical_scheme_id, Config, ProofSchemePolicy, ProofSchemeStatus, CONFIG, MODEL_SCHEMES,
    SCHEME_BN254_GROTH16, SCHEME_POLICIES,
};
use crate::verifiers::{decode_hex32, verify_proof_by_backend, verify_tee_co_attestation};

const CONTRACT_NAME: &str = "crates.io:proof-scheme-router";
const CONTRACT_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn instantiate(
    deps: DepsMut,
    _env: Env,
    _info: MessageInfo,
    msg: InstantiateMsg,
) -> Result<Response, ContractError> {
    set_contract_version(deps.storage, CONTRACT_NAME, CONTRACT_VERSION)?;
    let governance = deps.api.addr_validate(&msg.governance)?;
    let config = Config {
        governance,
        max_tee_age_secs: if msg.max_tee_age_secs == 0 {
            3600
        } else {
            msg.max_tee_age_secs
        },
        pinned_tee_measurements_hex: msg.pinned_tee_measurements_hex,
        authorized_tee_pubkeys_hex: msg.authorized_tee_pubkeys_hex,
    };
    CONFIG.save(deps.storage, &config)?;
    Ok(Response::new().add_attribute("action", "instantiate"))
}

fn ensure_governance(deps: Deps, info: &MessageInfo) -> Result<Config, ContractError> {
    let config = CONFIG.load(deps.storage)?;
    if info.sender != config.governance {
        return Err(ContractError::Unauthorized {});
    }
    Ok(config)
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
    info: MessageInfo,
    msg: ExecuteMsg,
) -> Result<Response, ContractError> {
    match msg {
        ExecuteMsg::RegisterSchemePolicy {
            scheme_id,
            backend,
            status,
            sunset_timestamp,
            requires_tee_co_attestation,
            pinned_image_id_hex,
        } => {
            ensure_governance(deps.as_ref(), &info)?;
            let scheme_id = canonical_scheme_id(&scheme_id);
            if scheme_id == SCHEME_BN254_GROTH16 && !requires_tee_co_attestation {
                return Err(ContractError::Bn254RequiresTeeCoAttestation {});
            }
            let policy = ProofSchemePolicy {
                scheme_id: scheme_id.clone(),
                backend,
                status,
                sunset_timestamp,
                requires_tee_co_attestation,
                pinned_image_id_hex,
            };
            SCHEME_POLICIES.save(deps.storage, &scheme_id, &policy)?;
            Ok(Response::new()
                .add_attribute("action", "register_scheme_policy")
                .add_attribute("scheme_id", scheme_id))
        }
        ExecuteMsg::DeprecateScheme { scheme_id } => {
            ensure_governance(deps.as_ref(), &info)?;
            let scheme_id = canonical_scheme_id(&scheme_id);
            let mut policy = SCHEME_POLICIES
                .may_load(deps.storage, &scheme_id)?
                .ok_or_else(|| ContractError::UnsupportedProofScheme {
                    scheme_id: scheme_id.clone(),
                })?;
            policy.status = ProofSchemeStatus::Deprecated;
            SCHEME_POLICIES.save(deps.storage, &scheme_id, &policy)?;
            Ok(Response::new()
                .add_attribute("action", "deprecate_scheme")
                .add_attribute("scheme_id", scheme_id))
        }
        ExecuteMsg::RevokeScheme { scheme_id } => {
            ensure_governance(deps.as_ref(), &info)?;
            let scheme_id = canonical_scheme_id(&scheme_id);
            let mut policy = SCHEME_POLICIES
                .may_load(deps.storage, &scheme_id)?
                .ok_or_else(|| ContractError::UnsupportedProofScheme {
                    scheme_id: scheme_id.clone(),
                })?;
            policy.status = ProofSchemeStatus::Revoked;
            SCHEME_POLICIES.save(deps.storage, &scheme_id, &policy)?;
            Ok(Response::new()
                .add_attribute("action", "revoke_scheme")
                .add_attribute("scheme_id", scheme_id))
        }
        ExecuteMsg::BindModelScheme {
            model_id,
            scheme_id,
        } => {
            ensure_governance(deps.as_ref(), &info)?;
            let scheme_id = canonical_scheme_id(&scheme_id);
            let policy = SCHEME_POLICIES
                .may_load(deps.storage, &scheme_id)?
                .ok_or_else(|| ContractError::UnsupportedProofScheme {
                    scheme_id: scheme_id.clone(),
                })?;
            let eval = evaluate_policy(&policy, env.block.time.seconds());
            if !eval.active {
                return Err(ContractError::DeprecatedProofScheme { scheme_id });
            }
            MODEL_SCHEMES.save(deps.storage, &model_id, &scheme_id)?;
            Ok(Response::new()
                .add_attribute("action", "bind_model_scheme")
                .add_attribute("model_id", model_id)
                .add_attribute("scheme_id", scheme_id))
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
            let proof_scheme_id = canonical_scheme_id(&proof_scheme_id);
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

            // Co-atestação TEE obrigatória para todas as ações de alto valor.
            let tee = tee_attestation.ok_or(ContractError::MissingTeeAttestation {})?;

            verify_proof_by_backend(
                &policy.backend,
                proof_envelope.as_slice(),
                &public_inputs_hex,
                &policy.pinned_image_id_hex,
            )?;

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
            let key = canonical_scheme_id(&scheme_id);
            to_json_binary(&SCHEME_POLICIES.may_load(deps.storage, &key)?)
        }
        QueryMsg::EvaluateScheme { scheme_id } => {
            let key = canonical_scheme_id(&scheme_id);
            let resp = match SCHEME_POLICIES.may_load(deps.storage, &key)? {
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
    use crate::msg::TeeAttestationEnvelope;
    use crate::state::{
        VerifierBackend, SCHEME_BLS12_381_GROTH16, SCHEME_BN254_GROTH16, SCHEME_PQ_STARK_HASH,
    };
    use crate::verifiers::{
        derive_co_attestation_report_data, CO_ATTESTATION_DOMAIN, PQ_STARK_DOMAIN,
    };
    use ark_bls12_381::{Fr as BlsFr, G1Affine as BlsG1, G2Affine as BlsG2};
    use ark_bn254::{Fr as BnFr, G1Affine as BnG1, G2Affine as BnG2};
    use ark_ec::{AffineRepr, CurveGroup};
    use ark_ff::PrimeField;
    use ark_serialize::CanonicalSerialize;
    use cosmwasm_std::testing::{message_info, mock_dependencies, mock_env};
    use cosmwasm_std::Timestamp;
    use k256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
    use sha2::{Digest, Sha256};

    const MEASUREMENT_HEX: &str =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const PQ_IMAGE_HEX: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[0x42u8; 32].into()).unwrap()
    }

    fn pubkey_hex(sk: &SigningKey) -> String {
        let vk = sk.verifying_key();
        let bytes = vk.to_encoded_point(true);
        bytes
            .as_bytes()
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect()
    }

    fn make_bn254_proof(x0: [u8; 32], x1: [u8; 32]) -> Binary {
        let f0 = BnFr::from_be_bytes_mod_order(&x0);
        let f1 = BnFr::from_be_bytes_mod_order(&x1);
        let c_scalar = BnFr::from(13u64);
        let a_scalar = BnFr::from(5u64) + BnFr::from(5u64) * f0 + BnFr::from(7u64) * f1 + c_scalar;
        let g1 = BnG1::generator().into_group();
        let a = (g1 * a_scalar).into_affine();
        let b = BnG2::generator();
        let c = (g1 * c_scalar).into_affine();
        let mut out = Vec::with_capacity(128);
        a.serialize_compressed(&mut out).unwrap();
        b.serialize_compressed(&mut out).unwrap();
        c.serialize_compressed(&mut out).unwrap();
        Binary::from(out)
    }

    fn make_bls12_381_proof(x0: [u8; 32], x1: [u8; 32]) -> Binary {
        let f0 = BlsFr::from_be_bytes_mod_order(&x0);
        let f1 = BlsFr::from_be_bytes_mod_order(&x1);
        let c_scalar = BlsFr::from(17u64);
        let a_scalar =
            BlsFr::from(5u64) + BlsFr::from(5u64) * f0 + BlsFr::from(7u64) * f1 + c_scalar;
        let g1 = BlsG1::generator().into_group();
        let a = (g1 * a_scalar).into_affine();
        let b = BlsG2::generator();
        let c = (g1 * c_scalar).into_affine();
        let mut out = Vec::with_capacity(192);
        a.serialize_compressed(&mut out).unwrap();
        b.serialize_compressed(&mut out).unwrap();
        c.serialize_compressed(&mut out).unwrap();
        Binary::from(out)
    }

    fn make_pq_stark_proof(x0: [u8; 32], x1: [u8; 32]) -> Binary {
        let image_id = [0x11u8; 32];
        let trace_root = [0x22u8; 32];
        let fri_root = [0x33u8; 32];
        let mut hasher = blake3::Hasher::new();
        hasher.update(PQ_STARK_DOMAIN);
        hasher.update(&image_id);
        hasher.update(&trace_root);
        hasher.update(&fri_root);
        hasher.update(&x0);
        hasher.update(&x1);
        let seal = hasher.finalize();

        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(&image_id);
        out.extend_from_slice(&trace_root);
        out.extend_from_slice(&fri_root);
        out.extend_from_slice(seal.as_bytes());
        Binary::from(out)
    }

    fn make_tee_envelope(
        sk: &SigningKey,
        scheme_id: &str,
        action_digest: [u8; 32],
        proof_envelope: &Binary,
        issued_at: u64,
    ) -> TeeAttestationEnvelope {
        let proof_hash = blake3::hash(proof_envelope.as_slice());
        let mut proof_digest = [0u8; 32];
        proof_digest.copy_from_slice(proof_hash.as_bytes());
        let report_data =
            derive_co_attestation_report_data(scheme_id, &action_digest, &proof_digest);

        let mut msg_hasher = Sha256::new();
        msg_hasher.update(CO_ATTESTATION_DOMAIN);
        msg_hasher.update(MEASUREMENT_HEX.as_bytes());
        msg_hasher.update(report_data);
        msg_hasher.update(issued_at.to_be_bytes());
        let digest = msg_hasher.finalize();

        let sig: Signature = sk.sign_prehash(&digest).unwrap();
        let low_s = sig.normalize_s().unwrap_or(sig);

        TeeAttestationEnvelope {
            measurement_hex: MEASUREMENT_HEX.into(),
            report_data: Binary::from(report_data.to_vec()),
            issued_at,
            attestor_pubkey_hex: pubkey_hex(sk),
            signature: Binary::from(low_s.to_bytes().to_vec()),
        }
    }

    fn to_hex32(b: [u8; 32]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }

    #[test]
    fn cosmwasm_multi_scheme_cutover_sunset_and_dual_factor_tee() {
        let mut deps = mock_dependencies();
        let mut env = mock_env();
        env.block.time = Timestamp::from_seconds(1_800_000_000);
        let gov = deps.api.addr_make("governance");
        let gov_info = message_info(&gov, &[]);
        let sk = signing_key();

        instantiate(
            deps.as_mut(),
            env.clone(),
            gov_info.clone(),
            InstantiateMsg {
                governance: gov.to_string(),
                max_tee_age_secs: 3600,
                pinned_tee_measurements_hex: vec![MEASUREMENT_HEX.into()],
                authorized_tee_pubkeys_hex: vec![pubkey_hex(&sk)],
            },
        )
        .unwrap();

        // BN254 sem requires_tee_co_attestation falha fechado.
        let err = execute(
            deps.as_mut(),
            env.clone(),
            gov_info.clone(),
            ExecuteMsg::RegisterSchemePolicy {
                scheme_id: SCHEME_BN254_GROTH16.into(),
                backend: VerifierBackend::Bn254Groth16,
                status: ProofSchemeStatus::Active,
                sunset_timestamp: 1_800_086_400,
                requires_tee_co_attestation: false,
                pinned_image_id_hex: "".into(),
            },
        )
        .unwrap_err();
        assert_eq!(err, ContractError::Bn254RequiresTeeCoAttestation {});

        // Registra BN254, BLS12-381 e PQ STARK.
        execute(
            deps.as_mut(),
            env.clone(),
            gov_info.clone(),
            ExecuteMsg::RegisterSchemePolicy {
                scheme_id: SCHEME_BN254_GROTH16.into(),
                backend: VerifierBackend::Bn254Groth16,
                status: ProofSchemeStatus::Active,
                sunset_timestamp: 1_800_086_400,
                requires_tee_co_attestation: true,
                pinned_image_id_hex: "".into(),
            },
        )
        .unwrap();
        execute(
            deps.as_mut(),
            env.clone(),
            gov_info.clone(),
            ExecuteMsg::RegisterSchemePolicy {
                scheme_id: SCHEME_BLS12_381_GROTH16.into(),
                backend: VerifierBackend::Bls12381Groth16,
                status: ProofSchemeStatus::Active,
                sunset_timestamp: 0,
                requires_tee_co_attestation: true,
                pinned_image_id_hex: "".into(),
            },
        )
        .unwrap();
        execute(
            deps.as_mut(),
            env.clone(),
            gov_info.clone(),
            ExecuteMsg::RegisterSchemePolicy {
                scheme_id: SCHEME_PQ_STARK_HASH.into(),
                backend: VerifierBackend::PqHashStark,
                status: ProofSchemeStatus::Active,
                sunset_timestamp: 0,
                requires_tee_co_attestation: true,
                pinned_image_id_hex: PQ_IMAGE_HEX.into(),
            },
        )
        .unwrap();

        let x0 = [0x01u8; 32];
        let x1 = [0x02u8; 32];
        let action_digest = [0x55u8; 32];
        let bn_proof = make_bn254_proof(x0, x1);
        let bn_tee = make_tee_envelope(
            &sk,
            SCHEME_BN254_GROTH16,
            action_digest,
            &bn_proof,
            1_800_000_000,
        );

        // Sem TEE falha fechado com MissingTeeAttestation.
        let err = execute(
            deps.as_mut(),
            env.clone(),
            gov_info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bn254".into(),
                proof_scheme_id: SCHEME_BN254_GROTH16.into(),
                action_digest_hex: to_hex32(action_digest),
                proof_envelope: bn_proof.clone(),
                public_inputs_hex: vec![to_hex32(x0), to_hex32(x1)],
                tee_attestation: None,
            },
        )
        .unwrap_err();
        assert_eq!(err, ContractError::MissingTeeAttestation {});

        // Com BN254 + TEE aprova.
        execute(
            deps.as_mut(),
            env.clone(),
            gov_info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bn254".into(),
                proof_scheme_id: SCHEME_BN254_GROTH16.into(),
                action_digest_hex: to_hex32(action_digest),
                proof_envelope: bn_proof.clone(),
                public_inputs_hex: vec![to_hex32(x0), to_hex32(x1)],
                tee_attestation: Some(bn_tee.clone()),
            },
        )
        .unwrap();

        // Cutover para BLS12-381 + TEE aprova.
        let bls_proof = make_bls12_381_proof(x0, x1);
        let bls_tee = make_tee_envelope(
            &sk,
            SCHEME_BLS12_381_GROTH16,
            action_digest,
            &bls_proof,
            1_800_000_000,
        );
        execute(
            deps.as_mut(),
            env.clone(),
            gov_info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bls12".into(),
                proof_scheme_id: SCHEME_BLS12_381_GROTH16.into(),
                action_digest_hex: to_hex32(action_digest),
                proof_envelope: bls_proof,
                public_inputs_hex: vec![to_hex32(x0), to_hex32(x1)],
                tee_attestation: Some(bls_tee),
            },
        )
        .unwrap();

        // PQ STARK + TEE aprova.
        let pq_proof = make_pq_stark_proof(x0, x1);
        let pq_tee = make_tee_envelope(
            &sk,
            SCHEME_PQ_STARK_HASH,
            action_digest,
            &pq_proof,
            1_800_000_000,
        );
        execute(
            deps.as_mut(),
            env.clone(),
            gov_info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-pq".into(),
                proof_scheme_id: SCHEME_PQ_STARK_HASH.into(),
                action_digest_hex: to_hex32(action_digest),
                proof_envelope: pq_proof,
                public_inputs_hex: vec![to_hex32(x0), to_hex32(x1)],
                tee_attestation: Some(pq_tee),
            },
        )
        .unwrap();

        // Apos sunset de BN254, submissao BN254 falha fechado com DeprecatedProofScheme.
        env.block.time = Timestamp::from_seconds(1_800_086_400);
        let err = execute(
            deps.as_mut(),
            env,
            gov_info,
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bn254".into(),
                proof_scheme_id: SCHEME_BN254_GROTH16.into(),
                action_digest_hex: to_hex32(action_digest),
                proof_envelope: bn_proof,
                public_inputs_hex: vec![to_hex32(x0), to_hex32(x1)],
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
}
