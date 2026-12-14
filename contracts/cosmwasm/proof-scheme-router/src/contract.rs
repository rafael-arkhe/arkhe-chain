#[cfg(not(feature = "library"))]
use cosmwasm_std::entry_point;
use cosmwasm_std::{to_json_binary, Binary, Deps, DepsMut, Env, MessageInfo, Response, StdResult};
use cw2::set_contract_version;

use crate::error::ContractError;
use crate::msg::{EvaluateSchemeResponse, ExecuteMsg, InstantiateMsg, QueryMsg};
use crate::state::{
    Config, ProofSchemePolicy, ProofSchemeStatus, CONFIG, MODEL_SCHEMES, SCHEME_BN254_GROTH16,
    SCHEME_POLICIES,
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
            verifying_key,
            stark_params,
        } => {
            ensure_governance(deps.as_ref(), &info)?;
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
                verifying_key,
                stark_params,
            };
            SCHEME_POLICIES.save(deps.storage, &scheme_id, &policy)?;
            Ok(Response::new()
                .add_attribute("action", "register_scheme_policy")
                .add_attribute("scheme_id", scheme_id))
        }
        ExecuteMsg::DeprecateScheme { scheme_id } => {
            ensure_governance(deps.as_ref(), &info)?;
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
    use crate::msg::TeeAttestationEnvelope;
    use crate::stark_air::{ArkheStarkAir, ArkheStarkPublicInputs};
    use crate::state::{
        StarkVerifierParams, VerifierBackend, SCHEME_BLS12_381_GROTH16, SCHEME_BN254_GROTH16,
        SCHEME_PQ_STARK_HASH,
    };
    use crate::verifiers::{derive_co_attestation_report_data, CO_ATTESTATION_DOMAIN};
    use ark_bls12_381::{Bls12_381, Fr as BlsFr};
    use ark_bn254::{Bn254, Fr as BnFr};
    use ark_ff::{BigInteger, PrimeField};
    use ark_groth16::{Groth16, ProvingKey, VerifyingKey};
    use ark_relations::lc;
    use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
    use ark_serialize::CanonicalSerialize;
    use ark_snark::SNARK;
    use cosmwasm_std::testing::{message_info, mock_dependencies, mock_env};
    use cosmwasm_std::Timestamp;
    use k256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use sha2::{Digest, Sha256};
    use winter_air::{BatchingMethod, FieldExtension, PartitionOptions, ProofOptions};
    use winter_crypto::{hashers::Blake3_256, DefaultRandomCoin, MerkleTree};
    use winter_math::{fields::f128::BaseElement, FieldElement, StarkField};
    use winter_prover::{
        matrix::ColMatrix, CompositionPoly, CompositionPolyTrace, DefaultConstraintCommitment,
        DefaultConstraintEvaluator, DefaultTraceLde, Prover, StarkDomain, Trace, TraceInfo,
        TracePolyTable, TraceTable,
    };

    const MEASUREMENT_HEX: &str =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const PQ_IMAGE_HEX: &str =
        "1111111111111111111111111111111111111111111111111111111111111111";

    /// Circuito R1CS real para provas Groth16 (BN254 e BLS12-381):
    /// Prova conhecimento de testemunha privada `w` tal que:
    ///   `t = w * w`
    ///   `x0 = t * w + x1`  (ou seja, `w^3 + x1 == x0`, vinculando ambas entradas públicas `x0, x1`).
    #[derive(Clone)]
    struct ArkheActionCircuit<F: PrimeField> {
        witness: Option<F>,
        x0: Option<F>,
        x1: Option<F>,
    }

    impl<F: PrimeField> ConstraintSynthesizer<F> for ArkheActionCircuit<F> {
        fn generate_constraints(self, cs: ConstraintSystemRef<F>) -> Result<(), SynthesisError> {
            let w_val = self.witness.ok_or(SynthesisError::AssignmentMissing)?;
            let x0_val = self.x0.ok_or(SynthesisError::AssignmentMissing)?;
            let x1_val = self.x1.ok_or(SynthesisError::AssignmentMissing)?;

            let w = cs.new_witness_variable(|| Ok(w_val))?;
            let w_sq = cs.new_witness_variable(|| Ok(w_val * w_val))?;
            let w_cube = cs.new_witness_variable(|| Ok(w_val * w_val * w_val))?;

            let x0 = cs.new_input_variable(|| Ok(x0_val))?;
            let x1 = cs.new_input_variable(|| Ok(x1_val))?;

            // w * w = w_sq
            cs.enforce_constraint(lc!() + w, lc!() + w, lc!() + w_sq)?;
            // w_sq * w = w_cube
            cs.enforce_constraint(lc!() + w_sq, lc!() + w, lc!() + w_cube)?;
            // (w_cube + x1) * 1 = x0
            cs.enforce_constraint(lc!() + w_cube + x1, lc!() + ark_relations::r1cs::Variable::One, lc!() + x0)?;
            Ok(())
        }
    }

    /// Provador Winterfell STARK real para `ArkheStarkAir` (BLAKE3-256 + FRI).
    struct ArkheStarkProver {
        options: ProofOptions,
        image_id: [u8; 32],
        initial_state: BaseElement,
        step_coeff: BaseElement,
    }

    impl ArkheStarkProver {
        fn build_trace(&self, trace_length: usize) -> TraceTable<BaseElement> {
            let mut trace = TraceTable::new(1, trace_length);
            let tmp = ArkheStarkPublicInputs {
                image_id: self.image_id,
                initial_state: self.initial_state,
                step_coeff: self.step_coeff,
                final_state: BaseElement::ZERO,
            };
            let k = tmp.image_constant();
            let c = self.step_coeff;
            let init = self.initial_state;
            trace.fill(
                |state| {
                    state[0] = init;
                },
                |_, state| {
                    let s = state[0];
                    state[0] = s * s * s + c * s + k;
                },
            );
            trace
        }
    }

    impl Prover for ArkheStarkProver {
        type BaseField = BaseElement;
        type Air = ArkheStarkAir;
        type Trace = TraceTable<BaseElement>;
        type HashFn = Blake3_256<BaseElement>;
        type VC = MerkleTree<Self::HashFn>;
        type RandomCoin = DefaultRandomCoin<Self::HashFn>;
        type TraceLde<E: winter_math::FieldElement<BaseField = Self::BaseField>> =
            DefaultTraceLde<E, Self::HashFn, Self::VC>;
        type ConstraintCommitment<E: winter_math::FieldElement<BaseField = Self::BaseField>> =
            DefaultConstraintCommitment<E, Self::HashFn, Self::VC>;
        type ConstraintEvaluator<'a, E: winter_math::FieldElement<BaseField = Self::BaseField>> =
            DefaultConstraintEvaluator<'a, Self::Air, E>;

        fn get_pub_inputs(&self, trace: &Self::Trace) -> ArkheStarkPublicInputs {
            let last_step = trace.length() - 1;
            ArkheStarkPublicInputs {
                image_id: self.image_id,
                initial_state: trace.get(0, 0),
                step_coeff: self.step_coeff,
                final_state: trace.get(0, last_step),
            }
        }

        fn options(&self) -> &ProofOptions {
            &self.options
        }

        fn new_trace_lde<E: winter_math::FieldElement<BaseField = Self::BaseField>>(
            &self,
            trace_info: &TraceInfo,
            main_trace: &ColMatrix<Self::BaseField>,
            domain: &StarkDomain<Self::BaseField>,
            partition_option: PartitionOptions,
        ) -> (Self::TraceLde<E>, TracePolyTable<E>) {
            DefaultTraceLde::new(trace_info, main_trace, domain, partition_option)
        }

        fn build_constraint_commitment<E: winter_math::FieldElement<BaseField = Self::BaseField>>(
            &self,
            composition_poly_trace: CompositionPolyTrace<E>,
            num_constraint_composition_columns: usize,
            domain: &StarkDomain<Self::BaseField>,
            partition_options: PartitionOptions,
        ) -> (Self::ConstraintCommitment<E>, CompositionPoly<E>) {
            DefaultConstraintCommitment::new(
                composition_poly_trace,
                num_constraint_composition_columns,
                domain,
                partition_options,
            )
        }

        fn new_evaluator<'a, E: winter_math::FieldElement<BaseField = Self::BaseField>>(
            &self,
            air: &'a Self::Air,
            aux_rand_elements: Option<winter_air::AuxRandElements<E>>,
            composition_coefficients: winter_air::ConstraintCompositionCoefficients<E>,
        ) -> Self::ConstraintEvaluator<'a, E> {
            DefaultConstraintEvaluator::new(air, aux_rand_elements, composition_coefficients)
        }
    }

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[0x42u8; 32].into()).unwrap()
    }

    fn pubkey_hex(sk: &SigningKey) -> String {
        let vk = sk.verifying_key();
        let bytes = vk.to_encoded_point(true);
        bytes.as_bytes().iter().map(|b| format!("{:02x}", b)).collect()
    }

    fn scalar_to_be32<F: PrimeField>(s: F) -> [u8; 32] {
        let be = s.into_bigint().to_bytes_be();
        let mut out = [0u8; 32];
        let offset = 32usize.saturating_sub(be.len());
        out[offset..].copy_from_slice(&be[be.len().saturating_sub(32)..]);
        out
    }

    fn setup_bn254_ceremony() -> (ProvingKey<Bn254>, Binary) {
        let mut rng = ChaCha20Rng::from_seed([0xA5u8; 32]);
        let circuit = ArkheActionCircuit::<BnFr> {
            witness: Some(BnFr::from(1u64)),
            x0: Some(BnFr::from(2u64)),
            x1: Some(BnFr::from(1u64)),
        };
        let (pk, vk): (ProvingKey<Bn254>, VerifyingKey<Bn254>) =
            Groth16::<Bn254>::circuit_specific_setup(circuit, &mut rng).unwrap();
        let mut vk_bytes = Vec::new();
        vk.serialize_compressed(&mut vk_bytes).unwrap();
        (pk, Binary::from(vk_bytes))
    }

    fn prove_bn254_action(pk: &ProvingKey<Bn254>, witness: u64, x1_u64: u64) -> (Binary, [u8; 32], [u8; 32]) {
        let mut rng = ChaCha20Rng::from_seed([0x5Au8; 32]);
        let w = BnFr::from(witness);
        let x1 = BnFr::from(x1_u64);
        let x0 = w * w * w + x1;
        let circuit = ArkheActionCircuit::<BnFr> {
            witness: Some(w),
            x0: Some(x0),
            x1: Some(x1),
        };
        let proof = Groth16::<Bn254>::prove(pk, circuit, &mut rng).unwrap();
        let mut out = Vec::with_capacity(128);
        proof.a.serialize_compressed(&mut out).unwrap();
        proof.b.serialize_compressed(&mut out).unwrap();
        proof.c.serialize_compressed(&mut out).unwrap();
        (Binary::from(out), scalar_to_be32(x0), scalar_to_be32(x1))
    }

    fn setup_bls12_381_ceremony() -> (ProvingKey<Bls12_381>, Binary) {
        let mut rng = ChaCha20Rng::from_seed([0xB6u8; 32]);
        let circuit = ArkheActionCircuit::<BlsFr> {
            witness: Some(BlsFr::from(1u64)),
            x0: Some(BlsFr::from(2u64)),
            x1: Some(BlsFr::from(1u64)),
        };
        let (pk, vk): (ProvingKey<Bls12_381>, VerifyingKey<Bls12_381>) =
            Groth16::<Bls12_381>::circuit_specific_setup(circuit, &mut rng).unwrap();
        let mut vk_bytes = Vec::new();
        vk.serialize_compressed(&mut vk_bytes).unwrap();
        (pk, Binary::from(vk_bytes))
    }

    fn prove_bls12_381_action(
        pk: &ProvingKey<Bls12_381>,
        witness: u64,
        x1_u64: u64,
    ) -> (Binary, [u8; 32], [u8; 32]) {
        let mut rng = ChaCha20Rng::from_seed([0x6Bu8; 32]);
        let w = BlsFr::from(witness);
        let x1 = BlsFr::from(x1_u64);
        let x0 = w * w * w + x1;
        let circuit = ArkheActionCircuit::<BlsFr> {
            witness: Some(w),
            x0: Some(x0),
            x1: Some(x1),
        };
        let proof = Groth16::<Bls12_381>::prove(pk, circuit, &mut rng).unwrap();
        let mut out = Vec::with_capacity(192);
        proof.a.serialize_compressed(&mut out).unwrap();
        proof.b.serialize_compressed(&mut out).unwrap();
        proof.c.serialize_compressed(&mut out).unwrap();
        (Binary::from(out), scalar_to_be32(x0), scalar_to_be32(x1))
    }

    fn default_stark_params() -> StarkVerifierParams {
        StarkVerifierParams {
            trace_length: 64,
            blowup_factor: 16,
            num_queries: 32,
            grinding_factor: 12,
            fri_folding_factor: 4,
            fri_remainder_max_degree: 31,
            min_security_bits: 127,
        }
    }

    fn prove_pq_stark_action(
        image_id: [u8; 32],
        x0: [u8; 32],
        x1: [u8; 32],
        params: &StarkVerifierParams,
    ) -> Binary {
        let initial_state = ArkheStarkPublicInputs::bytes32_to_field(&x0);
        let step_coeff = ArkheStarkPublicInputs::bytes32_to_field(&x1);
        let options = ProofOptions::new(
            params.num_queries as usize,
            params.blowup_factor as usize,
            params.grinding_factor,
            FieldExtension::None,
            params.fri_folding_factor as usize,
            params.fri_remainder_max_degree as usize,
            BatchingMethod::Linear,
            BatchingMethod::Linear,
        );
        let prover = ArkheStarkProver {
            options,
            image_id,
            initial_state,
            step_coeff,
        };
        let trace = prover.build_trace(params.trace_length as usize);
        let final_state = trace.get(0, trace.length() - 1);
        let proof = prover.prove(trace).unwrap();
        let proof_bytes = proof.to_bytes();

        let mut out = Vec::with_capacity(48 + proof_bytes.len());
        out.extend_from_slice(&image_id);
        out.extend_from_slice(&final_state.as_int().to_be_bytes());
        out.extend_from_slice(&proof_bytes);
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
    fn cosmwasm_multi_scheme_real_provers_and_adversarial_rejection() {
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

        let (bn_pk, bn_vk) = setup_bn254_ceremony();
        let (bls_pk, bls_vk) = setup_bls12_381_ceremony();
        let stark_params = default_stark_params();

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
                verifying_key: Some(bn_vk.clone()),
                stark_params: None,
            },
        )
        .unwrap_err();
        assert_eq!(err, ContractError::Bn254RequiresTeeCoAttestation {});

        // Registra BN254, BLS12-381 e PQ STARK com chaves e parâmetros AIR/FRI fixados.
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
                verifying_key: Some(bn_vk),
                stark_params: None,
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
                verifying_key: Some(bls_vk),
                stark_params: None,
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
                verifying_key: None,
                stark_params: Some(stark_params.clone()),
            },
        )
        .unwrap();

        let action_digest = [0x55u8; 32];

        // 1. BN254 Groth16 real (provador ark-groth16) + TEE
        let (bn_proof, bn_x0, bn_x1) = prove_bn254_action(&bn_pk, 7, 100);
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
                public_inputs_hex: vec![to_hex32(bn_x0), to_hex32(bn_x1)],
                tee_attestation: None,
            },
        )
        .unwrap_err();
        assert_eq!(err, ContractError::MissingTeeAttestation {});

        // Prova BN254 válida + TEE aprova.
        execute(
            deps.as_mut(),
            env.clone(),
            gov_info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bn254".into(),
                proof_scheme_id: SCHEME_BN254_GROTH16.into(),
                action_digest_hex: to_hex32(action_digest),
                proof_envelope: bn_proof.clone(),
                public_inputs_hex: vec![to_hex32(bn_x0), to_hex32(bn_x1)],
                tee_attestation: Some(bn_tee.clone()),
            },
        )
        .unwrap();

        // Adversarial BN254: entrada pública adulterada rejeitada.
        let mut mutated_x0 = bn_x0;
        mutated_x0[31] ^= 0x01;
        let err = execute(
            deps.as_mut(),
            env.clone(),
            gov_info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bn254".into(),
                proof_scheme_id: SCHEME_BN254_GROTH16.into(),
                action_digest_hex: to_hex32(action_digest),
                proof_envelope: bn_proof.clone(),
                public_inputs_hex: vec![to_hex32(mutated_x0), to_hex32(bn_x1)],
                tee_attestation: Some(bn_tee.clone()),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::InvalidProof { .. }));

        // Adversarial BN254: escalar não-canônico (>= Fr::MODULUS) rejeitado.
        let err = execute(
            deps.as_mut(),
            env.clone(),
            gov_info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bn254".into(),
                proof_scheme_id: SCHEME_BN254_GROTH16.into(),
                action_digest_hex: to_hex32(action_digest),
                proof_envelope: bn_proof.clone(),
                public_inputs_hex: vec![to_hex32([0xffu8; 32]), to_hex32(bn_x1)],
                tee_attestation: Some(bn_tee.clone()),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::InvalidProof { .. }));

        // 2. BLS12-381 Groth16 real (provador ark-groth16) + TEE
        let (bls_proof, bls_x0, bls_x1) = prove_bls12_381_action(&bls_pk, 11, 42);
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
                proof_envelope: bls_proof.clone(),
                public_inputs_hex: vec![to_hex32(bls_x0), to_hex32(bls_x1)],
                tee_attestation: Some(bls_tee.clone()),
            },
        )
        .unwrap();

        // Adversarial BLS12-381: ponto de prova adulterado rejeitado.
        let mut tampered_bls = bls_proof.to_vec();
        tampered_bls[10] ^= 0x04;
        let tampered_bls_bin = Binary::from(tampered_bls);
        let tampered_bls_tee = make_tee_envelope(
            &sk,
            SCHEME_BLS12_381_GROTH16,
            action_digest,
            &tampered_bls_bin,
            1_800_000_000,
        );
        let err = execute(
            deps.as_mut(),
            env.clone(),
            gov_info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bls12".into(),
                proof_scheme_id: SCHEME_BLS12_381_GROTH16.into(),
                action_digest_hex: to_hex32(action_digest),
                proof_envelope: tampered_bls_bin,
                public_inputs_hex: vec![to_hex32(bls_x0), to_hex32(bls_x1)],
                tee_attestation: Some(tampered_bls_tee),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::InvalidProof { .. }));

        // Adversarial BLS12-381: entrada pública adulterada rejeitada.
        let mut mutated_bls_x1 = bls_x1;
        mutated_bls_x1[31] ^= 0x02;
        let err = execute(
            deps.as_mut(),
            env.clone(),
            gov_info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bls12".into(),
                proof_scheme_id: SCHEME_BLS12_381_GROTH16.into(),
                action_digest_hex: to_hex32(action_digest),
                proof_envelope: bls_proof,
                public_inputs_hex: vec![to_hex32(bls_x0), to_hex32(mutated_bls_x1)],
                tee_attestation: Some(bls_tee),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::InvalidProof { .. }));

        // 3. PQ STARK real (provador Winterfell FRI + BLAKE3-256) + TEE
        let pq_x0 = [0x01u8; 32];
        let pq_x1 = [0x02u8; 32];
        let pq_proof = prove_pq_stark_action([0x11u8; 32], pq_x0, pq_x1, &stark_params);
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
                proof_envelope: pq_proof.clone(),
                public_inputs_hex: vec![to_hex32(pq_x0), to_hex32(pq_x1)],
                tee_attestation: Some(pq_tee.clone()),
            },
        )
        .unwrap();

        // Adversarial PQ STARK: adulteração em camada FRI / abertura Merkle rejeitada.
        let mut tampered_pq = pq_proof.to_vec();
        let flip_idx = tampered_pq.len() - 17;
        tampered_pq[flip_idx] ^= 0x80;
        let tampered_pq_bin = Binary::from(tampered_pq);
        let tampered_pq_tee = make_tee_envelope(
            &sk,
            SCHEME_PQ_STARK_HASH,
            action_digest,
            &tampered_pq_bin,
            1_800_000_000,
        );
        let err = execute(
            deps.as_mut(),
            env.clone(),
            gov_info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-pq".into(),
                proof_scheme_id: SCHEME_PQ_STARK_HASH.into(),
                action_digest_hex: to_hex32(action_digest),
                proof_envelope: tampered_pq_bin,
                public_inputs_hex: vec![to_hex32(pq_x0), to_hex32(pq_x1)],
                tee_attestation: Some(tampered_pq_tee),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::InvalidProof { .. }));

        // Adversarial PQ STARK: image_id divergente rejeitado.
        let mut wrong_img_pq = pq_proof.to_vec();
        wrong_img_pq[0] ^= 0xff;
        let wrong_img_bin = Binary::from(wrong_img_pq);
        let wrong_img_tee = make_tee_envelope(
            &sk,
            SCHEME_PQ_STARK_HASH,
            action_digest,
            &wrong_img_bin,
            1_800_000_000,
        );
        let err = execute(
            deps.as_mut(),
            env.clone(),
            gov_info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-pq".into(),
                proof_scheme_id: SCHEME_PQ_STARK_HASH.into(),
                action_digest_hex: to_hex32(action_digest),
                proof_envelope: wrong_img_bin,
                public_inputs_hex: vec![to_hex32(pq_x0), to_hex32(pq_x1)],
                tee_attestation: Some(wrong_img_tee),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::InvalidProof { .. }));

        // Adversarial PQ STARK: entrada pública adulterada rejeitada.
        let mut mutated_pq_x0 = pq_x0;
        mutated_pq_x0[0] ^= 0x01;
        let err = execute(
            deps.as_mut(),
            env.clone(),
            gov_info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-pq".into(),
                proof_scheme_id: SCHEME_PQ_STARK_HASH.into(),
                action_digest_hex: to_hex32(action_digest),
                proof_envelope: pq_proof,
                public_inputs_hex: vec![to_hex32(mutated_pq_x0), to_hex32(pq_x1)],
                tee_attestation: Some(pq_tee),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::InvalidProof { .. }));

        // Após sunset de BN254, submissão BN254 falha fechado com DeprecatedProofScheme.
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
                public_inputs_hex: vec![to_hex32(bn_x0), to_hex32(bn_x1)],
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
    fn cosmwasm_verifies_published_cross_chain_test_vectors() {
        let json_str = include_str!("../../../../circuits/schemes/test_vectors.json");
        let parsed: serde_json::Value = serde_json::from_str(json_str).unwrap();
        let vectors = parsed["vectors"].as_array().unwrap();
        assert_eq!(vectors.len(), 3);

        let stark_params = default_stark_params();

        for vec in vectors {
            let scheme_id = vec["proof_scheme_id"].as_str().unwrap();
            let image_id_hex = vec["image_id_hex"].as_str().unwrap();
            let action_digest = decode_hex32(vec["action_digest_hex"].as_str().unwrap()).unwrap();
            let proof_bytes = crate::verifiers::decode_hex(vec["proof_bytes_hex"].as_str().unwrap()).unwrap();
            let pub_inputs: Vec<String> = vec["public_inputs_hex"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect();

            // 1. Verifica BLAKE3 proof digest e TEE report_data publicados.
            let actual_digest = *blake3::hash(&proof_bytes).as_bytes();
            let expected_digest = decode_hex32(vec["proof_digest_blake3_hex"].as_str().unwrap()).unwrap();
            assert_eq!(actual_digest, expected_digest);

            let actual_rd = derive_co_attestation_report_data(scheme_id, &action_digest, &actual_digest);
            let expected_rd = crate::verifiers::decode_hex(vec["expected_tee_report_data_hex"].as_str().unwrap()).unwrap();
            assert_eq!(actual_rd.as_slice(), expected_rd.as_slice());

            // 2. Verifica criptograficamente a prova real publicada pelo backend correspondente.
            let policy = match scheme_id {
                SCHEME_BN254_GROTH16 => ProofSchemePolicy {
                    scheme_id: scheme_id.into(),
                    backend: VerifierBackend::Bn254Groth16,
                    status: ProofSchemeStatus::Active,
                    sunset_timestamp: 0,
                    requires_tee_co_attestation: true,
                    pinned_image_id_hex: image_id_hex.into(),
                    verifying_key: Some(Binary::from(
                        crate::verifiers::decode_hex(vec["verifying_key_cosmwasm_hex"].as_str().unwrap()).unwrap(),
                    )),
                    stark_params: None,
                },
                SCHEME_BLS12_381_GROTH16 => ProofSchemePolicy {
                    scheme_id: scheme_id.into(),
                    backend: VerifierBackend::Bls12381Groth16,
                    status: ProofSchemeStatus::Active,
                    sunset_timestamp: 0,
                    requires_tee_co_attestation: true,
                    pinned_image_id_hex: image_id_hex.into(),
                    verifying_key: Some(Binary::from(
                        crate::verifiers::decode_hex(vec["verifying_key_cosmwasm_hex"].as_str().unwrap()).unwrap(),
                    )),
                    stark_params: None,
                },
                SCHEME_PQ_STARK_HASH => ProofSchemePolicy {
                    scheme_id: scheme_id.into(),
                    backend: VerifierBackend::PqHashStark,
                    status: ProofSchemeStatus::Active,
                    sunset_timestamp: 0,
                    requires_tee_co_attestation: true,
                    pinned_image_id_hex: image_id_hex.into(),
                    verifying_key: None,
                    stark_params: Some(stark_params.clone()),
                },
                other => panic!("esquema inesperado em test_vectors.json: {other}"),
            };

            verify_proof_by_backend(&policy, &proof_bytes, &pub_inputs)
                .unwrap_or_else(|e| panic!("falha ao verificar vetor {scheme_id}: {e}"));
        }
    }
}
