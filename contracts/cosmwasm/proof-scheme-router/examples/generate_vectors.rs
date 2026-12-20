use std::path::PathBuf;

use ark_bls12_381::{Bls12_381, Fq as BlsFq, Fr as BlsFr, G1Affine as BlsG1, G2Affine as BlsG2};
use ark_bn254::{Bn254, Fq as BnFq, Fr as BnFr, G1Affine as BnG1, G2Affine as BnG2};
use ark_ec::AffineRepr;
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::{Groth16, ProvingKey, VerifyingKey};
use ark_relations::lc;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError, Variable};
use ark_serialize::CanonicalSerialize;
use ark_snark::SNARK;
use proof_scheme_router::stark_air::{ArkheStarkAir, ArkheStarkPublicInputs};
use proof_scheme_router::verifiers::derive_co_attestation_report_data;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde_json::json;
use winter_air::{BatchingMethod, FieldExtension, PartitionOptions, ProofOptions};
use winter_crypto::{hashers::Blake3_256, DefaultRandomCoin, MerkleTree};
use winter_math::{fields::f128::BaseElement, FieldElement, StarkField};
use winter_prover::{
    matrix::ColMatrix, CompositionPoly, CompositionPolyTrace, DefaultConstraintCommitment,
    DefaultConstraintEvaluator, DefaultTraceLde, Prover, StarkDomain, Trace, TraceInfo,
    TracePolyTable, TraceTable,
};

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

        cs.enforce_constraint(lc!() + w, lc!() + w, lc!() + w_sq)?;
        cs.enforce_constraint(lc!() + w_sq, lc!() + w, lc!() + w_cube)?;
        cs.enforce_constraint(lc!() + w_cube + x1, lc!() + Variable::One, lc!() + x0)?;
        Ok(())
    }
}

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
            |state| state[0] = init,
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
    type TraceLde<E: FieldElement<BaseField = Self::BaseField>> =
        DefaultTraceLde<E, Self::HashFn, Self::VC>;
    type ConstraintCommitment<E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintCommitment<E, Self::HashFn, Self::VC>;
    type ConstraintEvaluator<'a, E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintEvaluator<'a, Self::Air, E>;

    fn get_pub_inputs(&self, trace: &Self::Trace) -> ArkheStarkPublicInputs {
        ArkheStarkPublicInputs {
            image_id: self.image_id,
            initial_state: trace.get(0, 0),
            step_coeff: self.step_coeff,
            final_state: trace.get(0, trace.length() - 1),
        }
    }

    fn options(&self) -> &ProofOptions {
        &self.options
    }

    fn new_trace_lde<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        trace_info: &TraceInfo,
        main_trace: &ColMatrix<Self::BaseField>,
        domain: &StarkDomain<Self::BaseField>,
        partition_option: PartitionOptions,
    ) -> (Self::TraceLde<E>, TracePolyTable<E>) {
        DefaultTraceLde::new(trace_info, main_trace, domain, partition_option)
    }

    fn build_constraint_commitment<E: FieldElement<BaseField = Self::BaseField>>(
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

    fn new_evaluator<'a, E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        air: &'a Self::Air,
        aux_rand_elements: Option<winter_air::AuxRandElements<E>>,
        composition_coefficients: winter_air::ConstraintCompositionCoefficients<E>,
    ) -> Self::ConstraintEvaluator<'a, E> {
        DefaultConstraintEvaluator::new(air, aux_rand_elements, composition_coefficients)
    }
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn be32<F: PrimeField>(x: F) -> [u8; 32] {
    let be = x.into_bigint().to_bytes_be();
    let mut out = [0u8; 32];
    let offset = 32usize.saturating_sub(be.len());
    out[offset..].copy_from_slice(&be[be.len().saturating_sub(32)..]);
    out
}

fn bls_fp_eip2537(x: BlsFq) -> [u8; 64] {
    let be = x.into_bigint().to_bytes_be();
    let mut out = [0u8; 64];
    let offset = 64usize.saturating_sub(be.len());
    out[offset..].copy_from_slice(&be[be.len().saturating_sub(64)..]);
    out
}

fn bls_g1_eip2537(p: &BlsG1) -> Vec<u8> {
    let (x, y) = p.xy().unwrap();
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(&bls_fp_eip2537(x));
    out.extend_from_slice(&bls_fp_eip2537(y));
    out
}

fn bls_g2_eip2537(p: &BlsG2) -> Vec<u8> {
    let (x, y) = p.xy().unwrap();
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(&bls_fp_eip2537(x.c0));
    out.extend_from_slice(&bls_fp_eip2537(x.c1));
    out.extend_from_slice(&bls_fp_eip2537(y.c0));
    out.extend_from_slice(&bls_fp_eip2537(y.c1));
    out
}

fn bn_g1_eip197(p: &BnG1) -> [String; 2] {
    let (x, y) = p.xy().unwrap();
    [
        format!("0x{}", to_hex(&be32::<BnFq>(x))),
        format!("0x{}", to_hex(&be32::<BnFq>(y))),
    ]
}

fn bn_g2_eip197(p: &BnG2) -> [[String; 2]; 2] {
    let (x, y) = p.xy().unwrap();
    // EIP-197: [x.c1, x.c0], [y.c1, y.c0]
    [
        [
            format!("0x{}", to_hex(&be32::<BnFq>(x.c1))),
            format!("0x{}", to_hex(&be32::<BnFq>(x.c0))),
        ],
        [
            format!("0x{}", to_hex(&be32::<BnFq>(y.c1))),
            format!("0x{}", to_hex(&be32::<BnFq>(y.c0))),
        ],
    ]
}

fn main() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();

    let action_digest = [0x55u8; 32];

    // 1. BN254 Groth16 real ceremony + proof
    let mut bn_rng = ChaCha20Rng::from_seed([0xA5u8; 32]);
    let (bn_pk, bn_vk): (ProvingKey<Bn254>, VerifyingKey<Bn254>) =
        Groth16::<Bn254>::circuit_specific_setup(
            ArkheActionCircuit::<BnFr> {
                witness: Some(BnFr::from(1u64)),
                x0: Some(BnFr::from(2u64)),
                x1: Some(BnFr::from(1u64)),
            },
            &mut bn_rng,
        )
        .unwrap();
    let bn_w = BnFr::from(7u64);
    let bn_x1 = BnFr::from(100u64);
    let bn_x0 = bn_w * bn_w * bn_w + bn_x1; // 443
    let mut bn_prove_rng = ChaCha20Rng::from_seed([0x5Au8; 32]);
    let bn_proof = Groth16::<Bn254>::prove(
        &bn_pk,
        ArkheActionCircuit::<BnFr> {
            witness: Some(bn_w),
            x0: Some(bn_x0),
            x1: Some(bn_x1),
        },
        &mut bn_prove_rng,
    )
    .unwrap();
    let mut bn_vk_compressed = Vec::new();
    bn_vk.serialize_compressed(&mut bn_vk_compressed).unwrap();
    let mut bn_proof_compressed = Vec::with_capacity(128);
    bn_proof
        .a
        .serialize_compressed(&mut bn_proof_compressed)
        .unwrap();
    bn_proof
        .b
        .serialize_compressed(&mut bn_proof_compressed)
        .unwrap();
    bn_proof
        .c
        .serialize_compressed(&mut bn_proof_compressed)
        .unwrap();
    let bn_digest = *blake3::hash(&bn_proof_compressed).as_bytes();
    let bn_workload_id = be32(bn_x1);
    let bn_tee_rd = derive_co_attestation_report_data(
        "PROOF_SCHEME_BN254_GROTH16",
        &action_digest,
        &bn_workload_id,
        &bn_digest,
    );

    // 2. BLS12-381 Groth16 real ceremony + proof
    let mut bls_rng = ChaCha20Rng::from_seed([0xB6u8; 32]);
    let (bls_pk, bls_vk): (ProvingKey<Bls12_381>, VerifyingKey<Bls12_381>) =
        Groth16::<Bls12_381>::circuit_specific_setup(
            ArkheActionCircuit::<BlsFr> {
                witness: Some(BlsFr::from(1u64)),
                x0: Some(BlsFr::from(2u64)),
                x1: Some(BlsFr::from(1u64)),
            },
            &mut bls_rng,
        )
        .unwrap();
    let bls_w = BlsFr::from(11u64);
    let bls_x1 = BlsFr::from(42u64);
    let bls_x0 = bls_w * bls_w * bls_w + bls_x1; // 1373
    let mut bls_prove_rng = ChaCha20Rng::from_seed([0x6Bu8; 32]);
    let bls_proof = Groth16::<Bls12_381>::prove(
        &bls_pk,
        ArkheActionCircuit::<BlsFr> {
            witness: Some(bls_w),
            x0: Some(bls_x0),
            x1: Some(bls_x1),
        },
        &mut bls_prove_rng,
    )
    .unwrap();
    let mut bls_vk_compressed = Vec::new();
    bls_vk.serialize_compressed(&mut bls_vk_compressed).unwrap();
    let mut bls_proof_compressed = Vec::with_capacity(192);
    bls_proof
        .a
        .serialize_compressed(&mut bls_proof_compressed)
        .unwrap();
    bls_proof
        .b
        .serialize_compressed(&mut bls_proof_compressed)
        .unwrap();
    bls_proof
        .c
        .serialize_compressed(&mut bls_proof_compressed)
        .unwrap();
    let bls_digest = *blake3::hash(&bls_proof_compressed).as_bytes();
    let bls_workload_id = be32(bls_x1);
    let bls_tee_rd = derive_co_attestation_report_data(
        "PROOF_SCHEME_BLS12_381_GROTH16",
        &action_digest,
        &bls_workload_id,
        &bls_digest,
    );

    // 3. CosmWasm PQ STARK real Winterfell proof
    let pq_image_id = [0x11u8; 32];
    let pq_x0 = [0x01u8; 32];
    let pq_x1 = [0x02u8; 32];
    let options = ProofOptions::new(
        32,
        16,
        12,
        FieldExtension::None,
        4,
        31,
        BatchingMethod::Linear,
        BatchingMethod::Linear,
    );
    let stark_prover = ArkheStarkProver {
        options,
        image_id: pq_image_id,
        initial_state: ArkheStarkPublicInputs::bytes32_to_field(&pq_x0),
        step_coeff: ArkheStarkPublicInputs::bytes32_to_field(&pq_x1),
    };
    let trace = stark_prover.build_trace(64);
    let final_state = trace.get(0, 63);
    let winter_proof = stark_prover.prove(trace).unwrap();
    let winter_bytes = winter_proof.to_bytes();
    let mut pq_cw_envelope = Vec::with_capacity(48 + winter_bytes.len());
    pq_cw_envelope.extend_from_slice(&pq_image_id);
    pq_cw_envelope.extend_from_slice(&final_state.as_int().to_be_bytes());
    pq_cw_envelope.extend_from_slice(&winter_bytes);
    let pq_digest = *blake3::hash(&pq_cw_envelope).as_bytes();
    let pq_tee_rd = derive_co_attestation_report_data(
        "PROOF_SCHEME_PQ_STARK_HASH",
        &action_digest,
        &pq_x1,
        &pq_digest,
    );

    // Write circuits/schemes/bls12_381_groth16.json
    let bls_scheme = json!({
        "schema_version": 2,
        "proof_scheme_id": "PROOF_SCHEME_BLS12_381_GROTH16",
        "curve": "bls12-381",
        "circuit": "ArkheActionCircuit(w^3 + x1 == x0)",
        "security_bits_estimate": 128,
        "image_id": "0x4a2c8e1f9b3d5a7c0e2f4a6b8c0d2e4f6a8b0c2d4e6f8a0b2c4d6e8f0a2b4c6d",
        "status": "ACTIVE",
        "requires_tee_co_attestation": true,
        "verifying_key": {
            "public_input_count": 2,
            "cosmwasm_arkworks_compressed_hex": format!("0x{}", to_hex(&bls_vk_compressed)),
            "evm_eip2537": {
                "alpha1": format!("0x{}", to_hex(&bls_g1_eip2537(&bls_vk.alpha_g1))),
                "beta2": format!("0x{}", to_hex(&bls_g2_eip2537(&bls_vk.beta_g2))),
                "gamma2": format!("0x{}", to_hex(&bls_g2_eip2537(&bls_vk.gamma_g2))),
                "delta2": format!("0x{}", to_hex(&bls_g2_eip2537(&bls_vk.delta_g2))),
                "ic": bls_vk.gamma_abc_g1.iter().map(|p| format!("0x{}", to_hex(&bls_g1_eip2537(p)))).collect::<Vec<_>>()
            }
        },
        "target_runtime": {
            "evm_precompiles": ["0x0b", "0x0c", "0x0f"],
            "cosmwasm_backend": "ark-groth16/ark-bls12-381",
            "gas_envelope": 420000
        },
        "deprecation_reason_code": "REJECTED_DEPRECATED_PROOF_SCHEME"
    });
    std::fs::write(
        repo_root.join("circuits/schemes/bls12_381_groth16.json"),
        serde_json::to_string_pretty(&bls_scheme).unwrap() + "\n",
    )
    .unwrap();

    // Write circuits/schemes/pq_hash_stark.json
    let pq_scheme = json!({
        "schema_version": 2,
        "proof_scheme_id": "PROOF_SCHEME_PQ_STARK_HASH",
        "primitive": "hash-based-fri-stark",
        "circuit": "ArkheStarkAir(s_{i+1} = s_i^3 + c*s_i + k_img)",
        "security_bits_estimate": 127,
        "post_quantum": true,
        "image_id": "0x1111111111111111111111111111111111111111111111111111111111111111",
        "status": "ACTIVE",
        "requires_tee_co_attestation": true,
        "air_parameters": {
            "winterfell": {
                "field": "f128 (2^128 - 45*2^40 + 1)",
                "hash_fn": "BLAKE3-256",
                "trace_length": 64,
                "blowup_factor": 16,
                "num_queries": 32,
                "grinding_factor": 12,
                "fri_folding_factor": 4,
                "fri_remainder_max_degree": 31,
                "min_security_bits": 127
            }
        },
        "target_runtime": {
            "evm_adapter": "PqStarkVerifierAdapter",
            "evm_external_verifier": "winter-verifier-0.13-stylus",
            "cosmwasm_backend": "winter-verifier-0.13",
            "min_security_bits": 96,
            "gas_envelope": 650000
        },
        "deprecation_reason_code": "REJECTED_DEPRECATED_PROOF_SCHEME"
    });
    std::fs::write(
        repo_root.join("circuits/schemes/pq_hash_stark.json"),
        serde_json::to_string_pretty(&pq_scheme).unwrap() + "\n",
    )
    .unwrap();

    // Write circuits/schemes/test_vectors.json
    let vectors = json!({
        "schema_version": 2,
        "domain": "ARKHE-TEE-COATTEST-V1",
        "description": "Vetores determinísticos reais gerados por provadores Groth16 (BN254/BLS12-381) e STARK FRI (Winterfell) com co-atestação TEE WAVS/SGX.",
        "vectors": [
            {
                "id": "VEC-BN254-001",
                "proof_scheme_id": "PROOF_SCHEME_BN254_GROTH16",
                "image_id_hex": "7b9e4f1a2c8d3e6f5a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f",
                "action_digest_hex": to_hex(&action_digest),
                "public_inputs_hex": [to_hex(&be32(bn_x0)), to_hex(&be32(bn_x1))],
                "verifying_key_cosmwasm_hex": to_hex(&bn_vk_compressed),
                "verifying_key_evm_eip197": {
                    "alpha1": bn_g1_eip197(&bn_vk.alpha_g1),
                    "beta2": bn_g2_eip197(&bn_vk.beta_g2),
                    "gamma2": bn_g2_eip197(&bn_vk.gamma_g2),
                    "delta2": bn_g2_eip197(&bn_vk.delta_g2),
                    "ic": bn_vk.gamma_abc_g1.iter().map(bn_g1_eip197).collect::<Vec<_>>()
                },
                "proof_evm_eip197": {
                    "a": bn_g1_eip197(&bn_proof.a),
                    "b": bn_g2_eip197(&bn_proof.b),
                    "c": bn_g1_eip197(&bn_proof.c)
                },
                "proof_bytes_hex": to_hex(&bn_proof_compressed),
                "proof_digest_blake3_hex": to_hex(&bn_digest),
                "expected_tee_report_data_hex": to_hex(&bn_tee_rd),
                "requires_tee_co_attestation": true
            },
            {
                "id": "VEC-BLS12-001",
                "proof_scheme_id": "PROOF_SCHEME_BLS12_381_GROTH16",
                "image_id_hex": "4a2c8e1f9b3d5a7c0e2f4a6b8c0d2e4f6a8b0c2d4e6f8a0b2c4d6e8f0a2b4c6d",
                "action_digest_hex": to_hex(&action_digest),
                "public_inputs_hex": [to_hex(&be32(bls_x0)), to_hex(&be32(bls_x1))],
                "verifying_key_cosmwasm_hex": to_hex(&bls_vk_compressed),
                "proof_evm_eip2537": {
                    "a": format!("0x{}", to_hex(&bls_g1_eip2537(&bls_proof.a))),
                    "b": format!("0x{}", to_hex(&bls_g2_eip2537(&bls_proof.b))),
                    "c": format!("0x{}", to_hex(&bls_g1_eip2537(&bls_proof.c)))
                },
                "proof_bytes_hex": to_hex(&bls_proof_compressed),
                "proof_digest_blake3_hex": to_hex(&bls_digest),
                "expected_tee_report_data_hex": to_hex(&bls_tee_rd),
                "requires_tee_co_attestation": true
            },
            {
                "id": "VEC-PQSTARK-001",
                "proof_scheme_id": "PROOF_SCHEME_PQ_STARK_HASH",
                "image_id_hex": to_hex(&pq_image_id),
                "action_digest_hex": to_hex(&action_digest),
                "public_inputs_hex": [to_hex(&pq_x0), to_hex(&pq_x1)],
                "proof_bytes_hex": to_hex(&pq_cw_envelope),
                "proof_digest_blake3_hex": to_hex(&pq_digest),
                "expected_tee_report_data_hex": to_hex(&pq_tee_rd),
                "requires_tee_co_attestation": true
            }
        ]
    });
    std::fs::write(
        repo_root.join("circuits/schemes/test_vectors.json"),
        serde_json::to_string_pretty(&vectors).unwrap() + "\n",
    )
    .unwrap();

    println!("Generated real prover vectors successfully!");
    println!(
        "  CosmWasm PQ STARK envelope size: {} bytes",
        pq_cw_envelope.len()
    );
}
