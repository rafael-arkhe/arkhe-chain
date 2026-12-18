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
use num_bigint::BigUint;
use num_traits::{One, Zero};
use proof_scheme_router::stark_air::{ArkheStarkAir, ArkheStarkPublicInputs};
use proof_scheme_router::verifiers::derive_co_attestation_report_data;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde_json::json;
use sha3::{Digest as KeccakDigest, Keccak256};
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

// ============================================================================
// EVM Stark-Prime FRI STARK Prover (matches PqStarkVerifierAdapter.sol)
// ============================================================================

fn stark_p() -> BigUint {
    BigUint::parse_bytes(
        b"0800000000000011000000000000000000000000000000000000000000000001",
        16,
    )
    .unwrap()
}

fn f_add(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    (a + b) % p
}

fn f_sub(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    if a >= b {
        (a - b) % p
    } else {
        (p - ((b - a) % p)) % p
    }
}

fn f_mul(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    (a * b) % p
}

fn f_pow(base: &BigUint, exp: &BigUint, p: &BigUint) -> BigUint {
    base.modpow(exp, p)
}

fn f_inv(a: &BigUint, p: &BigUint) -> BigUint {
    assert!(!a.is_zero(), "inversion of zero");
    let exp = p - BigUint::from(2u32);
    a.modpow(&exp, p)
}

fn biguint_to_be32(x: &BigUint) -> [u8; 32] {
    let bytes = x.to_bytes_be();
    let mut out = [0u8; 32];
    let offset = 32usize.saturating_sub(bytes.len());
    out[offset..].copy_from_slice(&bytes[bytes.len().saturating_sub(32)..]);
    out
}

fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(data);
    let res = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}

fn keccak_words(words: &[[u8; 32]]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(words.len() * 32);
    for w in words {
        buf.extend_from_slice(w);
    }
    keccak256(&buf)
}

fn u64_to_be32(v: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..32].copy_from_slice(&v.to_be_bytes());
    out
}

fn str_to_bytes32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    let b = s.as_bytes();
    out[..b.len()].copy_from_slice(b);
    out
}

fn eval_poly(coeffs: &[BigUint], x: &BigUint, p: &BigUint) -> BigUint {
    let mut acc = BigUint::zero();
    for c in coeffs.iter().rev() {
        acc = f_add(&f_mul(&acc, x, p), c, p);
    }
    acc
}

/// Lagrange interpolation on a power-of-2 multiplicative subgroup {omega^i}.
fn interpolate_subgroup(evals: &[BigUint], omega: &BigUint, p: &BigUint) -> Vec<BigUint> {
    let n = evals.len();
    let inv_n = f_inv(&BigUint::from(n as u64), p);
    let inv_omega = f_inv(omega, p);
    let mut coeffs = vec![BigUint::zero(); n];
    for (k, coeff) in coeffs.iter_mut().enumerate() {
        let mut sum = BigUint::zero();
        let w_neg_k = f_pow(&inv_omega, &BigUint::from(k as u64), p);
        let mut w_pow = BigUint::one();
        for e in evals.iter() {
            sum = f_add(&sum, &f_mul(e, &w_pow, p), p);
            w_pow = f_mul(&w_pow, &w_neg_k, p);
        }
        *coeff = f_mul(&sum, &inv_n, p);
    }
    coeffs
}

/// Positional Merkle tree (index bit 0 = left/right).
fn build_merkle(leaves: &[[u8; 32]]) -> Vec<Vec<[u8; 32]>> {
    assert!(leaves.len().is_power_of_two());
    let mut layers = vec![leaves.to_vec()];
    while layers.last().unwrap().len() > 1 {
        let prev = layers.last().unwrap();
        let mut next = Vec::with_capacity(prev.len() / 2);
        for i in (0..prev.len()).step_by(2) {
            next.push(keccak_words(&[prev[i], prev[i + 1]]));
        }
        layers.push(next);
    }
    layers
}

fn merkle_proof(layers: &[Vec<[u8; 32]>], mut idx: usize) -> Vec<[u8; 32]> {
    let mut branch = Vec::with_capacity(layers.len() - 1);
    for layer in &layers[..layers.len() - 1] {
        let sib = idx ^ 1;
        branch.push(layer[sib]);
        idx >>= 1;
    }
    branch
}

type EvmStarkQueryOpening = (
    [u8; 32],
    Vec<[u8; 32]>,
    [u8; 32],
    Vec<[u8; 32]>,
    Vec<[u8; 32]>,
    Vec<Vec<[u8; 32]>>,
);

struct EvmStarkProofData {
    image_id: [u8; 32],
    final_state: [u8; 32],
    trace_root: [u8; 32],
    comp_root: [u8; 32],
    ood_trace_z: [u8; 32],
    ood_trace_gz: [u8; 32],
    ood_comp_z: [u8; 32],
    fri_roots: Vec<[u8; 32]>,
    final_poly: Vec<[u8; 32]>,
    queries: Vec<EvmStarkQueryOpening>,
}

fn prove_evm_stark(
    image_id: [u8; 32],
    public_input_0: [u8; 32],
    public_input_1: [u8; 32],
    trace_length: usize,
    blowup_factor: usize,
    num_fri_layers: usize,
    num_queries: usize,
) -> EvmStarkProofData {
    let p = stark_p();
    let gen = BigUint::from(3u32);
    let p_minus_1 = &p - BigUint::one();
    let omega = f_pow(&gen, &(&p_minus_1 / BigUint::from(trace_length as u64)), &p);
    let domain_size = trace_length * blowup_factor;
    let eta = f_pow(&gen, &(&p_minus_1 / BigUint::from(domain_size as u64)), &p);
    let last_step_pt = f_pow(&omega, &BigUint::from((trace_length - 1) as u64), &p);
    let inv_2 = f_inv(&BigUint::from(2u32), &p);

    let x0 = BigUint::from_bytes_be(&public_input_0) % &p;
    let c_step = BigUint::from_bytes_be(&public_input_1) % &p;
    let k_img = BigUint::from_bytes_be(&image_id) % &p;

    // 1. Execution trace
    let mut trace = Vec::with_capacity(trace_length);
    let mut s = x0.clone();
    trace.push(s.clone());
    for _ in 1..trace_length {
        let s2 = f_mul(&s, &s, &p);
        let s3 = f_mul(&s2, &s, &p);
        let cs = f_mul(&c_step, &s, &p);
        s = f_add(&f_add(&s3, &cs, &p), &k_img, &p);
        trace.push(s.clone());
    }
    let final_state = trace[trace_length - 1].clone();

    // 2. Interpolate trace polynomial T(x) and evaluate over LDE domain D = {3 * eta^j}
    let trace_poly = interpolate_subgroup(&trace, &omega, &p);
    let mut domain_pts = Vec::with_capacity(domain_size);
    let mut cur_x = gen.clone();
    for _ in 0..domain_size {
        domain_pts.push(cur_x.clone());
        cur_x = f_mul(&cur_x, &eta, &p);
    }

    let trace_lde: Vec<BigUint> = domain_pts
        .iter()
        .map(|x| eval_poly(&trace_poly, x, &p))
        .collect();
    let trace_leaves: Vec<[u8; 32]> = trace_lde
        .iter()
        .map(|v| keccak256(&biguint_to_be32(v)))
        .collect();
    let trace_tree = build_merkle(&trace_leaves);
    let trace_root = trace_tree.last().unwrap()[0];

    // 3. Fiat-Shamir: alpha0, alpha1, alpha2
    let domain_tag = keccak256(b"ARKHE-PQ-STARK-HASH-V1");
    let mut transcript = keccak_words(&[
        domain_tag,
        image_id,
        biguint_to_be32(&x0),
        biguint_to_be32(&c_step),
        biguint_to_be32(&final_state),
        u64_to_be32(trace_length as u64),
        u64_to_be32(blowup_factor as u64),
        trace_root,
    ]);
    let alpha0 = BigUint::from_bytes_be(&keccak_words(&[transcript, u64_to_be32(0)])) % &p;
    let alpha1 = BigUint::from_bytes_be(&keccak_words(&[transcript, u64_to_be32(1)])) % &p;
    let alpha2 = BigUint::from_bytes_be(&keccak_words(&[transcript, u64_to_be32(2)])) % &p;

    // 4. Composition polynomial H(x) over LDE domain D
    let eval_comp = |x: &BigUint| -> BigUint {
        let tx = eval_poly(&trace_poly, x, &p);
        let twx = eval_poly(&trace_poly, &f_mul(&omega, x, &p), &p);
        let b0 = f_mul(
            &f_sub(&tx, &x0, &p),
            &f_inv(&f_sub(x, &BigUint::one(), &p), &p),
            &p,
        );
        let x_minus_last = f_sub(x, &last_step_pt, &p);
        let b1 = f_mul(&f_sub(&tx, &final_state, &p), &f_inv(&x_minus_last, &p), &p);
        let tx3 = f_mul(&f_mul(&tx, &tx, &p), &tx, &p);
        let expected_next = f_add(&f_add(&tx3, &f_mul(&c_step, &tx, &p), &p), &k_img, &p);
        let trans = f_sub(&twx, &expected_next, &p);
        let x_pow_n = f_pow(x, &BigUint::from(trace_length as u64), &p);
        let q_trans = f_mul(
            &f_mul(&trans, &x_minus_last, &p),
            &f_inv(&f_sub(&x_pow_n, &BigUint::one(), &p), &p),
            &p,
        );
        f_add(
            &f_add(&f_mul(&alpha0, &b0, &p), &f_mul(&alpha1, &b1, &p), &p),
            &f_mul(&alpha2, &q_trans, &p),
            &p,
        )
    };

    let comp_lde: Vec<BigUint> = domain_pts.iter().map(eval_comp).collect();
    let comp_leaves: Vec<[u8; 32]> = comp_lde
        .iter()
        .map(|v| keccak256(&biguint_to_be32(v)))
        .collect();
    let comp_tree = build_merkle(&comp_leaves);
    let comp_root = comp_tree.last().unwrap()[0];

    // 5. OOD point z and evaluations
    transcript = keccak_words(&[transcript, comp_root]);
    let z = BigUint::from_bytes_be(&keccak_words(&[transcript, str_to_bytes32("OOD_Z")])) % &p;
    let wz = f_mul(&omega, &z, &p);
    let ood_trace_z = eval_poly(&trace_poly, &z, &p);
    let ood_trace_gz = eval_poly(&trace_poly, &wz, &p);
    let ood_comp_z = eval_comp(&z);

    // 6. DEEP polynomial f_0(x) over LDE domain D
    transcript = keccak_words(&[
        transcript,
        biguint_to_be32(&ood_trace_z),
        biguint_to_be32(&ood_trace_gz),
        biguint_to_be32(&ood_comp_z),
    ]);
    let gamma0 = BigUint::from_bytes_be(&keccak_words(&[transcript, u64_to_be32(10)])) % &p;
    let gamma1 = BigUint::from_bytes_be(&keccak_words(&[transcript, u64_to_be32(11)])) % &p;
    let gamma2 = BigUint::from_bytes_be(&keccak_words(&[transcript, u64_to_be32(12)])) % &p;

    let mut cur_evals: Vec<BigUint> = (0..domain_size)
        .map(|i| {
            let x = &domain_pts[i];
            let inv_xz = f_inv(&f_sub(x, &z, &p), &p);
            let inv_xwz = f_inv(&f_sub(x, &wz, &p), &p);
            let d0 = f_mul(&f_sub(&trace_lde[i], &ood_trace_z, &p), &inv_xz, &p);
            let d1 = f_mul(&f_sub(&trace_lde[i], &ood_trace_gz, &p), &inv_xwz, &p);
            let d2 = f_mul(&f_sub(&comp_lde[i], &ood_comp_z, &p), &inv_xz, &p);
            f_add(
                &f_add(&f_mul(&gamma0, &d0, &p), &f_mul(&gamma1, &d1, &p), &p),
                &f_mul(&gamma2, &d2, &p),
                &p,
            )
        })
        .collect();

    // 7. FRI folding layers
    let mut cur_domain = domain_pts.clone();
    let mut fri_layers_evals: Vec<Vec<BigUint>> = Vec::with_capacity(num_fri_layers);
    let mut fri_trees: Vec<Vec<Vec<[u8; 32]>>> = Vec::with_capacity(num_fri_layers);
    let mut fri_roots: Vec<[u8; 32]> = Vec::with_capacity(num_fri_layers);

    for l in 0..num_fri_layers {
        let half = cur_evals.len() / 2;
        let pair_leaves: Vec<[u8; 32]> = (0..half)
            .map(|i| {
                keccak_words(&[
                    biguint_to_be32(&cur_evals[i]),
                    biguint_to_be32(&cur_evals[i + half]),
                ])
            })
            .collect();
        let tree = build_merkle(&pair_leaves);
        let root = tree.last().unwrap()[0];

        transcript = keccak_words(&[transcript, root]);
        let beta = BigUint::from_bytes_be(&keccak_words(&[
            transcript,
            str_to_bytes32("FRI_BETA"),
            u64_to_be32(l as u64),
        ])) % &p;

        fri_layers_evals.push(cur_evals.clone());
        fri_trees.push(tree);
        fri_roots.push(root);

        let mut next_evals = Vec::with_capacity(half);
        let mut next_domain = Vec::with_capacity(half);
        for i in 0..half {
            let f_pos = &cur_evals[i];
            let f_neg = &cur_evals[i + half];
            let x = &cur_domain[i];
            let even = f_mul(&f_add(f_pos, f_neg, &p), &inv_2, &p);
            let odd = f_mul(
                &f_mul(&f_sub(f_pos, f_neg, &p), &inv_2, &p),
                &f_inv(x, &p),
                &p,
            );
            next_evals.push(f_add(&even, &f_mul(&beta, &odd, &p), &p));
            next_domain.push(f_mul(x, x, &p));
        }
        cur_evals = next_evals;
        cur_domain = next_domain;
    }

    // 8. Interpolate final low-degree remainder polynomial on coset {offset_final * eta_final^j}
    let final_domain_size = cur_evals.len();
    let offset_final = cur_domain[0].clone();
    let inv_offset_final = f_inv(&offset_final, &p);
    let eta_final = f_mul(&cur_domain[1], &inv_offset_final, &p);
    let mut shifted_coeffs = interpolate_subgroup(&cur_evals, &eta_final, &p);
    // Unshift: P(x) = sum c_k * (x / offset_final)^k
    let mut inv_off_pow = BigUint::one();
    for c in shifted_coeffs.iter_mut() {
        *c = f_mul(c, &inv_off_pow, &p);
        inv_off_pow = f_mul(&inv_off_pow, &inv_offset_final, &p);
    }
    // Trim trailing zero coefficients (keeping at least 1)
    while shifted_coeffs.len() > 1 && shifted_coeffs.last().unwrap().is_zero() {
        shifted_coeffs.pop();
    }
    let max_final_poly_len = (2 * trace_length) >> num_fri_layers;
    assert!(max_final_poly_len > 0 && max_final_poly_len < final_domain_size);
    assert!(shifted_coeffs.len() <= max_final_poly_len);
    let final_poly: Vec<[u8; 32]> = shifted_coeffs.iter().map(biguint_to_be32).collect();

    let final_poly_hash = keccak_words(&final_poly);
    transcript = keccak_words(&[transcript, final_poly_hash]);

    // 9. Open queries
    let mut queries = Vec::with_capacity(num_queries);
    for q in 0..num_queries {
        let idx_big = BigUint::from_bytes_be(&keccak_words(&[
            transcript,
            str_to_bytes32("QUERY"),
            u64_to_be32(q as u64),
        ]));
        let idx = (idx_big % BigUint::from(domain_size as u64))
            .to_u64_digits()
            .first()
            .copied()
            .unwrap_or(0) as usize;

        let trace_val = biguint_to_be32(&trace_lde[idx]);
        let trace_branch = merkle_proof(&trace_tree, idx);
        let comp_val = biguint_to_be32(&comp_lde[idx]);
        let comp_branch = merkle_proof(&comp_tree, idx);

        let mut cur_idx = idx;
        let mut cur_size = domain_size;
        let mut fri_sibling_vals = Vec::with_capacity(num_fri_layers);
        let mut fri_branches = Vec::with_capacity(num_fri_layers);
        for l in 0..num_fri_layers {
            let half = cur_size / 2;
            let pair_idx = cur_idx % half;
            let sib_idx = if cur_idx < half {
                cur_idx + half
            } else {
                cur_idx - half
            };
            fri_sibling_vals.push(biguint_to_be32(&fri_layers_evals[l][sib_idx]));
            fri_branches.push(merkle_proof(&fri_trees[l], pair_idx));
            cur_idx = pair_idx;
            cur_size = half;
        }
        queries.push((
            trace_val,
            trace_branch,
            comp_val,
            comp_branch,
            fri_sibling_vals,
            fri_branches,
        ));
    }

    EvmStarkProofData {
        image_id,
        final_state: biguint_to_be32(&final_state),
        trace_root,
        comp_root,
        ood_trace_z: biguint_to_be32(&ood_trace_z),
        ood_trace_gz: biguint_to_be32(&ood_trace_gz),
        ood_comp_z: biguint_to_be32(&ood_comp_z),
        fri_roots,
        final_poly,
        queries,
    }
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
    let bn_tee_rd =
        derive_co_attestation_report_data("PROOF_SCHEME_BN254_GROTH16", &action_digest, &bn_digest);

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
    let bls_tee_rd = derive_co_attestation_report_data(
        "PROOF_SCHEME_BLS12_381_GROTH16",
        &action_digest,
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
    let pq_tee_rd =
        derive_co_attestation_report_data("PROOF_SCHEME_PQ_STARK_HASH", &action_digest, &pq_digest);

    // 4. EVM PQ STARK real Stark-prime FRI STARK proof (N=16, B=16, L=4, Q=32 -> 96 bits)
    let evm_stark = prove_evm_stark(pq_image_id, pq_x0, pq_x1, 16, 16, 4, 32);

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
        "security_bits_estimate": 96,
        "post_quantum": true,
        "image_id": "0x1111111111111111111111111111111111111111111111111111111111111111",
        "status": "ACTIVE",
        "requires_tee_co_attestation": true,
        "air_parameters": {
            "cosmwasm_winterfell": {
                "field": "f128 (2^128 - 45*2^40 + 1)",
                "hash_fn": "BLAKE3-256",
                "trace_length": 64,
                "blowup_factor": 16,
                "num_queries": 32,
                "grinding_factor": 12,
                "fri_folding_factor": 4,
                "fri_remainder_max_degree": 31,
                "min_security_bits": 127
            },
            "evm_stark_prime": {
                "field": "stark251 (2^251 + 17*2^192 + 1)",
                "hash_fn": "Keccak-256",
                "trace_length": 16,
                "blowup_factor": 16,
                "min_fri_layers": 4,
                "min_queries": 32,
                "min_security_bits": 96
            }
        },
        "target_runtime": {
            "evm_adapter": "PqStarkVerifierAdapter",
            "cosmwasm_backend": "winter-verifier-0.13",
            "min_fri_layers": 4,
            "gas_envelope": 2200000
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
        "description": "Vetores determinísticos reais gerados por provadores Groth16 (BN254/BLS12-381) e STARK FRI (Winterfell/Stark251) com co-atestação TEE WAVS/SGX.",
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
                "evm_stark_proof": {
                    "image_id": format!("0x{}", to_hex(&evm_stark.image_id)),
                    "final_state": format!("0x{}", to_hex(&evm_stark.final_state)),
                    "trace_root": format!("0x{}", to_hex(&evm_stark.trace_root)),
                    "comp_root": format!("0x{}", to_hex(&evm_stark.comp_root)),
                    "ood_trace_z": format!("0x{}", to_hex(&evm_stark.ood_trace_z)),
                    "ood_trace_gz": format!("0x{}", to_hex(&evm_stark.ood_trace_gz)),
                    "ood_comp_z": format!("0x{}", to_hex(&evm_stark.ood_comp_z)),
                    "fri_roots": evm_stark.fri_roots.iter().map(|r| format!("0x{}", to_hex(r))).collect::<Vec<_>>(),
                    "final_poly": evm_stark.final_poly.iter().map(|c| format!("0x{}", to_hex(c))).collect::<Vec<_>>(),
                    "queries": evm_stark.queries.iter().map(|q| json!({
                        "trace_val": format!("0x{}", to_hex(&q.0)),
                        "trace_branch": q.1.iter().map(|b| format!("0x{}", to_hex(b))).collect::<Vec<_>>(),
                        "comp_val": format!("0x{}", to_hex(&q.2)),
                        "comp_branch": q.3.iter().map(|b| format!("0x{}", to_hex(b))).collect::<Vec<_>>(),
                        "fri_sibling_vals": q.4.iter().map(|v| format!("0x{}", to_hex(v))).collect::<Vec<_>>(),
                        "fri_branches": q.5.iter().map(|br| br.iter().map(|b| format!("0x{}", to_hex(b))).collect::<Vec<_>>()).collect::<Vec<_>>()
                    })).collect::<Vec<_>>()
                },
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
    println!(
        "  EVM PQ STARK final_poly len: {}",
        evm_stark.final_poly.len()
    );
}
