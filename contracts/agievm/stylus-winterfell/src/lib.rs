//! Verificador STARK pós-quântico Winterfell isolado em Arbitrum Stylus para o AGIEVM.
//!
//! Implementa integralmente a interface Solidity `IWinterfellStarkVerifier` (`IProofSchemeVerifier`):
//! - `verifyProofEnvelope(bytes32 proofSchemeId, bytes calldata proofEnvelope, bytes32[] calldata publicInputs) -> (bool, bytes32)`
//! - `minSecurityBits() -> uint32`
//! - `pinnedImageId() -> bytes32`
//!
//! Reutiliza `winter-verifier = "0.13"` com a mesma AIR/FRI BLAKE3-256 de
//! `contracts/cosmwasm/proof-scheme-router/src/{stark_air,verifiers}.rs`, impondo
//! `minSecurityBits >= 96` e falha fechada (`REJECTED_UNSUPPORTED_PROOF_SCHEME` /
//! `REJECTED_INVALID_PROOF`). Opera estritamente com provas hash-based Winterfell
//! (`PROOF_SCHEME_PQ_STARK_HASH`); `FN-DSA` permanece explicitamente adiado.
//!
//! Compila de forma independente, excluído do workspace raiz e sem dependência de `arkhe-core`.

#![cfg_attr(not(any(test, feature = "export-abi")), no_main)]
#![cfg_attr(not(any(test, feature = "export-abi")), no_std)]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

use stylus_sdk::abi::Bytes;
use stylus_sdk::alloy_primitives::{fixed_bytes, B256, U32};
use stylus_sdk::prelude::*;
use winter_air::{
    Air, AirContext, Assertion, EvaluationFrame, ProofOptions, TraceInfo,
    TransitionConstraintDegree,
};
use winter_crypto::{hashers::Blake3_256, DefaultRandomCoin, MerkleTree};
use winter_math::{fields::f128::BaseElement, FieldElement, ToElements};
use winter_utils::{ByteWriter, Serializable};
use winter_verifier::{AcceptableOptions, Proof as WinterProof};

/// Piso mínimo obrigatório de bits de segurança conjecturados (em paridade com CosmWasm e `PqStarkVerifierAdapter.sol`).
pub const MIN_SECURITY_BITS_FLOOR: u32 = 96;

/// Tamanho mínimo do cabeçalho do envelope canônico Winterfell (`32B image_id + 16B final_state_be`).
pub const MIN_WINTERFELL_ENVELOPE_BYTES: usize = 48;

/// `keccak256("APPROVED")` — idêntico a `ReasonCodes.APPROVED`.
pub const REASON_APPROVED: B256 =
    fixed_bytes!("e321069d1ac41cdfb1421ffa231cd2dc5e3a334703a998a5f84566b6fbf3f7bd");

/// `keccak256("REJECTED_UNSUPPORTED_PROOF_SCHEME")` — idêntico a `ReasonCodes.sol`.
pub const REASON_REJECTED_UNSUPPORTED_PROOF_SCHEME: B256 =
    fixed_bytes!("eb16fd427da2e45d454b528244ccc8a23d2656cd852e56f24406ebada5eff167");

/// `keccak256("REJECTED_INVALID_PROOF")` — idêntico a `ReasonCodes.sol`.
pub const REASON_REJECTED_INVALID_PROOF: B256 =
    fixed_bytes!("cbd2ca856f6df1e06752683036874929eef615752335655130390a83ccaff939");

/// `keccak256("PROOF_SCHEME_PQ_STARK_HASH")` — idêntico a `ReasonCodes.sol`.
pub const PROOF_SCHEME_PQ_STARK_HASH: B256 =
    fixed_bytes!("d8235ae526199a5aac16bf21d512e05a93df309fbf891f83adb281c64460efb7");

/// Seletor EVM de 4 bytes: `keccak256("verifyProofEnvelope(bytes32,bytes,bytes32[])")[0..4]`.
pub const VERIFY_PROOF_ENVELOPE_SELECTOR: [u8; 4] = [0xd0, 0xb9, 0xe3, 0x91];

/// Seletor EVM de 4 bytes: `keccak256("minSecurityBits()")[0..4]`.
pub const MIN_SECURITY_BITS_SELECTOR: [u8; 4] = [0x6d, 0x8f, 0x7b, 0x4b];

/// Seletor EVM de 4 bytes: `keccak256("pinnedImageId()")[0..4]`.
pub const PINNED_IMAGE_ID_SELECTOR: [u8; 4] = [0x0c, 0x25, 0x36, 0x51];

/// Parâmetros AIR/FRI fixados por governança, em paridade exata com `StarkVerifierParams` do CosmWasm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StarkVerifierParams {
    pub trace_length: u32,
    pub blowup_factor: u32,
    pub num_queries: u32,
    pub grinding_factor: u32,
    pub fri_folding_factor: u32,
    pub fri_remainder_max_degree: u32,
    pub min_security_bits: u32,
}

impl StarkVerifierParams {
    /// Perfil canônico de produção em paridade com `VEC-PQSTARK-001` e `proof-scheme-router`.
    pub const fn canonical_default() -> Self {
        Self {
            trace_length: 64,
            blowup_factor: 16,
            num_queries: 32,
            grinding_factor: 12,
            fri_folding_factor: 4,
            fri_remainder_max_degree: 31,
            min_security_bits: 127,
        }
    }

    /// Valida invariantes mínimos fail-closed dos parâmetros AIR/FRI.
    pub const fn is_valid(&self) -> bool {
        self.trace_length >= 8
            && self.trace_length.is_power_of_two()
            && self.blowup_factor >= 8
            && self.blowup_factor.is_power_of_two()
            && self.num_queries > 0
            && self.fri_folding_factor >= 2
            && self.fri_folding_factor.is_power_of_two()
            && self.min_security_bits >= MIN_SECURITY_BITS_FLOOR
    }
}

/// Entradas públicas canônicas da AIR pós-quântica `ArkheStarkAir` (paridade com CosmWasm `stark_air.rs`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArkheStarkPublicInputs {
    pub image_id: [u8; 32],
    pub initial_state: BaseElement,
    pub step_coeff: BaseElement,
    pub final_state: BaseElement,
}

impl ArkheStarkPublicInputs {
    /// Deriva a constante de rodada em F_{2^128 - 45*2^40 + 1} a partir dos 32 bytes de `image_id`.
    pub fn image_constant(&self) -> BaseElement {
        let mut lo_bytes = [0u8; 16];
        let mut hi_bytes = [0u8; 16];
        lo_bytes.copy_from_slice(&self.image_id[0..16]);
        hi_bytes.copy_from_slice(&self.image_id[16..32]);
        BaseElement::new(u128::from_be_bytes(lo_bytes))
            + BaseElement::new(u128::from_be_bytes(hi_bytes))
    }

    /// Converte 32 bytes big-endian em elemento do corpo F_p (f128) via redução canônica.
    pub fn bytes32_to_field(bytes: &[u8; 32]) -> BaseElement {
        let mut hi_bytes = [0u8; 16];
        let mut lo_bytes = [0u8; 16];
        hi_bytes.copy_from_slice(&bytes[0..16]);
        lo_bytes.copy_from_slice(&bytes[16..32]);
        let hi = u128::from_be_bytes(hi_bytes);
        let lo = u128::from_be_bytes(lo_bytes);
        let shift = BaseElement::new(1u128 << 64) * BaseElement::new(1u128 << 64);
        BaseElement::new(hi) * shift + BaseElement::new(lo)
    }

    /// Computa deterministicamente o estado final esperado após `trace_length - 1` passos
    /// da transição algébrica `s_{i+1} = s_i^3 + step_coeff * s_i + image_constant`.
    pub fn compute_expected_final_state(
        image_id: &[u8; 32],
        initial_state: BaseElement,
        step_coeff: BaseElement,
        trace_length: usize,
    ) -> BaseElement {
        let tmp = Self {
            image_id: *image_id,
            initial_state,
            step_coeff,
            final_state: BaseElement::ZERO,
        };
        let k = tmp.image_constant();
        let mut s = initial_state;
        for _ in 1..trace_length {
            s = s * s * s + step_coeff * s + k;
        }
        s
    }
}

impl Serializable for ArkheStarkPublicInputs {
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        target.write_bytes(&self.image_id);
        target.write(self.initial_state);
        target.write(self.step_coeff);
        target.write(self.final_state);
    }
}

impl ToElements<BaseElement> for ArkheStarkPublicInputs {
    fn to_elements(&self) -> Vec<BaseElement> {
        let mut lo_bytes = [0u8; 16];
        let mut hi_bytes = [0u8; 16];
        lo_bytes.copy_from_slice(&self.image_id[0..16]);
        hi_bytes.copy_from_slice(&self.image_id[16..32]);
        let lo = BaseElement::new(u128::from_be_bytes(lo_bytes));
        let hi = BaseElement::new(u128::from_be_bytes(hi_bytes));
        vec![
            lo,
            hi,
            self.initial_state,
            self.step_coeff,
            self.final_state,
        ]
    }
}

/// Representação Intermediária Algébrica (AIR) determinística para liquidação de ações Arkhe.
///
/// Restrição de transição (grau 3):
///   `s_{i+1} - (s_i^3 + step_coeff * s_i + image_constant) = 0`
/// Restrições de fronteira:
///   `s_0 = initial_state`
///   `s_{N-1} = final_state`
pub struct ArkheStarkAir {
    context: AirContext<BaseElement>,
    pub_inputs: ArkheStarkPublicInputs,
    image_const: BaseElement,
}

impl Air for ArkheStarkAir {
    type BaseField = BaseElement;
    type PublicInputs = ArkheStarkPublicInputs;

    fn new(trace_info: TraceInfo, pub_inputs: Self::PublicInputs, options: ProofOptions) -> Self {
        let degrees = vec![TransitionConstraintDegree::new(3)];
        let image_const = pub_inputs.image_constant();
        let context = AirContext::new(trace_info, degrees, 2, options);
        Self {
            context,
            pub_inputs,
            image_const,
        }
    }

    fn context(&self) -> &AirContext<Self::BaseField> {
        &self.context
    }

    fn evaluate_transition<E: FieldElement + From<Self::BaseField>>(
        &self,
        frame: &EvaluationFrame<E>,
        _periodic_values: &[E],
        result: &mut [E],
    ) {
        let current = frame.current()[0];
        let next = frame.next()[0];
        let step_coeff = E::from(self.pub_inputs.step_coeff);
        let image_const = E::from(self.image_const);
        let expected_next = current * current * current + step_coeff * current + image_const;
        result[0] = next - expected_next;
    }

    fn get_assertions(&self) -> Vec<Assertion<Self::BaseField>> {
        let last_step = self.trace_length() - 1;
        vec![
            Assertion::single(0, 0, self.pub_inputs.initial_state),
            Assertion::single(0, last_step, self.pub_inputs.final_state),
        ]
    }
}

/// Núcleo puro de verificação Winterfell STARK compatível com `IWinterfellStarkVerifier.verifyProofEnvelope`.
///
/// Envelope canônico: `image_id (32B) || final_state_be (16B) || winterfell_proof_bytes (...)`.
/// Impõe paridade criptográfica estrita com `contracts/cosmwasm/proof-scheme-router/src/verifiers.rs`.
pub fn verify_winterfell_envelope_core(
    params: &StarkVerifierParams,
    pinned_image_id: B256,
    proof_scheme_id: B256,
    proof_envelope: &[u8],
    public_inputs: &[B256],
) -> (bool, B256) {
    if proof_scheme_id != PROOF_SCHEME_PQ_STARK_HASH {
        return (false, REASON_REJECTED_UNSUPPORTED_PROOF_SCHEME);
    }

    if pinned_image_id == B256::ZERO || !params.is_valid() {
        return (false, REASON_REJECTED_INVALID_PROOF);
    }

    if proof_envelope.len() <= MIN_WINTERFELL_ENVELOPE_BYTES || public_inputs.len() != 2 {
        return (false, REASON_REJECTED_INVALID_PROOF);
    }

    let mut image_id = [0u8; 32];
    image_id.copy_from_slice(&proof_envelope[0..32]);
    if image_id != pinned_image_id.0 {
        return (false, REASON_REJECTED_INVALID_PROOF);
    }

    let initial_state = ArkheStarkPublicInputs::bytes32_to_field(&public_inputs[0].0);
    let step_coeff = ArkheStarkPublicInputs::bytes32_to_field(&public_inputs[1].0);

    let mut final_state_bytes = [0u8; 16];
    final_state_bytes.copy_from_slice(&proof_envelope[32..48]);
    let final_state = BaseElement::new(u128::from_be_bytes(final_state_bytes));

    let expected_final = ArkheStarkPublicInputs::compute_expected_final_state(
        &image_id,
        initial_state,
        step_coeff,
        params.trace_length as usize,
    );
    if final_state != expected_final {
        return (false, REASON_REJECTED_INVALID_PROOF);
    }

    let Ok(winter_proof) = WinterProof::from_bytes(&proof_envelope[48..]) else {
        return (false, REASON_REJECTED_INVALID_PROOF);
    };

    let opts = winter_proof.options();
    let fri_opts = opts.to_fri_options();
    if winter_proof.context.trace_info().length() != params.trace_length as usize
        || opts.blowup_factor() != params.blowup_factor as usize
        || opts.num_queries() < params.num_queries as usize
        || opts.grinding_factor() < params.grinding_factor
        || fri_opts.folding_factor() != params.fri_folding_factor as usize
        || fri_opts.remainder_max_degree() > params.fri_remainder_max_degree as usize
    {
        return (false, REASON_REJECTED_INVALID_PROOF);
    }

    let pub_inputs = ArkheStarkPublicInputs {
        image_id,
        initial_state,
        step_coeff,
        final_state,
    };

    let acceptable = AcceptableOptions::MinConjecturedSecurity(params.min_security_bits);
    match winter_verifier::verify::<
        ArkheStarkAir,
        Blake3_256<BaseElement>,
        DefaultRandomCoin<Blake3_256<BaseElement>>,
        MerkleTree<Blake3_256<BaseElement>>,
    >(winter_proof, pub_inputs, &acceptable)
    {
        Ok(()) => (true, REASON_APPROVED),
        Err(_) => (false, REASON_REJECTED_INVALID_PROOF),
    }
}

sol_storage! {
    /// Contrato Arbitrum Stylus de produção que implementa `IWinterfellStarkVerifier`.
    #[entrypoint]
    pub struct WinterfellStarkVerifier {
        bytes32 pinned_image_id;
        uint32 min_security_bits;
        uint32 trace_length;
        uint32 blowup_factor;
        uint32 num_queries;
        uint32 grinding_factor;
        uint32 fri_folding_factor;
        uint32 fri_remainder_max_degree;
        bool initialized;
    }
}

#[public]
impl WinterfellStarkVerifier {
    /// Inicialização única e imutável dos parâmetros AIR/FRI e `pinnedImageId`.
    /// Falha fechada caso já inicializado, `pinned_image_id == 0` ou `min_security_bits < 96`.
    #[allow(clippy::too_many_arguments)]
    pub fn initialize(
        &mut self,
        pinned_image_id: B256,
        min_security_bits: u32,
        trace_length: u32,
        blowup_factor: u32,
        num_queries: u32,
        grinding_factor: u32,
        fri_folding_factor: u32,
        fri_remainder_max_degree: u32,
    ) -> Result<(), Vec<u8>> {
        if self.initialized.get() {
            return Err(b"ALREADY_INITIALIZED".to_vec());
        }
        let params = StarkVerifierParams {
            trace_length,
            blowup_factor,
            num_queries,
            grinding_factor,
            fri_folding_factor,
            fri_remainder_max_degree,
            min_security_bits,
        };
        if pinned_image_id == B256::ZERO || !params.is_valid() {
            return Err(b"INVALID_STARK_PARAMETERS".to_vec());
        }

        self.pinned_image_id.set(pinned_image_id);
        self.min_security_bits.set(U32::from(min_security_bits));
        self.trace_length.set(U32::from(trace_length));
        self.blowup_factor.set(U32::from(blowup_factor));
        self.num_queries.set(U32::from(num_queries));
        self.grinding_factor.set(U32::from(grinding_factor));
        self.fri_folding_factor.set(U32::from(fri_folding_factor));
        self.fri_remainder_max_degree
            .set(U32::from(fri_remainder_max_degree));
        self.initialized.set(true);
        Ok(())
    }

    /// Ponto de entrada EVM compatível com `IProofSchemeVerifier.verifyProofEnvelope`.
    pub fn verify_proof_envelope(
        &self,
        proof_scheme_id: B256,
        proof_envelope: Bytes,
        public_inputs: Vec<B256>,
    ) -> (bool, B256) {
        if !self.initialized.get() {
            return (false, REASON_REJECTED_UNSUPPORTED_PROOF_SCHEME);
        }
        let params = StarkVerifierParams {
            trace_length: self.trace_length.get().to::<u32>(),
            blowup_factor: self.blowup_factor.get().to::<u32>(),
            num_queries: self.num_queries.get().to::<u32>(),
            grinding_factor: self.grinding_factor.get().to::<u32>(),
            fri_folding_factor: self.fri_folding_factor.get().to::<u32>(),
            fri_remainder_max_degree: self.fri_remainder_max_degree.get().to::<u32>(),
            min_security_bits: self.min_security_bits.get().to::<u32>(),
        };
        verify_winterfell_envelope_core(
            &params,
            self.pinned_image_id.get(),
            proof_scheme_id,
            proof_envelope.as_ref(),
            &public_inputs,
        )
    }

    /// Retorna o piso mínimo de bits de segurança conjecturados (`>= 96`), compatível com `IWinterfellStarkVerifier.minSecurityBits`.
    pub fn min_security_bits(&self) -> u32 {
        self.min_security_bits.get().to::<u32>()
    }

    /// Retorna o identificador de imagem AIR fixado, compatível com `IWinterfellStarkVerifier.pinnedImageId`.
    pub fn pinned_image_id(&self) -> B256 {
        self.pinned_image_id.get()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use stylus_sdk::alloy_primitives::keccak256;

    #[derive(Deserialize)]
    struct GoldenVectorsFile {
        vectors: Vec<GoldenVectorEntry>,
    }

    #[derive(Deserialize)]
    struct GoldenVectorEntry {
        id: String,
        proof_scheme_id: String,
        image_id_hex: String,
        proof_bytes_hex: String,
        public_inputs_hex: Vec<String>,
    }

    fn load_pq_stark_golden_vector() -> (B256, Vec<u8>, Vec<B256>) {
        let raw = include_str!("../../../../circuits/schemes/test_vectors.json");
        let parsed: GoldenVectorsFile =
            serde_json::from_str(raw).expect("JSON de vetores dourados deve ser válido");
        let entry = parsed
            .vectors
            .into_iter()
            .find(|v| v.id == "VEC-PQSTARK-001")
            .expect("vetor VEC-PQSTARK-001 deve existir em circuits/schemes/test_vectors.json");
        assert_eq!(entry.proof_scheme_id, "PROOF_SCHEME_PQ_STARK_HASH");

        let image_bytes = hex::decode(&entry.image_id_hex).expect("image_id_hex válido");
        let image_id = B256::from_slice(&image_bytes);
        let proof_envelope = hex::decode(&entry.proof_bytes_hex).expect("proof_bytes_hex válido");
        let public_inputs: Vec<B256> = entry
            .public_inputs_hex
            .iter()
            .map(|h| B256::from_slice(&hex::decode(h).expect("public_input hex válido")))
            .collect();

        (image_id, proof_envelope, public_inputs)
    }

    #[test]
    fn test_reason_codes_and_abi_selectors_match_solidity() {
        assert_eq!(REASON_APPROVED, keccak256("APPROVED"));
        assert_eq!(
            REASON_REJECTED_UNSUPPORTED_PROOF_SCHEME,
            keccak256("REJECTED_UNSUPPORTED_PROOF_SCHEME")
        );
        assert_eq!(
            REASON_REJECTED_INVALID_PROOF,
            keccak256("REJECTED_INVALID_PROOF")
        );
        assert_eq!(
            PROOF_SCHEME_PQ_STARK_HASH,
            keccak256("PROOF_SCHEME_PQ_STARK_HASH")
        );

        assert_eq!(
            VERIFY_PROOF_ENVELOPE_SELECTOR,
            keccak256("verifyProofEnvelope(bytes32,bytes,bytes32[])").as_slice()[0..4]
        );
        assert_eq!(
            MIN_SECURITY_BITS_SELECTOR,
            keccak256("minSecurityBits()").as_slice()[0..4]
        );
        assert_eq!(
            PINNED_IMAGE_ID_SELECTOR,
            keccak256("pinnedImageId()").as_slice()[0..4]
        );
    }

    #[test]
    fn test_stylus_winterfell_matches_cosmwasm_golden_vectors() {
        let (image_id, proof_envelope, public_inputs) = load_pq_stark_golden_vector();
        let params = StarkVerifierParams::canonical_default();

        // 1. Vetor dourado real VEC-PQSTARK-001 deve passar integralmente no verificador winter-verifier-0.13.
        let (valid, reason) = verify_winterfell_envelope_core(
            &params,
            image_id,
            PROOF_SCHEME_PQ_STARK_HASH,
            &proof_envelope,
            &public_inputs,
        );
        assert!(valid, "vetor dourado VEC-PQSTARK-001 deve ser aprovado");
        assert_eq!(reason, REASON_APPROVED);

        // 2. Mutação de 1 bit no corpo da prova Winterfell deve falhar fechado.
        let mut tampered_proof = proof_envelope.clone();
        let last_idx = tampered_proof.len() - 1;
        tampered_proof[last_idx] ^= 0x01;
        let (ok_tampered, reason_tampered) = verify_winterfell_envelope_core(
            &params,
            image_id,
            PROOF_SCHEME_PQ_STARK_HASH,
            &tampered_proof,
            &public_inputs,
        );
        assert!(!ok_tampered, "prova Winterfell adulterada deve falhar");
        assert_eq!(reason_tampered, REASON_REJECTED_INVALID_PROOF);

        // 3. Mutação de 1 bit nas entradas públicas deve falhar fechado.
        let mut tampered_inputs = public_inputs.clone();
        tampered_inputs[0].0[31] ^= 0x01;
        let (ok_inputs, reason_inputs) = verify_winterfell_envelope_core(
            &params,
            image_id,
            PROOF_SCHEME_PQ_STARK_HASH,
            &proof_envelope,
            &tampered_inputs,
        );
        assert!(!ok_inputs, "entradas públicas mutadas devem falhar");
        assert_eq!(reason_inputs, REASON_REJECTED_INVALID_PROOF);

        // 4. `pinned_image_id` divergente deve falhar fechado.
        let wrong_image_id = B256::from([0x22u8; 32]);
        let (ok_img, reason_img) = verify_winterfell_envelope_core(
            &params,
            wrong_image_id,
            PROOF_SCHEME_PQ_STARK_HASH,
            &proof_envelope,
            &public_inputs,
        );
        assert!(!ok_img, "imageId divergente deve falhar fechado");
        assert_eq!(reason_img, REASON_REJECTED_INVALID_PROOF);

        // 5. `min_security_bits < 96` deve falhar fechado.
        let mut weak_params = params;
        weak_params.min_security_bits = 95;
        let (ok_weak, reason_weak) = verify_winterfell_envelope_core(
            &weak_params,
            image_id,
            PROOF_SCHEME_PQ_STARK_HASH,
            &proof_envelope,
            &public_inputs,
        );
        assert!(!ok_weak, "minSecurityBits < 96 deve falhar fechado");
        assert_eq!(reason_weak, REASON_REJECTED_INVALID_PROOF);

        // 6. Esquema não suportado (ex.: BN254) deve retornar REJECTED_UNSUPPORTED_PROOF_SCHEME.
        let bn254_scheme = keccak256("PROOF_SCHEME_BN254_GROTH16");
        let (ok_scheme, reason_scheme) = verify_winterfell_envelope_core(
            &params,
            image_id,
            bn254_scheme,
            &proof_envelope,
            &public_inputs,
        );
        assert!(!ok_scheme, "esquema diferente deve falhar fechado");
        assert_eq!(reason_scheme, REASON_REJECTED_UNSUPPORTED_PROOF_SCHEME);
    }
}
