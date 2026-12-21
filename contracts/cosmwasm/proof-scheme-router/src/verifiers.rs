use ark_bls12_381::{Bls12_381, Fr as BlsFr, G1Affine as BlsG1, G2Affine as BlsG2};
use ark_bn254::{Bn254, Fr as BnFr, G1Affine as BnG1, G2Affine as BnG2};
use ark_ec::AffineRepr;
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::{prepare_verifying_key, Groth16, Proof, VerifyingKey};
use ark_serialize::CanonicalDeserialize;
use arkhe_cw_secp256k1::{validate_compact_low_s_signature, CompactSignatureError};
use cosmwasm_std::Api;
use sha2::{Digest, Sha256};
use winter_crypto::{hashers::Blake3_256, DefaultRandomCoin, MerkleTree};
use winter_math::fields::f128::BaseElement;
use winter_verifier::{AcceptableOptions, Proof as WinterProof};

use crate::error::ContractError;
use crate::msg::TeeAttestationEnvelope;
use crate::stark_air::{ArkheStarkAir, ArkheStarkPublicInputs};
use crate::state::{Config, ProofSchemePolicy, VerifierBackend};

/// Prefixo de separação de domínio canônico importado diretamente de `arkhe-tee` (`ARKHE-TEE-COATTEST-V2`).
pub use arkhe_cw_secp256k1::{is_low_s, SECP256K1_HALF_N, SECP256K1_N};
pub use arkhe_tee::co_attestation::CO_ATTESTATION_DOMAIN;
pub const PQ_STARK_DOMAIN: &[u8] = b"ARKHE-PQ-STARK-HASH-V1";

/// Valida os limites da assinatura compacta `r || s` antes de `secp256k1_verify`.
fn validate_compact_signature_low_s(sig: &[u8], signer: &str) -> Result<(), ContractError> {
    match validate_compact_low_s_signature(sig) {
        Ok(()) => Ok(()),
        Err(CompactSignatureError::HighS) => Err(ContractError::HighSSignature {
            signer: signer.to_string(),
        }),
        Err(err) => Err(ContractError::InvalidTeeAttestation {
            reason: err.to_string(),
        }),
    }
}

/// Calcula o hash SHA-256 canônico assinado pelo atestador WAVS/SGX, vinculando explicitamente
/// `chain_id` e `contract_addr` para impedir replay entre cadeias ou contratos.
pub fn compute_tee_signing_hash(
    chain_id: &str,
    contract_addr: &str,
    measurement_norm: &str,
    report_data: &[u8; 64],
    issued_at: u64,
) -> [u8; 32] {
    let mut msg_hasher = Sha256::new();
    msg_hasher.update(CO_ATTESTATION_DOMAIN);
    msg_hasher.update(b"|");
    msg_hasher.update(chain_id.as_bytes());
    msg_hasher.update(b"|");
    msg_hasher.update(contract_addr.as_bytes());
    msg_hasher.update(b"|");
    msg_hasher.update(measurement_norm.as_bytes());
    msg_hasher.update(b"|");
    msg_hasher.update(report_data);
    msg_hasher.update(b"|");
    msg_hasher.update(issued_at.to_be_bytes());
    msg_hasher.finalize().into()
}

/// Valida uma chave de verificação Groth16 comprimida (`ark_groth16::VerifyingKey`) fixada por governança.
pub fn validate_verifying_key(
    backend: &VerifierBackend,
    vk_bytes: &[u8],
) -> Result<(), ContractError> {
    if vk_bytes.is_empty() {
        return Err(ContractError::InvalidVerifyingKey {
            reason: "chave de verificação Groth16 vazia".into(),
        });
    }
    match backend {
        VerifierBackend::Bn254Groth16 => {
            let vk = VerifyingKey::<Bn254>::deserialize_compressed(vk_bytes).map_err(|_| {
                ContractError::InvalidVerifyingKey {
                    reason: "chave de verificação BN254 Groth16 malformada ou fora do subgrupo"
                        .into(),
                }
            })?;
            if vk.alpha_g1.is_zero()
                || vk.beta_g2.is_zero()
                || vk.gamma_g2.is_zero()
                || vk.delta_g2.is_zero()
                || vk.gamma_abc_g1.len() < 2
                || vk.gamma_abc_g1.iter().any(|p| p.is_zero())
            {
                return Err(ContractError::InvalidVerifyingKey {
                    reason: "chave de verificação BN254 Groth16 degenerada ou com IC insuficiente"
                        .into(),
                });
            }
            Ok(())
        }
        VerifierBackend::Bls12381Groth16 => {
            let vk = VerifyingKey::<Bls12_381>::deserialize_compressed(vk_bytes).map_err(|_| {
                ContractError::InvalidVerifyingKey {
                    reason: "chave de verificação BLS12-381 Groth16 malformada ou fora do subgrupo"
                        .into(),
                }
            })?;
            if vk.alpha_g1.is_zero()
                || vk.beta_g2.is_zero()
                || vk.gamma_g2.is_zero()
                || vk.delta_g2.is_zero()
                || vk.gamma_abc_g1.len() < 2
                || vk.gamma_abc_g1.iter().any(|p| p.is_zero())
            {
                return Err(ContractError::InvalidVerifyingKey {
                    reason:
                        "chave de verificação BLS12-381 Groth16 degenerada ou com IC insuficiente"
                            .into(),
                });
            }
            Ok(())
        }
        VerifierBackend::PqHashStark => Err(ContractError::InvalidVerifyingKey {
            reason: "esquema PQ STARK não utiliza chave de verificação Groth16".into(),
        }),
    }
}

/// Deriva `report_data` de 64 bytes vinculando explicitamente `scheme_id`, `action_digest`,
/// `proof_digest` e `workload_id` por delegação direta a `arkhe-tee`:
/// `SHA-256("ARKHE-TEE-COATTEST-V2" || scheme_id || action_digest || proof_digest || workload_id)`
/// nos primeiros 32 bytes e zeros nos 32 bytes finais.
///
/// Compatível byte-a-byte com `WavsSgxTeeVerifier.sol` (EVM) e `arkhe-tee`.
pub fn derive_co_attestation_report_data(
    scheme_id: &str,
    action_digest: &[u8; 32],
    workload_id: &[u8; 32],
    proof_digest: &[u8; 32],
) -> [u8; 64] {
    arkhe_tee::co_attestation::derive_co_attestation_report_data_with_workload_bytes(
        scheme_id.as_bytes(),
        action_digest,
        proof_digest,
        workload_id,
    )
}

/// Decodifica um `workload_id` canônico de 32 bytes (hex normalizado), rejeitando
/// fail-closed valores vazios, malformados ou compostos apenas por zeros.
pub fn decode_non_zero_workload_id(raw: &str) -> Result<[u8; 32], ContractError> {
    let bytes = decode_hex32(raw).map_err(|reason| ContractError::WorkloadIdMismatch {
        reason: format!("workload_id ausente ou inválido: {reason}"),
    })?;
    if bytes == [0u8; 32] {
        return Err(ContractError::WorkloadIdMismatch {
            reason: "workload_id ausente ou composto apenas por zeros".into(),
        });
    }
    Ok(bytes)
}

/// Valida que `public_inputs_hex[1]` da prova ZK/PQ compromete exatamente o mesmo
/// `workload_id` da ação (mod `Fr` para Groth16 BN254/BLS12-381 e 32 bytes exatos para PQ STARK).
pub fn verify_public_input_workload_id(
    backend: &VerifierBackend,
    public_inputs_hex: &[String],
    expected_workload_id: &[u8; 32],
) -> Result<(), ContractError> {
    let raw_input1 = public_inputs_hex
        .get(1)
        .ok_or_else(|| ContractError::WorkloadIdMismatch {
            reason: "public_inputs[1] ausente para vínculo criptográfico de workload_id".into(),
        })?;
    let input1_bytes =
        decode_hex32(raw_input1).map_err(|reason| ContractError::WorkloadIdMismatch {
            reason: format!("public_inputs[1] inválido para workload_id: {reason}"),
        })?;

    match backend {
        VerifierBackend::Bn254Groth16 => {
            let input1_fr = BnFr::from_be_bytes_mod_order(&input1_bytes);
            let expected_fr = BnFr::from_be_bytes_mod_order(expected_workload_id);
            if input1_fr != expected_fr {
                return Err(ContractError::WorkloadIdMismatch {
                    reason: "public_inputs[1] da prova BN254 diverge do workload_id da ação".into(),
                });
            }
        }
        VerifierBackend::Bls12381Groth16 => {
            let input1_fr = BlsFr::from_be_bytes_mod_order(&input1_bytes);
            let expected_fr = BlsFr::from_be_bytes_mod_order(expected_workload_id);
            if input1_fr != expected_fr {
                return Err(ContractError::WorkloadIdMismatch {
                    reason: "public_inputs[1] da prova BLS12-381 diverge do workload_id da ação"
                        .into(),
                });
            }
        }
        VerifierBackend::PqHashStark => {
            if &input1_bytes != expected_workload_id {
                return Err(ContractError::WorkloadIdMismatch {
                    reason: "public_inputs[1] da prova PQ STARK diverge do workload_id da ação"
                        .into(),
                });
            }
        }
    }

    Ok(())
}

pub fn decode_hex(raw: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim());
    if trimmed.is_empty() || !trimmed.len().is_multiple_of(2) {
        return Err("string hexadecimal inválida".into());
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let hi = nibble(chunk[0])?;
        let lo = nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("caractere hexadecimal inválido".into()),
    }
}

pub fn decode_hex32(raw: &str) -> Result<[u8; 32], String> {
    let bytes = decode_hex(raw)?;
    if bytes.len() != 32 {
        return Err(format!("esperados 32 bytes, obtidos {}", bytes.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Converte 32 bytes big-endian em escalar canônico `F` rejeitando valores `>= F::MODULUS`.
fn parse_canonical_scalar<F: PrimeField>(raw: &[u8; 32]) -> Result<F, ContractError> {
    let bigint = F::BigInt::default();
    let repr_bytes = bigint.to_bytes_le();
    if repr_bytes.len() != 32 {
        return Err(ContractError::InvalidProof {
            reason: "tamanho de escalar incompatível".into(),
        });
    }
    let candidate = F::from_be_bytes_mod_order(raw);
    let canonical_be = candidate.into_bigint().to_bytes_be();
    let mut padded = [0u8; 32];
    let offset = 32usize.saturating_sub(canonical_be.len());
    padded[offset..].copy_from_slice(&canonical_be[canonical_be.len().saturating_sub(32)..]);
    if &padded != raw {
        return Err(ContractError::InvalidProof {
            reason: "entrada pública escalar não-canônica (>= ordem do corpo Fr)".into(),
        });
    }
    Ok(candidate)
}

/// Despacha a verificação criptográfica do envelope de prova conforme a política fixada por governança.
pub fn verify_proof_by_backend(
    policy: &ProofSchemePolicy,
    proof_envelope: &[u8],
    public_inputs_hex: &[String],
) -> Result<(), ContractError> {
    match policy.backend {
        VerifierBackend::Bn254Groth16 => {
            let vk_bytes =
                policy
                    .verifying_key
                    .as_ref()
                    .ok_or_else(|| ContractError::InvalidProof {
                        reason: "chave de verificação BN254 Groth16 não configurada por governança"
                            .into(),
                    })?;
            verify_bn254_groth16(vk_bytes.as_slice(), proof_envelope, public_inputs_hex)
        }
        VerifierBackend::Bls12381Groth16 => {
            let vk_bytes =
                policy
                    .verifying_key
                    .as_ref()
                    .ok_or_else(|| ContractError::InvalidProof {
                        reason:
                            "chave de verificação BLS12-381 Groth16 não configurada por governança"
                                .into(),
                    })?;
            verify_bls12_381_groth16(vk_bytes.as_slice(), proof_envelope, public_inputs_hex)
        }
        VerifierBackend::PqHashStark => {
            verify_pq_hash_stark(policy, proof_envelope, public_inputs_hex)
        }
    }
}

/// Verificador Groth16 BN254 com chave de verificação fixada por governança (`ark-groth16` + `ark-bn254`).
/// Envelope: `A_compressed (32B) || B_compressed (64B) || C_compressed (32B)` = 128 bytes.
fn verify_bn254_groth16(
    vk_bytes: &[u8],
    proof_envelope: &[u8],
    public_inputs_hex: &[String],
) -> Result<(), ContractError> {
    if vk_bytes.is_empty() || proof_envelope.len() != 128 || public_inputs_hex.is_empty() {
        return Err(ContractError::InvalidProof {
            reason: "envelope BN254 Groth16, VK ou entradas públicas com tamanho inválido".into(),
        });
    }

    let vk = VerifyingKey::<Bn254>::deserialize_compressed(vk_bytes).map_err(|_| {
        ContractError::InvalidProof {
            reason: "chave de verificação BN254 Groth16 malformada ou fora do subgrupo".into(),
        }
    })?;
    if vk.alpha_g1.is_zero()
        || vk.beta_g2.is_zero()
        || vk.gamma_g2.is_zero()
        || vk.delta_g2.is_zero()
        || vk.gamma_abc_g1.len() != public_inputs_hex.len() + 1
        || vk.gamma_abc_g1.iter().any(|p| p.is_zero())
    {
        return Err(ContractError::InvalidProof {
            reason:
                "chave de verificação BN254 Groth16 inválida ou incompatível com entradas públicas"
                    .into(),
        });
    }

    let a = BnG1::deserialize_compressed(&proof_envelope[0..32]).map_err(|_| {
        ContractError::InvalidProof {
            reason: "ponto G1 A inválido em BN254".into(),
        }
    })?;
    let b = BnG2::deserialize_compressed(&proof_envelope[32..96]).map_err(|_| {
        ContractError::InvalidProof {
            reason: "ponto G2 B inválido em BN254".into(),
        }
    })?;
    let c = BnG1::deserialize_compressed(&proof_envelope[96..128]).map_err(|_| {
        ContractError::InvalidProof {
            reason: "ponto G1 C inválido em BN254".into(),
        }
    })?;

    if a.is_zero() || b.is_zero() || c.is_zero() {
        return Err(ContractError::InvalidProof {
            reason: "ponto degenerado em prova BN254".into(),
        });
    }

    let mut public_inputs = Vec::with_capacity(public_inputs_hex.len());
    for raw_hex in public_inputs_hex {
        let bytes =
            decode_hex32(raw_hex).map_err(|reason| ContractError::InvalidProof { reason })?;
        public_inputs.push(parse_canonical_scalar::<BnFr>(&bytes)?);
    }

    let proof = Proof::<Bn254> { a, b, c };
    let pvk = prepare_verifying_key(&vk);
    let valid = Groth16::<Bn254>::verify_proof(&pvk, &proof, &public_inputs).map_err(|_| {
        ContractError::InvalidProof {
            reason: "erro interno na verificação de pareamento BN254 Groth16".into(),
        }
    })?;
    if !valid {
        return Err(ContractError::InvalidProof {
            reason: "verificação de pareamento BN254 Groth16 falhou".into(),
        });
    }
    Ok(())
}

/// Verificador Groth16 BLS12-381 com chave de verificação fixada por governança (`ark-groth16` + `ark-bls12-381`).
/// Envelope: `A_compressed (48B) || B_compressed (96B) || C_compressed (48B)` = 192 bytes.
fn verify_bls12_381_groth16(
    vk_bytes: &[u8],
    proof_envelope: &[u8],
    public_inputs_hex: &[String],
) -> Result<(), ContractError> {
    if vk_bytes.is_empty() || proof_envelope.len() != 192 || public_inputs_hex.is_empty() {
        return Err(ContractError::InvalidProof {
            reason: "envelope BLS12-381 Groth16, VK ou entradas públicas com tamanho inválido"
                .into(),
        });
    }

    let vk = VerifyingKey::<Bls12_381>::deserialize_compressed(vk_bytes).map_err(|_| {
        ContractError::InvalidProof {
            reason: "chave de verificação BLS12-381 Groth16 malformada ou fora do subgrupo".into(),
        }
    })?;
    if vk.alpha_g1.is_zero()
        || vk.beta_g2.is_zero()
        || vk.gamma_g2.is_zero()
        || vk.delta_g2.is_zero()
        || vk.gamma_abc_g1.len() != public_inputs_hex.len() + 1
        || vk.gamma_abc_g1.iter().any(|p| p.is_zero())
    {
        return Err(ContractError::InvalidProof {
            reason:
                "chave de verificação BLS12-381 Groth16 inválida ou incompatível com entradas públicas"
                    .into(),
        });
    }

    let a = BlsG1::deserialize_compressed(&proof_envelope[0..48]).map_err(|_| {
        ContractError::InvalidProof {
            reason: "ponto G1 A inválido em BLS12-381".into(),
        }
    })?;
    let b = BlsG2::deserialize_compressed(&proof_envelope[48..144]).map_err(|_| {
        ContractError::InvalidProof {
            reason: "ponto G2 B inválido em BLS12-381".into(),
        }
    })?;
    let c = BlsG1::deserialize_compressed(&proof_envelope[144..192]).map_err(|_| {
        ContractError::InvalidProof {
            reason: "ponto G1 C inválido em BLS12-381".into(),
        }
    })?;

    if a.is_zero() || b.is_zero() || c.is_zero() {
        return Err(ContractError::InvalidProof {
            reason: "ponto degenerado em prova BLS12-381".into(),
        });
    }

    let mut public_inputs = Vec::with_capacity(public_inputs_hex.len());
    for raw_hex in public_inputs_hex {
        let bytes =
            decode_hex32(raw_hex).map_err(|reason| ContractError::InvalidProof { reason })?;
        public_inputs.push(parse_canonical_scalar::<BlsFr>(&bytes)?);
    }

    let proof = Proof::<Bls12_381> { a, b, c };
    let pvk = prepare_verifying_key(&vk);
    let valid = Groth16::<Bls12_381>::verify_proof(&pvk, &proof, &public_inputs).map_err(|_| {
        ContractError::InvalidProof {
            reason: "erro interno na verificação de pareamento BLS12-381 Groth16".into(),
        }
    })?;
    if !valid {
        return Err(ContractError::InvalidProof {
            reason: "verificação de pareamento BLS12-381 Groth16 falhou".into(),
        });
    }
    Ok(())
}

/// Verificador STARK pós-quântico real via `winter-verifier` (BLAKE3-256 + FRI + AIR `ArkheStarkAir`).
/// Envelope: `image_id (32B) || final_state_be (16B) || winterfell_proof_bytes (...)`.
fn verify_pq_hash_stark(
    policy: &ProofSchemePolicy,
    proof_envelope: &[u8],
    public_inputs_hex: &[String],
) -> Result<(), ContractError> {
    if proof_envelope.len() <= 48 || public_inputs_hex.len() != 2 {
        return Err(ContractError::InvalidProof {
            reason: "envelope PQ STARK ou entradas públicas com tamanho inválido".into(),
        });
    }

    let stark_params = policy
        .stark_params
        .as_ref()
        .ok_or_else(|| ContractError::InvalidProof {
            reason: "parâmetros AIR/FRI PQ STARK não configurados por governança".into(),
        })?;

    if stark_params.trace_length < 8
        || !stark_params.trace_length.is_power_of_two()
        || stark_params.blowup_factor < 8
        || !stark_params.blowup_factor.is_power_of_two()
        || stark_params.min_security_bits < 96
    {
        return Err(ContractError::InvalidProof {
            reason: "parâmetros AIR/FRI PQ STARK abaixo do piso de segurança".into(),
        });
    }

    let mut image_id = [0u8; 32];
    image_id.copy_from_slice(&proof_envelope[0..32]);

    if policy.pinned_image_id_hex.trim().is_empty() {
        return Err(ContractError::InvalidProof {
            reason: "pinned_image_id_hex obrigatório para verificação PQ STARK".into(),
        });
    }
    let pinned = decode_hex32(&policy.pinned_image_id_hex)
        .map_err(|reason| ContractError::InvalidProof { reason })?;
    if image_id != pinned {
        return Err(ContractError::InvalidProof {
            reason: "image_id PQ STARK divergente do valor fixado por governança".into(),
        });
    }

    let x0_bytes = decode_hex32(&public_inputs_hex[0])
        .map_err(|reason| ContractError::InvalidProof { reason })?;
    let x1_bytes = decode_hex32(&public_inputs_hex[1])
        .map_err(|reason| ContractError::InvalidProof { reason })?;
    let initial_state = ArkheStarkPublicInputs::bytes32_to_field(&x0_bytes);
    let step_coeff = ArkheStarkPublicInputs::bytes32_to_field(&x1_bytes);

    let final_state_u128 = u128::from_be_bytes(proof_envelope[32..48].try_into().unwrap());
    let final_state = BaseElement::new(final_state_u128);

    // Vincula também o estado final determinístico ao trace esperado pela AIR.
    let expected_final = ArkheStarkPublicInputs::compute_expected_final_state(
        &image_id,
        initial_state,
        step_coeff,
        stark_params.trace_length as usize,
    );
    if final_state != expected_final {
        return Err(ContractError::InvalidProof {
            reason: "estado final PQ STARK divergente da transição AIR esperada".into(),
        });
    }

    let winter_proof = WinterProof::from_bytes(&proof_envelope[48..]).map_err(|_| {
        ContractError::InvalidProof {
            reason: "falha ao desserializar prova Winterfell STARK".into(),
        }
    })?;

    // Impõe estritamente os parâmetros AIR/FRI fixados por governança.
    let opts = winter_proof.options();
    let fri_opts = opts.to_fri_options();
    if winter_proof.context.trace_info().length() != stark_params.trace_length as usize
        || opts.blowup_factor() != stark_params.blowup_factor as usize
        || opts.num_queries() < stark_params.num_queries as usize
        || opts.grinding_factor() < stark_params.grinding_factor
        || fri_opts.folding_factor() != stark_params.fri_folding_factor as usize
        || fri_opts.remainder_max_degree() > stark_params.fri_remainder_max_degree as usize
    {
        return Err(ContractError::InvalidProof {
            reason: "opções FRI/AIR da prova STARK divergem da política fixada por governança"
                .into(),
        });
    }

    let pub_inputs = ArkheStarkPublicInputs {
        image_id,
        initial_state,
        step_coeff,
        final_state,
    };

    let acceptable = AcceptableOptions::MinConjecturedSecurity(stark_params.min_security_bits);
    winter_verifier::verify::<
        ArkheStarkAir,
        Blake3_256<BaseElement>,
        DefaultRandomCoin<Blake3_256<BaseElement>>,
        MerkleTree<Blake3_256<BaseElement>>,
    >(winter_proof, pub_inputs, &acceptable)
    .map_err(|e| ContractError::InvalidProof {
        reason: format!("verificação Winterfell STARK falhou: {e}"),
    })?;

    Ok(())
}

/// Verifica a co-atestação TEE WAVS/SGX obrigatória (vínculo de `workload_id`, medição fixada,
/// frescor, `report_data`, forma canônica low-`s`, vínculo de `chain_id`/`contract_addr` e
/// assinatura secp256k1).
#[allow(clippy::too_many_arguments)]
pub fn verify_tee_co_attestation(
    api: &dyn Api,
    config: &Config,
    chain_id: &str,
    contract_addr: &str,
    now_secs: u64,
    proof_scheme_id: &str,
    action_digest: &[u8; 32],
    workload_id: &[u8; 32],
    proof_digest: &[u8; 32],
    tee: &TeeAttestationEnvelope,
) -> Result<(), ContractError> {
    let tee_workload_id = decode_non_zero_workload_id(&tee.workload_id)?;
    if &tee_workload_id != workload_id {
        return Err(ContractError::WorkloadIdMismatch {
            reason: "workload_id da atestação TEE diverge do workload_id da ação/prova ZK".into(),
        });
    }

    let measurement_norm = tee.measurement_hex.trim().to_ascii_lowercase();
    if !config
        .pinned_tee_measurements_hex
        .iter()
        .any(|m| m.to_ascii_lowercase() == measurement_norm)
    {
        return Err(ContractError::InvalidTeeAttestation {
            reason: "medição de enclave TEE não fixada".into(),
        });
    }

    let pubkey_norm = tee
        .attestor_pubkey_hex
        .trim()
        .strip_prefix("0x")
        .unwrap_or(tee.attestor_pubkey_hex.trim())
        .to_ascii_lowercase();
    if !config.authorized_tee_pubkeys_hex.iter().any(|p| {
        p.trim()
            .strip_prefix("0x")
            .unwrap_or(p.trim())
            .to_ascii_lowercase()
            == pubkey_norm
    }) {
        return Err(ContractError::InvalidTeeAttestation {
            reason: "atestador WAVS/SGX não autorizado".into(),
        });
    }

    if tee.issued_at == 0
        || tee.issued_at > now_secs
        || now_secs.saturating_sub(tee.issued_at) > config.max_tee_age_secs
    {
        return Err(ContractError::InvalidTeeAttestation {
            reason: "atestação TEE fora da janela de frescor".into(),
        });
    }

    let expected_report_data = derive_co_attestation_report_data(
        proof_scheme_id,
        action_digest,
        workload_id,
        proof_digest,
    );
    if tee.report_data.as_slice() != expected_report_data.as_slice() {
        return Err(ContractError::WorkloadIdMismatch {
            reason: "report_data TEE não corresponde ao esquema, ação, workload_id e prova".into(),
        });
    }

    let pubkey_bytes = decode_hex(&pubkey_norm)
        .map_err(|reason| ContractError::InvalidTeeAttestation { reason })?;
    // Impõe verificação explícita `is_low_s` ESTRITAMENTE ANTES de `api.secp256k1_verify`.
    validate_compact_signature_low_s(tee.signature.as_slice(), &pubkey_norm)?;

    let msg_hash = compute_tee_signing_hash(
        chain_id,
        contract_addr,
        &measurement_norm,
        &expected_report_data,
        tee.issued_at,
    );

    let valid_sig = api
        .secp256k1_verify(&msg_hash, tee.signature.as_slice(), &pubkey_bytes)
        .map_err(|_| ContractError::InvalidTeeAttestation {
            reason: "erro ao verificar assinatura secp256k1 do TEE".into(),
        })?;
    if !valid_sig {
        return Err(ContractError::InvalidTeeAttestation {
            reason: "assinatura secp256k1 do atestador WAVS/SGX inválida".into(),
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cosmwasm_std::{Addr, Binary};

    #[test]
    fn co_attestation_v2_matches_evm_and_arkhe_tee_golden_vector() {
        assert_eq!(CO_ATTESTATION_DOMAIN, b"ARKHE-TEE-COATTEST-V2");
        let action_digest = [0x11u8; 32];
        let proof_digest = [0x22u8; 32];
        let workload_a = [0x33u8; 32];
        let workload_b = [0x0bu8; 32];

        let report_data_a = derive_co_attestation_report_data(
            "PROOF_SCHEME_BN254_GROTH16",
            &action_digest,
            &workload_a,
            &proof_digest,
        );
        let report_data_b = derive_co_attestation_report_data(
            "PROOF_SCHEME_BN254_GROTH16",
            &action_digest,
            &workload_b,
            &proof_digest,
        );

        let expected_canonical =
            decode_hex32("0x8dffe1ff6e022b12de4c5a6f9e2233b0f9db456ec0acecbbb62a266eaeaebe1e")
                .unwrap();

        assert_eq!(&report_data_a[..32], &expected_canonical);
        assert_eq!(&report_data_a[32..], &[0u8; 32]);
        assert_eq!(
            report_data_a,
            arkhe_tee::co_attestation::derive_co_attestation_report_data_with_workload_bytes(
                b"PROOF_SCHEME_BN254_GROTH16",
                &action_digest,
                &proof_digest,
                &workload_a,
            )
        );
        assert_ne!(report_data_a, report_data_b);
    }

    #[test]
    fn canonical_backend_dispatch_seam_fails_closed_on_missing_vk_and_malformed_envelopes() {
        use crate::state::{
            ProofSchemeStatus, SCHEME_BLS12_381_GROTH16, SCHEME_BN254_GROTH16, SCHEME_PQ_STARK_HASH,
        };
        use cosmwasm_std::Binary;

        // 1. BN254 sem VK fixada por governança deve falhar fechado.
        let bn254_no_vk = ProofSchemePolicy {
            scheme_id: SCHEME_BN254_GROTH16.into(),
            backend: VerifierBackend::Bn254Groth16,
            status: ProofSchemeStatus::Active,
            sunset_timestamp: 0,
            requires_tee_co_attestation: true,
            pinned_image_id_hex: "00".repeat(32),
            verifying_key: None,
            stark_params: None,
        };
        let err_bn =
            verify_proof_by_backend(&bn254_no_vk, &[1u8; 128], &["01".repeat(32)]).unwrap_err();
        assert!(matches!(err_bn, ContractError::InvalidProof { .. }));

        // 2. BLS12-381 sem VK fixada por governança deve falhar fechado.
        let bls_no_vk = ProofSchemePolicy {
            scheme_id: SCHEME_BLS12_381_GROTH16.into(),
            backend: VerifierBackend::Bls12381Groth16,
            status: ProofSchemeStatus::Active,
            sunset_timestamp: 0,
            requires_tee_co_attestation: true,
            pinned_image_id_hex: "00".repeat(32),
            verifying_key: None,
            stark_params: None,
        };
        let err_bls =
            verify_proof_by_backend(&bls_no_vk, &[1u8; 192], &["01".repeat(32)]).unwrap_err();
        assert!(matches!(err_bls, ContractError::InvalidProof { .. }));

        // 3. Envelope vazio ou truncado com VK presente deve falhar fechado.
        let bn254_empty_env = ProofSchemePolicy {
            verifying_key: Some(Binary::from(vec![1u8; 32])),
            ..bn254_no_vk
        };
        let err_empty = verify_proof_by_backend(&bn254_empty_env, &[], &[]).unwrap_err();
        assert!(matches!(err_empty, ContractError::InvalidProof { .. }));

        // 4. PQ STARK sem parâmetros AIR/FRI fixados deve falhar fechado.
        let pq_no_params = ProofSchemePolicy {
            scheme_id: SCHEME_PQ_STARK_HASH.into(),
            backend: VerifierBackend::PqHashStark,
            status: ProofSchemeStatus::Active,
            sunset_timestamp: 0,
            requires_tee_co_attestation: true,
            pinned_image_id_hex: "11".repeat(32),
            verifying_key: None,
            stark_params: None,
        };
        let err_pq = verify_proof_by_backend(
            &pq_no_params,
            &[0u8; 64],
            &["01".repeat(32), "02".repeat(32)],
        )
        .unwrap_err();
        assert!(matches!(err_pq, ContractError::InvalidProof { .. }));
    }

    fn to_high_s_signature(low_s_sig: &Binary) -> Binary {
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
        assert!(&out[32..] > SECP256K1_HALF_N.as_slice());
        Binary::from(out)
    }

    struct CountingSecp256k1Api {
        inner: cosmwasm_std::testing::MockApi,
        verify_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Api for CountingSecp256k1Api {
        fn addr_validate(&self, input: &str) -> cosmwasm_std::StdResult<Addr> {
            self.inner.addr_validate(input)
        }
        fn addr_canonicalize(
            &self,
            input: &str,
        ) -> cosmwasm_std::StdResult<cosmwasm_std::CanonicalAddr> {
            self.inner.addr_canonicalize(input)
        }
        fn addr_humanize(
            &self,
            canonical: &cosmwasm_std::CanonicalAddr,
        ) -> cosmwasm_std::StdResult<Addr> {
            self.inner.addr_humanize(canonical)
        }
        fn secp256k1_verify(
            &self,
            message_hash: &[u8],
            signature: &[u8],
            public_key: &[u8],
        ) -> Result<bool, cosmwasm_std::VerificationError> {
            self.verify_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner
                .secp256k1_verify(message_hash, signature, public_key)
        }
        fn secp256k1_recover_pubkey(
            &self,
            message_hash: &[u8],
            signature: &[u8],
            recovery_param: u8,
        ) -> Result<Vec<u8>, cosmwasm_std::RecoverPubkeyError> {
            self.inner
                .secp256k1_recover_pubkey(message_hash, signature, recovery_param)
        }
        fn secp256r1_verify(
            &self,
            message_hash: &[u8],
            signature: &[u8],
            public_key: &[u8],
        ) -> Result<bool, cosmwasm_std::VerificationError> {
            self.inner
                .secp256r1_verify(message_hash, signature, public_key)
        }
        fn secp256r1_recover_pubkey(
            &self,
            message_hash: &[u8],
            signature: &[u8],
            recovery_param: u8,
        ) -> Result<Vec<u8>, cosmwasm_std::RecoverPubkeyError> {
            self.inner
                .secp256r1_recover_pubkey(message_hash, signature, recovery_param)
        }
        fn bls12_381_aggregate_g1(
            &self,
            g1s: &[u8],
        ) -> Result<[u8; 48], cosmwasm_std::VerificationError> {
            self.inner.bls12_381_aggregate_g1(g1s)
        }
        fn bls12_381_aggregate_g2(
            &self,
            g2s: &[u8],
        ) -> Result<[u8; 96], cosmwasm_std::VerificationError> {
            self.inner.bls12_381_aggregate_g2(g2s)
        }
        fn bls12_381_pairing_equality(
            &self,
            ps: &[u8],
            qs: &[u8],
            r: &[u8],
            s: &[u8],
        ) -> Result<bool, cosmwasm_std::VerificationError> {
            self.inner.bls12_381_pairing_equality(ps, qs, r, s)
        }
        fn bls12_381_hash_to_g1(
            &self,
            hash_function: cosmwasm_std::HashFunction,
            msg: &[u8],
            dst: &[u8],
        ) -> Result<[u8; 48], cosmwasm_std::VerificationError> {
            self.inner.bls12_381_hash_to_g1(hash_function, msg, dst)
        }
        fn bls12_381_hash_to_g2(
            &self,
            hash_function: cosmwasm_std::HashFunction,
            msg: &[u8],
            dst: &[u8],
        ) -> Result<[u8; 96], cosmwasm_std::VerificationError> {
            self.inner.bls12_381_hash_to_g2(hash_function, msg, dst)
        }
        fn ed25519_verify(
            &self,
            message: &[u8],
            signature: &[u8],
            public_key: &[u8],
        ) -> Result<bool, cosmwasm_std::VerificationError> {
            self.inner.ed25519_verify(message, signature, public_key)
        }
        fn ed25519_batch_verify(
            &self,
            messages: &[&[u8]],
            signatures: &[&[u8]],
            public_keys: &[&[u8]],
        ) -> Result<bool, cosmwasm_std::VerificationError> {
            self.inner
                .ed25519_batch_verify(messages, signatures, public_keys)
        }
        fn debug(&self, message: &str) {
            self.inner.debug(message)
        }
    }

    #[test]
    fn high_s_tee_signature_is_rejected_strictly_before_secp256k1_verify() {
        use cosmwasm_std::testing::MockApi;
        use k256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let verify_calls = Arc::new(AtomicUsize::new(0));
        let spy_api = CountingSecp256k1Api {
            inner: MockApi::default(),
            verify_calls: Arc::clone(&verify_calls),
        };

        let sk = SigningKey::from_bytes((&[0x33u8; 32]).into()).unwrap();
        let pubkey_hex: String = sk
            .verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let measurement_hex = "aa".repeat(32);

        let config = Config {
            governance: Addr::unchecked("governance"),
            evm_hub_chain_id: 1,
            evm_hub_contract: "0x1111111111111111111111111111111111111111".to_string(),
            hub_signer_pubkey: Binary::from(vec![0u8; 32]),
            last_snapshot_nonce: 0,
            max_tee_age_secs: 3600,
            pinned_tee_measurements_hex: vec![measurement_hex.clone()],
            authorized_tee_pubkeys_hex: vec![pubkey_hex.clone()],
        };

        let chain_id = "juno-1";
        let contract_addr = "juno1router";
        let now_secs = 1_800_000_000u64;
        let issued_at = now_secs - 10;
        let scheme_id = "PROOF_SCHEME_BN254_GROTH16";
        let action_digest = [0x11u8; 32];
        let workload_id = [0x0au8; 32];
        let workload_id_hex = "0a".repeat(32);
        let proof_digest = [0x22u8; 32];
        let report_data = derive_co_attestation_report_data(
            scheme_id,
            &action_digest,
            &workload_id,
            &proof_digest,
        );
        let msg_hash = compute_tee_signing_hash(
            chain_id,
            contract_addr,
            &measurement_hex,
            &report_data,
            issued_at,
        );

        let sig: Signature = sk.sign_prehash(&msg_hash).unwrap();
        let low_s_sig = Binary::from(sig.normalize_s().to_bytes().to_vec());
        let high_s_sig = to_high_s_signature(&low_s_sig);
        assert!(is_low_s(low_s_sig.as_slice()));
        assert!(!is_low_s(high_s_sig.as_slice()));

        let make_envelope = |signature: Binary| TeeAttestationEnvelope {
            workload_id: workload_id_hex.clone(),
            measurement_hex: measurement_hex.clone(),
            report_data: Binary::from(report_data.to_vec()),
            issued_at,
            attestor_pubkey_hex: pubkey_hex.clone(),
            signature,
        };

        let err_high_s = verify_tee_co_attestation(
            &spy_api,
            &config,
            chain_id,
            contract_addr,
            now_secs,
            scheme_id,
            &action_digest,
            &workload_id,
            &proof_digest,
            &make_envelope(high_s_sig),
        )
        .unwrap_err();
        assert!(err_high_s.to_string().contains("REJECTED_HIGH_S_SIGNATURE"));
        assert_eq!(verify_calls.load(Ordering::SeqCst), 0);

        verify_tee_co_attestation(
            &spy_api,
            &config,
            chain_id,
            contract_addr,
            now_secs,
            scheme_id,
            &action_digest,
            &workload_id,
            &proof_digest,
            &make_envelope(low_s_sig),
        )
        .unwrap();
        assert_eq!(verify_calls.load(Ordering::SeqCst), 1);
    }
}
