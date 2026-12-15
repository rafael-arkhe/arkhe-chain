use ark_bls12_381::{
    Bls12_381, Fr as BlsFr, G1Affine as BlsG1, G1Projective as BlsG1Projective, G2Affine as BlsG2,
};
use ark_bn254::{
    Bn254, Fr as BnFr, G1Affine as BnG1, G1Projective as BnG1Projective, G2Affine as BnG2,
};
use ark_ec::{pairing::Pairing, AffineRepr, CurveGroup};
use ark_ff::{BigInteger, Field, PrimeField};
use ark_serialize::CanonicalDeserialize;
pub use arkhe_cw_secp256k1::{is_low_s, SECP256K1_HALF_N, SECP256K1_N};
use arkhe_cw_secp256k1::{validate_compact_low_s_signature, CompactSignatureError};
use cosmwasm_schema::cw_serde;
use cosmwasm_std::{Addr, Api, Binary, QuerierWrapper};
use sha2::{Digest, Sha256};

use crate::error::ContractError;
use crate::msg::TeeAttestationEnvelope;
use crate::state::{Config, Groth16VerifyingKey, ProofSchemePolicy, StarkParams, VerifierBackend};

/// Prefixo de separação de domínio canônico importado diretamente de `arkhe-tee` (`ARKHE-TEE-COATTEST-V2`).
pub use arkhe_tee::co_attestation::CO_ATTESTATION_DOMAIN;

/// Separador de domínio canônico do protocolo PQ-STARK/FRI compartilhado com `PqStarkVerifierAdapter.sol`.
pub const PQ_STARK_DOMAIN: &[u8] = b"ARKHE-PQ-STARK-FRI-V1";

/// Primo Goldilocks `p = 2^64 - 2^32 + 1`.
pub const GOLDILOCKS_P: u64 = 18_446_744_069_414_584_321;

/// Raiz primitiva de ordem `2^32` em `F_p`: `7^((p-1)/2^32) mod p`.
const OMEGA_32: u64 = 1_753_635_133_440_165_772;

/// Deslocamento de coset LDE disjunto do subgrupo de traço (`g = 7`).
const COSET_SHIFT: u64 = 7;

/// Inverso multiplicativo de 2 em `F_p`: `(p + 1) / 2`.
const INV_2: u64 = 9_223_372_034_707_292_161;

const STARK_HEADER_BYTES: usize = 164;
const STARK_PROTOCOL_VERSION: u8 = 1;
const STARK_MAX_LOG_TRACE_LEN: u8 = 12;
const STARK_MAX_LOG_BLOWUP: u8 = 5;

const BN254_G1_COMPRESSED_LEN: usize = 32;
const BN254_G2_COMPRESSED_LEN: usize = 64;
const BLS12_381_G1_COMPRESSED_LEN: usize = 48;
const BLS12_381_G2_COMPRESSED_LEN: usize = 96;

/// Contrato de consulta padrão consumido pelo `proof-scheme-router` ao delegar verificação
/// para contratos verificadores externos registrados em `SCHEME_VERIFIERS`.
#[cw_serde]
pub enum VerifierQueryMsg {
    VerifyProofEnvelope {
        proof_scheme_id: String,
        proof_envelope: Binary,
        public_inputs_hex: Vec<String>,
    },
}

/// Resposta canônica de verificação de envelope de prova de contratos verificadores externos.
#[cw_serde]
pub struct VerifyProofEnvelopeResponse {
    pub valid: bool,
    pub reason_code: String,
}

/// Delega a verificação de um envelope de prova para um contrato verificador externo registrado
/// via `SCHEME_VERIFIERS`, falhando fechado em caso de envelope vazio, erro de consulta ou rejeição.
pub fn verify_proof_via_contract(
    querier: &QuerierWrapper,
    verifier: &Addr,
    proof_scheme_id: &str,
    proof_envelope: &Binary,
    public_inputs_hex: &[String],
) -> Result<(), ContractError> {
    if proof_envelope.is_empty() || public_inputs_hex.is_empty() {
        return Err(ContractError::InvalidProof {
            reason: "envelope de prova ou entradas públicas vazios".into(),
        });
    }
    let query_msg = VerifierQueryMsg::VerifyProofEnvelope {
        proof_scheme_id: proof_scheme_id.to_string(),
        proof_envelope: proof_envelope.clone(),
        public_inputs_hex: public_inputs_hex.to_vec(),
    };
    let resp: VerifyProofEnvelopeResponse = querier
        .query_wasm_smart(verifier.as_str(), &query_msg)
        .map_err(|err| ContractError::InvalidProof {
            reason: format!("falha ao consultar contrato verificador '{verifier}': {err}"),
        })?;
    if !resp.valid {
        return Err(ContractError::InvalidProof {
            reason: format!(
                "contrato verificador '{verifier}' rejeitou prova ({})",
                resp.reason_code
            ),
        });
    }
    Ok(())
}

/// Valida os limites da assinatura compacta `r || s` antes de `secp256k1_verify` delegando para
/// `arkhe-cw-secp256k1`.
///
/// Retorna `ContractError::HighSSignature` (`REJECTED_HIGH_S_SIGNATURE`) quando `s > SECP256K1_HALF_N`
/// e `ContractError::InvalidTeeAttestation` para assinatura malformada ou `r`/`s` fora do intervalo.
fn validate_compact_signature_low_s(sig: &[u8], attestor: &str) -> Result<(), ContractError> {
    validate_compact_low_s_signature(sig).map_err(|err| match err {
        CompactSignatureError::HighS => ContractError::HighSSignature {
            attestor: attestor.to_string(),
        },
        other => ContractError::InvalidTeeAttestation {
            reason: other.to_string(),
        },
    })
}

/// Deriva `report_data` de 64 bytes delegando diretamente para `arkhe_tee::co_attestation`:
/// `SHA-256("ARKHE-TEE-COATTEST-V2" || scheme_id || action_digest || proof_digest)` preenchido
/// com 32 bytes zero à direita (compatível com EVM `sha256` e `arkhe-tee`).
pub fn derive_co_attestation_report_data(
    scheme_id: &str,
    action_digest: &[u8; 32],
    proof_digest: &[u8; 32],
) -> [u8; 64] {
    arkhe_tee::co_attestation::derive_co_attestation_report_data_bytes(
        scheme_id.as_bytes(),
        action_digest,
        proof_digest,
    )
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

fn parse_canonical_fr<F: PrimeField>(raw: &str) -> Result<F, String> {
    let bytes = decode_hex32(raw)?;
    let fr = F::from_be_bytes_mod_order(&bytes);
    let canonical = fr.into_bigint().to_bytes_be();
    if canonical.as_slice() != bytes.as_slice() {
        return Err("escalar público fora do corpo escalar F_r".to_string());
    }
    Ok(fr)
}

fn parse_bn254_g1(bytes: &[u8], label: &str) -> Result<BnG1, String> {
    if bytes.len() != BN254_G1_COMPRESSED_LEN {
        return Err(format!(
            "ponto G1 BN254 ({label}) deve ter {BN254_G1_COMPRESSED_LEN} bytes comprimidos"
        ));
    }
    let pt = BnG1::deserialize_compressed(bytes)
        .map_err(|_| format!("ponto G1 BN254 ({label}) inválido ou fora da curva"))?;
    if pt.is_zero() || !pt.is_on_curve() || !pt.is_in_correct_subgroup_assuming_on_curve() {
        return Err(format!(
            "ponto G1 BN254 ({label}) degenerado ou fora do subgrupo"
        ));
    }
    Ok(pt)
}

fn parse_bn254_g2(bytes: &[u8], label: &str) -> Result<BnG2, String> {
    if bytes.len() != BN254_G2_COMPRESSED_LEN {
        return Err(format!(
            "ponto G2 BN254 ({label}) deve ter {BN254_G2_COMPRESSED_LEN} bytes comprimidos"
        ));
    }
    let pt = BnG2::deserialize_compressed(bytes)
        .map_err(|_| format!("ponto G2 BN254 ({label}) inválido ou fora da curva"))?;
    if pt.is_zero() || !pt.is_on_curve() || !pt.is_in_correct_subgroup_assuming_on_curve() {
        return Err(format!(
            "ponto G2 BN254 ({label}) degenerado ou fora do subgrupo"
        ));
    }
    Ok(pt)
}

fn parse_bls12_381_g1(bytes: &[u8], label: &str) -> Result<BlsG1, String> {
    if bytes.len() != BLS12_381_G1_COMPRESSED_LEN {
        return Err(format!(
            "ponto G1 BLS12-381 ({label}) deve ter {BLS12_381_G1_COMPRESSED_LEN} bytes comprimidos"
        ));
    }
    let pt = BlsG1::deserialize_compressed(bytes)
        .map_err(|_| format!("ponto G1 BLS12-381 ({label}) inválido ou fora da curva"))?;
    if pt.is_zero() || !pt.is_on_curve() || !pt.is_in_correct_subgroup_assuming_on_curve() {
        return Err(format!(
            "ponto G1 BLS12-381 ({label}) degenerado ou fora do subgrupo"
        ));
    }
    Ok(pt)
}

fn parse_bls12_381_g2(bytes: &[u8], label: &str) -> Result<BlsG2, String> {
    if bytes.len() != BLS12_381_G2_COMPRESSED_LEN {
        return Err(format!(
            "ponto G2 BLS12-381 ({label}) deve ter {BLS12_381_G2_COMPRESSED_LEN} bytes comprimidos"
        ));
    }
    let pt = BlsG2::deserialize_compressed(bytes)
        .map_err(|_| format!("ponto G2 BLS12-381 ({label}) inválido ou fora da curva"))?;
    if pt.is_zero() || !pt.is_on_curve() || !pt.is_in_correct_subgroup_assuming_on_curve() {
        return Err(format!(
            "ponto G2 BLS12-381 ({label}) degenerado ou fora do subgrupo"
        ));
    }
    Ok(pt)
}

/// Valida todos os pontos de curva e pertinência ao subgrupo de uma chave de verificação Groth16.
pub fn validate_verifying_key(
    backend: &VerifierBackend,
    vk: &Groth16VerifyingKey,
) -> Result<(), ContractError> {
    if vk.ic.len() < 2 {
        return Err(ContractError::InvalidVerifyingKey {
            reason: "chave de verificação Groth16 deve conter ao menos 2 pontos IC".into(),
        });
    }
    match backend {
        VerifierBackend::Bn254Groth16 => {
            let _ = parse_bn254_g1(vk.alpha_g1.as_slice(), "alpha_g1")
                .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
            let _ = parse_bn254_g2(vk.beta_g2.as_slice(), "beta_g2")
                .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
            let _ = parse_bn254_g2(vk.gamma_g2.as_slice(), "gamma_g2")
                .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
            let _ = parse_bn254_g2(vk.delta_g2.as_slice(), "delta_g2")
                .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
            for (idx, pt) in vk.ic.iter().enumerate() {
                let _ = parse_bn254_g1(pt.as_slice(), &format!("ic[{idx}]"))
                    .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
            }
            Ok(())
        }
        VerifierBackend::Bls12381Groth16 => {
            let _ = parse_bls12_381_g1(vk.alpha_g1.as_slice(), "alpha_g1")
                .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
            let _ = parse_bls12_381_g2(vk.beta_g2.as_slice(), "beta_g2")
                .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
            let _ = parse_bls12_381_g2(vk.gamma_g2.as_slice(), "gamma_g2")
                .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
            let _ = parse_bls12_381_g2(vk.delta_g2.as_slice(), "delta_g2")
                .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
            for (idx, pt) in vk.ic.iter().enumerate() {
                let _ = parse_bls12_381_g1(pt.as_slice(), &format!("ic[{idx}]"))
                    .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
            }
            Ok(())
        }
        VerifierBackend::PqHashStark => Err(ContractError::InvalidVerifyingKey {
            reason: "esquema PQ STARK não utiliza chave de verificação Groth16".into(),
        }),
    }
}

/// Despacha a verificação criptográfica do envelope de prova conforme o backend do esquema.
pub fn verify_proof_by_backend(
    policy: &ProofSchemePolicy,
    proof_envelope: &[u8],
    public_inputs_hex: &[String],
) -> Result<(), ContractError> {
    match policy.backend {
        VerifierBackend::Bn254Groth16 => verify_bn254_groth16(
            proof_envelope,
            public_inputs_hex,
            policy.verifying_key.as_ref(),
        ),
        VerifierBackend::Bls12381Groth16 => verify_bls12_381_groth16(
            proof_envelope,
            public_inputs_hex,
            policy.verifying_key.as_ref(),
        ),
        VerifierBackend::PqHashStark => {
            verify_pq_stark_fri(policy, proof_envelope, public_inputs_hex)
        }
    }
}

/// Verificador Groth16 BN254 real usando chave de verificação configurada por governança e
/// equação completa de 4 pareamentos:
/// `e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1`.
/// Envelope: `A_compressed (32B) || B_compressed (64B) || C_compressed (32B)` = 128 bytes.
fn verify_bn254_groth16(
    proof_envelope: &[u8],
    public_inputs_hex: &[String],
    verifying_key: Option<&Groth16VerifyingKey>,
) -> Result<(), ContractError> {
    let vk = verifying_key.ok_or_else(|| ContractError::InvalidProof {
        reason: "chave de verificação BN254 Groth16 não configurada".into(),
    })?;
    if vk.ic.len() < 2 || proof_envelope.len() != 128 || public_inputs_hex.len() + 1 != vk.ic.len()
    {
        return Err(ContractError::InvalidProof {
            reason: "envelope BN254 Groth16 ou entradas públicas com tamanho inválido".into(),
        });
    }

    let alpha1 = parse_bn254_g1(vk.alpha_g1.as_slice(), "vk.alpha_g1")
        .map_err(|reason| ContractError::InvalidProof { reason })?;
    let beta2 = parse_bn254_g2(vk.beta_g2.as_slice(), "vk.beta_g2")
        .map_err(|reason| ContractError::InvalidProof { reason })?;
    let gamma2 = parse_bn254_g2(vk.gamma_g2.as_slice(), "vk.gamma_g2")
        .map_err(|reason| ContractError::InvalidProof { reason })?;
    let delta2 = parse_bn254_g2(vk.delta_g2.as_slice(), "vk.delta_g2")
        .map_err(|reason| ContractError::InvalidProof { reason })?;

    let mut ic_points = Vec::with_capacity(vk.ic.len());
    for (idx, pt) in vk.ic.iter().enumerate() {
        ic_points.push(
            parse_bn254_g1(pt.as_slice(), &format!("vk.ic[{idx}]"))
                .map_err(|reason| ContractError::InvalidProof { reason })?,
        );
    }

    let a = parse_bn254_g1(&proof_envelope[0..32], "A")
        .map_err(|reason| ContractError::InvalidProof { reason })?;
    let b = parse_bn254_g2(&proof_envelope[32..96], "B")
        .map_err(|reason| ContractError::InvalidProof { reason })?;
    let c = parse_bn254_g1(&proof_envelope[96..128], "C")
        .map_err(|reason| ContractError::InvalidProof { reason })?;

    let mut vk_x_proj = BnG1Projective::from(ic_points[0]);
    for (ic_pt, raw_inp) in ic_points.iter().skip(1).zip(public_inputs_hex.iter()) {
        let scalar = parse_canonical_fr::<BnFr>(raw_inp)
            .map_err(|reason| ContractError::InvalidProof { reason })?;
        vk_x_proj += *ic_pt * scalar;
    }
    let vk_x = vk_x_proj.into_affine();

    let neg_a = -a;
    let pairing = Bn254::multi_pairing([neg_a, alpha1, vk_x, c], [b, beta2, gamma2, delta2]);
    if pairing.0 != Field::ONE {
        return Err(ContractError::InvalidProof {
            reason: "verificação de pareamento BN254 Groth16 falhou".into(),
        });
    }
    Ok(())
}

/// Verificador Groth16 BLS12-381 real usando chave de verificação configurada por governança e
/// equação completa de 4 pareamentos:
/// `e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1`.
/// Envelope: `A_compressed (48B) || B_compressed (96B) || C_compressed (48B)` = 192 bytes.
fn verify_bls12_381_groth16(
    proof_envelope: &[u8],
    public_inputs_hex: &[String],
    verifying_key: Option<&Groth16VerifyingKey>,
) -> Result<(), ContractError> {
    let vk = verifying_key.ok_or_else(|| ContractError::InvalidProof {
        reason: "chave de verificação BLS12-381 Groth16 não configurada".into(),
    })?;
    if vk.ic.len() < 2 || proof_envelope.len() != 192 || public_inputs_hex.len() + 1 != vk.ic.len()
    {
        return Err(ContractError::InvalidProof {
            reason: "envelope BLS12-381 ou entradas públicas com tamanho inválido".into(),
        });
    }

    let alpha1 = parse_bls12_381_g1(vk.alpha_g1.as_slice(), "vk.alpha_g1")
        .map_err(|reason| ContractError::InvalidProof { reason })?;
    let beta2 = parse_bls12_381_g2(vk.beta_g2.as_slice(), "vk.beta_g2")
        .map_err(|reason| ContractError::InvalidProof { reason })?;
    let gamma2 = parse_bls12_381_g2(vk.gamma_g2.as_slice(), "vk.gamma_g2")
        .map_err(|reason| ContractError::InvalidProof { reason })?;
    let delta2 = parse_bls12_381_g2(vk.delta_g2.as_slice(), "vk.delta_g2")
        .map_err(|reason| ContractError::InvalidProof { reason })?;

    let mut ic_points = Vec::with_capacity(vk.ic.len());
    for (idx, pt) in vk.ic.iter().enumerate() {
        ic_points.push(
            parse_bls12_381_g1(pt.as_slice(), &format!("vk.ic[{idx}]"))
                .map_err(|reason| ContractError::InvalidProof { reason })?,
        );
    }

    let a = parse_bls12_381_g1(&proof_envelope[0..48], "A")
        .map_err(|reason| ContractError::InvalidProof { reason })?;
    let b = parse_bls12_381_g2(&proof_envelope[48..144], "B")
        .map_err(|reason| ContractError::InvalidProof { reason })?;
    let c = parse_bls12_381_g1(&proof_envelope[144..192], "C")
        .map_err(|reason| ContractError::InvalidProof { reason })?;

    let mut vk_x_proj = BlsG1Projective::from(ic_points[0]);
    for (ic_pt, raw_inp) in ic_points.iter().skip(1).zip(public_inputs_hex.iter()) {
        let scalar = parse_canonical_fr::<BlsFr>(raw_inp)
            .map_err(|reason| ContractError::InvalidProof { reason })?;
        vk_x_proj += *ic_pt * scalar;
    }
    let vk_x = vk_x_proj.into_affine();

    let neg_a = -a;
    let pairing = Bls12_381::multi_pairing([neg_a, alpha1, vk_x, c], [b, beta2, gamma2, delta2]);
    if pairing.0 != Field::ONE {
        return Err(ContractError::InvalidProof {
            reason: "verificação de pareamento BLS12-381 falhou".into(),
        });
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Verificador nativo PQ-STARK + FRI sobre Goldilocks (no_std / CosmWasm)
// Formato e transcrição byte-a-byte idênticos a `PqStarkVerifierAdapter.sol`.
// -----------------------------------------------------------------------------

#[inline]
fn gl_add(a: u64, b: u64) -> u64 {
    ((a as u128 + b as u128) % GOLDILOCKS_P as u128) as u64
}

#[inline]
fn gl_sub(a: u64, b: u64) -> u64 {
    if a >= b {
        a - b
    } else {
        GOLDILOCKS_P - (b - a)
    }
}

#[inline]
fn gl_mul(a: u64, b: u64) -> u64 {
    ((a as u128 * b as u128) % GOLDILOCKS_P as u128) as u64
}

fn gl_pow(base: u64, mut exp: u64) -> u64 {
    let mut result = 1u64;
    let mut b = base % GOLDILOCKS_P;
    while exp > 0 {
        if (exp & 1) == 1 {
            result = gl_mul(result, b);
        }
        b = gl_mul(b, b);
        exp >>= 1;
    }
    result
}

#[inline]
fn gl_inv(a: u64) -> u64 {
    gl_pow(a, GOLDILOCKS_P - 2)
}

fn gl_root_of_unity(log_order: u8) -> u64 {
    let mut w = OMEGA_32;
    let squarings = 32usize.saturating_sub(log_order as usize);
    for _ in 0..squarings {
        w = gl_mul(w, w);
    }
    w
}

fn be_bytes32_mod_p(bytes: &[u8; 32]) -> u64 {
    let mut rem = 0u128;
    for &b in bytes {
        rem = ((rem << 8) + b as u128) % GOLDILOCKS_P as u128;
    }
    rem as u64
}

fn read_bytes32(data: &[u8], offset: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&data[offset..offset + 32]);
    out
}

fn read_u64_be(data: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes(data[offset..offset + 8].try_into().expect("8 bytes"))
}

fn expected_stark_proof_len(log_trace_len: u8, log_domain_len: u8, num_queries: u8) -> usize {
    let roots_bytes = (log_trace_len as usize) * 32;
    let mut query_bytes =
        (16 + (log_domain_len as usize) * 32) + (8 + (log_domain_len as usize) * 32);
    for r in 0..(log_trace_len as usize) {
        let depth = (log_domain_len as usize) - r;
        query_bytes += 8 + depth * 64;
    }
    STARK_HEADER_BYTES + roots_bytes + (num_queries as usize) * query_bytes
}

fn squeeze_field(state: &[u8; 32], label: &[u8]) -> u64 {
    let mut h = Sha256::new();
    h.update(state);
    h.update(label);
    let digest = h.finalize();
    let raw = u64::from_be_bytes(digest[0..8].try_into().expect("8 bytes"));
    raw % GOLDILOCKS_P
}

fn squeeze_ood_z(state: &[u8; 32], trace_len: u64, domain_size: u64) -> Result<u64, ContractError> {
    let inv_shift = gl_inv(COSET_SHIFT);
    for c in 0u8..255 {
        let mut h = Sha256::new();
        h.update(state);
        h.update(b"ood_z");
        h.update([c]);
        let digest = h.finalize();
        let cand = u64::from_be_bytes(digest[0..8].try_into().expect("8 bytes")) % GOLDILOCKS_P;
        if cand == 0 {
            continue;
        }
        if gl_pow(cand, trace_len) == 1 {
            continue;
        }
        if gl_pow(gl_mul(cand, inv_shift), domain_size) == 1 {
            continue;
        }
        return Ok(cand);
    }
    Err(ContractError::InvalidProof {
        reason: "falha na derivação de ponto OOD z".into(),
    })
}

fn squeeze_query_index(state: &[u8; 32], q_idx: u32, domain_size: usize) -> usize {
    let mut h = Sha256::new();
    h.update(state);
    h.update(b"query");
    h.update(q_idx.to_be_bytes());
    let digest = h.finalize();
    let raw = u64::from_be_bytes(digest[0..8].try_into().expect("8 bytes"));
    (raw as usize) % domain_size
}

fn verify_merkle_path(
    proof: &[u8],
    path_offset: usize,
    depth: usize,
    idx: usize,
    leaf_hash: [u8; 32],
    expected_root: &[u8; 32],
) -> bool {
    let mut node = leaf_hash;
    for level in 0..depth {
        let sibling = &proof[path_offset + level * 32..path_offset + (level + 1) * 32];
        let mut h = Sha256::new();
        h.update([0x01u8]);
        if ((idx >> level) & 1) == 0 {
            h.update(node);
            h.update(sibling);
        } else {
            h.update(sibling);
            h.update(node);
        }
        node = h.finalize().into();
    }
    &node == expected_root
}

/// Verificador STARK pós-quântico completo em Rust `no_std` (Goldilocks + SHA-256 + AIR grau 2
/// + consistência OOD + quociente DEEP + dobra FRI multi-rodada).
fn verify_pq_stark_fri(
    policy: &ProofSchemePolicy,
    proof_envelope: &[u8],
    public_inputs_hex: &[String],
) -> Result<(), ContractError> {
    if public_inputs_hex.is_empty() || proof_envelope.len() < STARK_HEADER_BYTES {
        return Err(ContractError::InvalidProof {
            reason: "envelope PQ-STARK inválido ou entradas públicas vazias".into(),
        });
    }

    let params = policy.stark_params.clone().unwrap_or(StarkParams {
        min_fri_layers: 3,
        min_fri_queries: 4,
        min_log_blowup: 2,
    });

    let image_id = read_bytes32(proof_envelope, 0);
    let log_trace_len = proof_envelope[32];
    let log_blowup = proof_envelope[33];
    let num_queries = proof_envelope[34];
    let version = proof_envelope[35];
    let final_a = read_u64_be(proof_envelope, 36);
    let final_b = read_u64_be(proof_envelope, 44);
    let trace_root = read_bytes32(proof_envelope, 52);
    let comp_root = read_bytes32(proof_envelope, 84);
    let ood_a = read_u64_be(proof_envelope, 116);
    let ood_a_next = read_u64_be(proof_envelope, 124);
    let ood_b = read_u64_be(proof_envelope, 132);
    let ood_b_next = read_u64_be(proof_envelope, 140);
    let ood_comp = read_u64_be(proof_envelope, 148);
    let fri_final_value = read_u64_be(proof_envelope, 156);

    if !policy.pinned_image_id_hex.is_empty() {
        let pinned = decode_hex32(&policy.pinned_image_id_hex)
            .map_err(|reason| ContractError::InvalidProof { reason })?;
        if image_id != pinned {
            return Err(ContractError::InvalidProof {
                reason: "image_id PQ-STARK divergente do valor fixado".into(),
            });
        }
    }

    if version != STARK_PROTOCOL_VERSION
        || log_trace_len < params.min_fri_layers
        || log_trace_len > STARK_MAX_LOG_TRACE_LEN
        || log_blowup < params.min_log_blowup
        || log_blowup > STARK_MAX_LOG_BLOWUP
        || num_queries < params.min_fri_queries
    {
        return Err(ContractError::InvalidProof {
            reason: "parâmetros PQ-STARK/FRI abaixo do piso de segurança".into(),
        });
    }

    if trace_root == [0u8; 32]
        || comp_root == [0u8; 32]
        || final_a >= GOLDILOCKS_P
        || final_b >= GOLDILOCKS_P
        || ood_a >= GOLDILOCKS_P
        || ood_a_next >= GOLDILOCKS_P
        || ood_b >= GOLDILOCKS_P
        || ood_b_next >= GOLDILOCKS_P
        || ood_comp >= GOLDILOCKS_P
        || fri_final_value >= GOLDILOCKS_P
    {
        return Err(ContractError::InvalidProof {
            reason: "cabeçalho PQ-STARK contém valores fora do corpo Goldilocks".into(),
        });
    }

    let log_domain_len = log_trace_len + log_blowup;
    if proof_envelope.len() != expected_stark_proof_len(log_trace_len, log_domain_len, num_queries)
    {
        return Err(ContractError::InvalidProof {
            reason: "tamanho do envelope PQ-STARK incompatível com os parâmetros FRI".into(),
        });
    }

    // Decodifica todas as entradas públicas e computa `public_inputs_hash` (SHA-256 concatenado).
    let mut pub_hasher = Sha256::new();
    let mut decoded_inputs = Vec::with_capacity(public_inputs_hex.len());
    for inp in public_inputs_hex {
        let b = decode_hex32(inp).map_err(|reason| ContractError::InvalidProof { reason })?;
        pub_hasher.update(b);
        decoded_inputs.push(b);
    }
    let public_inputs_hash: [u8; 32] = pub_hasher.finalize().into();

    let init_a = be_bytes32_mod_p(&decoded_inputs[0]);
    let init_b = be_bytes32_mod_p(&decoded_inputs[if decoded_inputs.len() > 1 { 1 } else { 0 }]);

    let trace_len = 1u64 << log_trace_len;
    let domain_size = 1usize << log_domain_len;
    let omega_trace = gl_root_of_unity(log_trace_len);
    let omega_domain = gl_root_of_unity(log_domain_len);

    // 1. Transcrição Fiat-Shamir inicial -> desafio `alpha`.
    let mut state: [u8; 32] = {
        let mut h = Sha256::new();
        h.update(PQ_STARK_DOMAIN);
        h.update(image_id);
        h.update(public_inputs_hash);
        h.update([log_trace_len, log_blowup, num_queries]);
        h.update(final_a.to_be_bytes());
        h.update(final_b.to_be_bytes());
        h.update(trace_root);
        h.finalize().into()
    };
    let alpha = squeeze_field(&state, b"alpha");

    // 2. Absorve `comp_root` -> ponto OOD `z`.
    state = {
        let mut h = Sha256::new();
        h.update(state);
        h.update(b"comp");
        h.update(comp_root);
        h.finalize().into()
    };
    let z = squeeze_ood_z(&state, trace_len, domain_size as u64)?;

    // 3. Verifica consistência AIR (transição grau 2 + 4 restrições de fronteira) no ponto OOD `z`.
    let omega_last = gl_pow(omega_trace, trace_len - 1);
    let t0 = gl_sub(ood_a_next, ood_b);
    let rhs = gl_add(gl_add(gl_mul(ood_a, ood_a), ood_b), 1);
    let t1 = gl_sub(ood_b_next, rhs);

    let z_pow_n_minus_1 = gl_sub(gl_pow(z, trace_len), 1);
    let z_minus_last = gl_sub(z, omega_last);
    if z_pow_n_minus_1 == 0 || z_minus_last == 0 {
        return Err(ContractError::InvalidProof {
            reason: "ponto OOD degenerado no domínio de traço".into(),
        });
    }
    let z_trans = gl_mul(z_pow_n_minus_1, gl_inv(z_minus_last));
    let trans_quotient = gl_mul(gl_add(t0, gl_mul(alpha, t1)), gl_inv(z_trans));

    let inv_z_minus_1 = gl_inv(gl_sub(z, 1));
    let inv_z_minus_last = gl_inv(z_minus_last);
    let b0 = gl_mul(gl_sub(ood_a, init_a), inv_z_minus_1);
    let b1 = gl_mul(gl_sub(ood_b, init_b), inv_z_minus_1);
    let b2 = gl_mul(gl_sub(ood_a, final_a), inv_z_minus_last);
    let b3 = gl_mul(gl_sub(ood_b, final_b), inv_z_minus_last);

    let a2 = gl_mul(alpha, alpha);
    let a3 = gl_mul(a2, alpha);
    let a4 = gl_mul(a3, alpha);
    let a5 = gl_mul(a4, alpha);

    let expected_comp = gl_add(
        trans_quotient,
        gl_add(
            gl_add(gl_mul(a2, b0), gl_mul(a3, b1)),
            gl_add(gl_mul(a4, b2), gl_mul(a5, b3)),
        ),
    );
    if expected_comp != ood_comp {
        return Err(ContractError::InvalidProof {
            reason: "consistência AIR/OOD PQ-STARK falhou".into(),
        });
    }

    // 4. Absorve avaliações OOD -> desafio DEEP `beta`.
    state = {
        let mut h = Sha256::new();
        h.update(state);
        h.update(b"ood");
        h.update(ood_a.to_be_bytes());
        h.update(ood_a_next.to_be_bytes());
        h.update(ood_b.to_be_bytes());
        h.update(ood_b_next.to_be_bytes());
        h.update(ood_comp.to_be_bytes());
        h.finalize().into()
    };
    let beta = squeeze_field(&state, b"beta");
    let beta2 = gl_mul(beta, beta);
    let beta3 = gl_mul(beta2, beta);
    let beta4 = gl_mul(beta3, beta);

    // 5. Lê raízes das camadas FRI e deriva desafios de dobra `gamma_r`.
    let num_rounds = log_trace_len as usize;
    let mut fri_roots = Vec::with_capacity(num_rounds);
    let mut gammas = Vec::with_capacity(num_rounds);
    let mut offset = STARK_HEADER_BYTES;
    for r in 0..num_rounds {
        let root = read_bytes32(proof_envelope, offset);
        if root == [0u8; 32] {
            return Err(ContractError::InvalidProof {
                reason: "raiz de camada FRI nula".into(),
            });
        }
        fri_roots.push(root);
        state = {
            let mut h = Sha256::new();
            h.update(state);
            h.update(b"fri_layer");
            h.update([r as u8]);
            h.update(root);
            h.finalize().into()
        };
        gammas.push(squeeze_field(&state, b"gamma"));
        offset += 32;
    }

    state = {
        let mut h = Sha256::new();
        h.update(state);
        h.update(b"fri_final");
        h.update(fri_final_value.to_be_bytes());
        h.finalize().into()
    };

    // 6. Verifica todas as consultas FRI: traço, composição, quociente DEEP e dobra multi-rodada.
    let wz = gl_mul(omega_trace, z);
    for q in 0..(num_queries as u32) {
        let query_idx = squeeze_query_index(&state, q, domain_size);

        // 6a. Abertura Merkle do traço `(trace_a, trace_b)`.
        let trace_a = read_u64_be(proof_envelope, offset);
        let trace_b = read_u64_be(proof_envelope, offset + 8);
        offset += 16;
        if trace_a >= GOLDILOCKS_P || trace_b >= GOLDILOCKS_P {
            return Err(ContractError::InvalidProof {
                reason: "valor de traço PQ-STARK fora do corpo Goldilocks".into(),
            });
        }
        let trace_leaf: [u8; 32] = {
            let mut h = Sha256::new();
            h.update([0x00u8]);
            h.update(trace_a.to_be_bytes());
            h.update(trace_b.to_be_bytes());
            h.finalize().into()
        };
        if !verify_merkle_path(
            proof_envelope,
            offset,
            log_domain_len as usize,
            query_idx,
            trace_leaf,
            &trace_root,
        ) {
            return Err(ContractError::InvalidProof {
                reason: "caminho Merkle do traço PQ-STARK inválido".into(),
            });
        }
        offset += (log_domain_len as usize) * 32;

        // 6b. Abertura Merkle do polinômio de composição `comp_val`.
        let comp_val = read_u64_be(proof_envelope, offset);
        offset += 8;
        if comp_val >= GOLDILOCKS_P {
            return Err(ContractError::InvalidProof {
                reason: "valor de composição PQ-STARK fora do corpo Goldilocks".into(),
            });
        }
        let comp_leaf: [u8; 32] = {
            let mut h = Sha256::new();
            h.update([0x00u8]);
            h.update(comp_val.to_be_bytes());
            h.finalize().into()
        };
        if !verify_merkle_path(
            proof_envelope,
            offset,
            log_domain_len as usize,
            query_idx,
            comp_leaf,
            &comp_root,
        ) {
            return Err(ContractError::InvalidProof {
                reason: "caminho Merkle da composição PQ-STARK inválido".into(),
            });
        }
        offset += (log_domain_len as usize) * 32;

        // 6c. Quociente DEEP `f_0(x)` no ponto `x = COSET_SHIFT * omega_domain^query_idx`.
        let mut x = gl_mul(COSET_SHIFT, gl_pow(omega_domain, query_idx as u64));
        let inv_x_minus_z = gl_inv(gl_sub(x, z));
        let inv_x_minus_wz = gl_inv(gl_sub(x, wz));
        let q0 = gl_mul(gl_sub(trace_a, ood_a), inv_x_minus_z);
        let q1 = gl_mul(gl_sub(trace_a, ood_a_next), inv_x_minus_wz);
        let q2 = gl_mul(gl_sub(trace_b, ood_b), inv_x_minus_z);
        let q3 = gl_mul(gl_sub(trace_b, ood_b_next), inv_x_minus_wz);
        let q4 = gl_mul(gl_sub(comp_val, ood_comp), inv_x_minus_z);
        let mut val = gl_add(
            q0,
            gl_add(
                gl_add(gl_mul(beta, q1), gl_mul(beta2, q2)),
                gl_add(gl_mul(beta3, q3), gl_mul(beta4, q4)),
            ),
        );

        // 6d. Dobra FRI multi-rodada até `fri_final_value`.
        let mut idx = query_idx;
        let mut cur_size = domain_size;
        for r in 0..num_rounds {
            let depth = (log_domain_len as usize) - r;
            let half = cur_size >> 1;
            let is_neg = idx >= half;
            let pos_idx = if is_neg { idx - half } else { idx };
            let sibling_idx = if is_neg { pos_idx } else { pos_idx + half };

            let val_leaf: [u8; 32] = {
                let mut h = Sha256::new();
                h.update([0x00u8]);
                h.update(val.to_be_bytes());
                h.finalize().into()
            };
            if !verify_merkle_path(proof_envelope, offset, depth, idx, val_leaf, &fri_roots[r]) {
                return Err(ContractError::InvalidProof {
                    reason: "abertura Merkle de camada FRI inválida".into(),
                });
            }
            offset += depth * 32;

            let sibling_val = read_u64_be(proof_envelope, offset);
            offset += 8;
            if sibling_val >= GOLDILOCKS_P {
                return Err(ContractError::InvalidProof {
                    reason: "valor irmão FRI fora do corpo Goldilocks".into(),
                });
            }
            let sib_leaf: [u8; 32] = {
                let mut h = Sha256::new();
                h.update([0x00u8]);
                h.update(sibling_val.to_be_bytes());
                h.finalize().into()
            };
            if !verify_merkle_path(
                proof_envelope,
                offset,
                depth,
                sibling_idx,
                sib_leaf,
                &fri_roots[r],
            ) {
                return Err(ContractError::InvalidProof {
                    reason: "abertura Merkle do irmão FRI inválida".into(),
                });
            }
            offset += depth * 32;

            let (v_pos, v_neg) = if is_neg {
                (sibling_val, val)
            } else {
                (val, sibling_val)
            };
            let x_pos = if is_neg { gl_sub(0, x) } else { x };

            let f_even = gl_mul(gl_add(v_pos, v_neg), INV_2);
            let f_odd = gl_mul(gl_sub(v_pos, v_neg), gl_inv(gl_mul(2, x_pos)));
            val = gl_add(f_even, gl_mul(gammas[r], f_odd));

            idx = pos_idx;
            x = gl_mul(x_pos, x_pos);
            cur_size = half;
        }

        if val != fri_final_value {
            return Err(ContractError::InvalidProof {
                reason: "dobra FRI divergiu do valor constante final".into(),
            });
        }
    }

    Ok(())
}

/// Verifica a co-atestação TEE WAVS/SGX obrigatória (medição fixada, frescor, `report_data`,
/// forma canônica low-`s`, vínculo de `chain_id`/`contract_addr` e assinatura secp256k1).
#[allow(clippy::too_many_arguments)]
pub fn verify_tee_co_attestation(
    api: &dyn Api,
    config: &Config,
    chain_id: &str,
    contract_addr: &str,
    now_secs: u64,
    proof_scheme_id: &str,
    action_digest: &[u8; 32],
    proof_digest: &[u8; 32],
    tee: &TeeAttestationEnvelope,
) -> Result<(), ContractError> {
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

    let expected_report_data =
        derive_co_attestation_report_data(proof_scheme_id, action_digest, proof_digest);
    if tee.report_data.as_slice() != expected_report_data.as_slice() {
        return Err(ContractError::InvalidTeeAttestation {
            reason: "report_data TEE não corresponde ao esquema e prova".into(),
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
pub(crate) mod test_prover {
    use super::*;

    struct MerkleTree {
        layers: Vec<Vec<[u8; 32]>>,
    }

    impl MerkleTree {
        fn build(leaves: Vec<[u8; 32]>) -> Self {
            assert!(leaves.len().is_power_of_two());
            let mut layers = vec![leaves];
            while layers.last().unwrap().len() > 1 {
                let cur = layers.last().unwrap();
                let mut next = Vec::with_capacity(cur.len() / 2);
                for pair in cur.as_chunks::<2>().0 {
                    let mut h = Sha256::new();
                    h.update([0x01u8]);
                    h.update(pair[0]);
                    h.update(pair[1]);
                    next.push(h.finalize().into());
                }
                layers.push(next);
            }
            Self { layers }
        }

        fn root(&self) -> [u8; 32] {
            self.layers.last().unwrap()[0]
        }

        fn open(&self, mut idx: usize) -> Vec<[u8; 32]> {
            let mut path = Vec::with_capacity(self.layers.len() - 1);
            for layer in &self.layers[..self.layers.len() - 1] {
                path.push(layer[idx ^ 1]);
                idx >>= 1;
            }
            path
        }
    }

    /// Interpola coeficientes polinomiais de grau `< N` sobre `H = <omega_n>` via DFT inversa exata.
    fn interpolate_over_subgroup(evals: &[u64], omega: u64) -> Vec<u64> {
        let n = evals.len();
        let inv_n = gl_inv(n as u64);
        let inv_omega = gl_inv(omega);
        let mut coeffs = vec![0u64; n];
        for (j, coeff) in coeffs.iter_mut().enumerate() {
            let mut acc = 0u64;
            let base = gl_pow(inv_omega, j as u64);
            let mut w_pow = 1u64;
            for &y in evals {
                acc = gl_add(acc, gl_mul(y, w_pow));
                w_pow = gl_mul(w_pow, base);
            }
            *coeff = gl_mul(acc, inv_n);
        }
        coeffs
    }

    fn eval_poly(coeffs: &[u64], x: u64) -> u64 {
        let mut acc = 0u64;
        for &c in coeffs.iter().rev() {
            acc = gl_add(gl_mul(acc, x), c);
        }
        acc
    }

    /// Gera uma prova PQ-STARK + FRI real e matematicamente válida no formato canônico
    /// `ARKHE-PQ-STARK-FRI-V1` (compatível com EVM `PqStarkVerifierAdapter.sol` e CosmWasm).
    pub fn prove_pq_stark_fri(
        image_id: [u8; 32],
        public_inputs: &[[u8; 32]],
        log_trace_len: u8,
        log_blowup: u8,
        num_queries: u8,
    ) -> Vec<u8> {
        let n = 1usize << log_trace_len;
        let log_domain_len = log_trace_len + log_blowup;
        let d = 1usize << log_domain_len;
        let omega_trace = gl_root_of_unity(log_trace_len);
        let omega_domain = gl_root_of_unity(log_domain_len);

        let init_a = be_bytes32_mod_p(&public_inputs[0]);
        let init_b = be_bytes32_mod_p(&public_inputs[if public_inputs.len() > 1 { 1 } else { 0 }]);

        // 1. Gera traço de execução AIR grau 2: a_{i+1} = b_i, b_{i+1} = a_i^2 + b_i + 1.
        let mut col_a = vec![0u64; n];
        let mut col_b = vec![0u64; n];
        col_a[0] = init_a;
        col_b[0] = init_b;
        for i in 0..(n - 1) {
            col_a[i + 1] = col_b[i];
            col_b[i + 1] = gl_add(gl_add(gl_mul(col_a[i], col_a[i]), col_b[i]), 1);
        }
        let final_a = col_a[n - 1];
        let final_b = col_b[n - 1];

        // 2. Interpola polinômios de traço e avalia no coset LDE L = 7 * <omega_domain>.
        let poly_a = interpolate_over_subgroup(&col_a, omega_trace);
        let poly_b = interpolate_over_subgroup(&col_b, omega_trace);

        let mut domain = Vec::with_capacity(d);
        let mut cur_x = COSET_SHIFT;
        for _ in 0..d {
            domain.push(cur_x);
            cur_x = gl_mul(cur_x, omega_domain);
        }

        let mut lde_a = Vec::with_capacity(d);
        let mut lde_b = Vec::with_capacity(d);
        let mut trace_leaves = Vec::with_capacity(d);
        for &x in &domain {
            let va = eval_poly(&poly_a, x);
            let vb = eval_poly(&poly_b, x);
            lde_a.push(va);
            lde_b.push(vb);
            let mut h = Sha256::new();
            h.update([0x00u8]);
            h.update(va.to_be_bytes());
            h.update(vb.to_be_bytes());
            trace_leaves.push(h.finalize().into());
        }
        let trace_tree = MerkleTree::build(trace_leaves);
        let trace_root = trace_tree.root();

        let mut pub_hasher = Sha256::new();
        for inp in public_inputs {
            pub_hasher.update(inp);
        }
        let public_inputs_hash: [u8; 32] = pub_hasher.finalize().into();

        // 3. Transcrição Fiat-Shamir -> alpha.
        let mut state: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(PQ_STARK_DOMAIN);
            h.update(image_id);
            h.update(public_inputs_hash);
            h.update([log_trace_len, log_blowup, num_queries]);
            h.update(final_a.to_be_bytes());
            h.update(final_b.to_be_bytes());
            h.update(trace_root);
            h.finalize().into()
        };
        let alpha = squeeze_field(&state, b"alpha");
        let a2 = gl_mul(alpha, alpha);
        let a3 = gl_mul(a2, alpha);
        let a4 = gl_mul(a3, alpha);
        let a5 = gl_mul(a4, alpha);
        let omega_last = gl_pow(omega_trace, (n - 1) as u64);

        // 4. Avalia polinômio de composição C(x) em todo o domínio LDE.
        let eval_comp = |x: u64, va: u64, va_next: u64, vb: u64, vb_next: u64| -> u64 {
            let t0 = gl_sub(va_next, vb);
            let t1 = gl_sub(vb_next, gl_add(gl_add(gl_mul(va, va), vb), 1));
            let z_trans = gl_mul(
                gl_sub(gl_pow(x, n as u64), 1),
                gl_inv(gl_sub(x, omega_last)),
            );
            let trans_q = gl_mul(gl_add(t0, gl_mul(alpha, t1)), gl_inv(z_trans));
            let inv_x1 = gl_inv(gl_sub(x, 1));
            let inv_xlast = gl_inv(gl_sub(x, omega_last));
            let b0 = gl_mul(gl_sub(va, init_a), inv_x1);
            let b1 = gl_mul(gl_sub(vb, init_b), inv_x1);
            let b2 = gl_mul(gl_sub(va, final_a), inv_xlast);
            let b3 = gl_mul(gl_sub(vb, final_b), inv_xlast);
            gl_add(
                trans_q,
                gl_add(
                    gl_add(gl_mul(a2, b0), gl_mul(a3, b1)),
                    gl_add(gl_mul(a4, b2), gl_mul(a5, b3)),
                ),
            )
        };

        let mut lde_comp = Vec::with_capacity(d);
        let mut comp_leaves = Vec::with_capacity(d);
        let blowup = 1usize << log_blowup;
        for i in 0..d {
            let next_i = (i + blowup) % d;
            let cv = eval_comp(domain[i], lde_a[i], lde_a[next_i], lde_b[i], lde_b[next_i]);
            lde_comp.push(cv);
            let mut h = Sha256::new();
            h.update([0x00u8]);
            h.update(cv.to_be_bytes());
            comp_leaves.push(h.finalize().into());
        }
        let comp_tree = MerkleTree::build(comp_leaves);
        let comp_root = comp_tree.root();

        // 5. Absorve `comp_root` -> ponto OOD `z`.
        state = {
            let mut h = Sha256::new();
            h.update(state);
            h.update(b"comp");
            h.update(comp_root);
            h.finalize().into()
        };
        let z = squeeze_ood_z(&state, n as u64, d as u64).expect("valid OOD z");
        let wz = gl_mul(omega_trace, z);
        let ood_a = eval_poly(&poly_a, z);
        let ood_a_next = eval_poly(&poly_a, wz);
        let ood_b = eval_poly(&poly_b, z);
        let ood_b_next = eval_poly(&poly_b, wz);
        let ood_comp = eval_comp(z, ood_a, ood_a_next, ood_b, ood_b_next);

        // 6. Absorve OOD -> beta, calcula quociente DEEP f_0(x) no domínio LDE.
        state = {
            let mut h = Sha256::new();
            h.update(state);
            h.update(b"ood");
            h.update(ood_a.to_be_bytes());
            h.update(ood_a_next.to_be_bytes());
            h.update(ood_b.to_be_bytes());
            h.update(ood_b_next.to_be_bytes());
            h.update(ood_comp.to_be_bytes());
            h.finalize().into()
        };
        let beta = squeeze_field(&state, b"beta");
        let beta2 = gl_mul(beta, beta);
        let beta3 = gl_mul(beta2, beta);
        let beta4 = gl_mul(beta3, beta);

        let mut cur_evals = Vec::with_capacity(d);
        for i in 0..d {
            let x = domain[i];
            let inv_xz = gl_inv(gl_sub(x, z));
            let inv_xwz = gl_inv(gl_sub(x, wz));
            let q0 = gl_mul(gl_sub(lde_a[i], ood_a), inv_xz);
            let q1 = gl_mul(gl_sub(lde_a[i], ood_a_next), inv_xwz);
            let q2 = gl_mul(gl_sub(lde_b[i], ood_b), inv_xz);
            let q3 = gl_mul(gl_sub(lde_b[i], ood_b_next), inv_xwz);
            let q4 = gl_mul(gl_sub(lde_comp[i], ood_comp), inv_xz);
            let f0 = gl_add(
                q0,
                gl_add(
                    gl_add(gl_mul(beta, q1), gl_mul(beta2, q2)),
                    gl_add(gl_mul(beta3, q3), gl_mul(beta4, q4)),
                ),
            );
            cur_evals.push(f0);
        }

        // 7. Executa `log_trace_len` rodadas de compromisso e dobra FRI.
        let num_rounds = log_trace_len as usize;
        let mut fri_layers_evals: Vec<Vec<u64>> = Vec::with_capacity(num_rounds);
        let mut fri_trees: Vec<MerkleTree> = Vec::with_capacity(num_rounds);
        let mut cur_domain = domain.clone();

        for r in 0..num_rounds {
            let leaves: Vec<[u8; 32]> = cur_evals
                .iter()
                .map(|&v| {
                    let mut h = Sha256::new();
                    h.update([0x00u8]);
                    h.update(v.to_be_bytes());
                    h.finalize().into()
                })
                .collect();
            let tree = MerkleTree::build(leaves);
            let root = tree.root();

            state = {
                let mut h = Sha256::new();
                h.update(state);
                h.update(b"fri_layer");
                h.update([r as u8]);
                h.update(root);
                h.finalize().into()
            };
            let gamma = squeeze_field(&state, b"gamma");

            fri_layers_evals.push(cur_evals.clone());
            fri_trees.push(tree);

            let half = cur_evals.len() / 2;
            let mut next_evals = Vec::with_capacity(half);
            let mut next_domain = Vec::with_capacity(half);
            for i in 0..half {
                let x_pos = cur_domain[i];
                let v_pos = cur_evals[i];
                let v_neg = cur_evals[i + half];
                let f_even = gl_mul(gl_add(v_pos, v_neg), INV_2);
                let f_odd = gl_mul(gl_sub(v_pos, v_neg), gl_inv(gl_mul(2, x_pos)));
                next_evals.push(gl_add(f_even, gl_mul(gamma, f_odd)));
                next_domain.push(gl_mul(x_pos, x_pos));
            }
            cur_evals = next_evals;
            cur_domain = next_domain;
        }

        let fri_final_value = cur_evals[0];
        for &v in &cur_evals {
            assert_eq!(
                v, fri_final_value,
                "polinômio FRI final deve ser constante após {} rodadas",
                num_rounds
            );
        }

        state = {
            let mut h = Sha256::new();
            h.update(state);
            h.update(b"fri_final");
            h.update(fri_final_value.to_be_bytes());
            h.finalize().into()
        };

        // 8. Serializa prova canônica binária.
        let mut out = Vec::with_capacity(expected_stark_proof_len(
            log_trace_len,
            log_domain_len,
            num_queries,
        ));
        out.extend_from_slice(&image_id);
        out.push(log_trace_len);
        out.push(log_blowup);
        out.push(num_queries);
        out.push(STARK_PROTOCOL_VERSION);
        out.extend_from_slice(&final_a.to_be_bytes());
        out.extend_from_slice(&final_b.to_be_bytes());
        out.extend_from_slice(&trace_root);
        out.extend_from_slice(&comp_root);
        out.extend_from_slice(&ood_a.to_be_bytes());
        out.extend_from_slice(&ood_a_next.to_be_bytes());
        out.extend_from_slice(&ood_b.to_be_bytes());
        out.extend_from_slice(&ood_b_next.to_be_bytes());
        out.extend_from_slice(&ood_comp.to_be_bytes());
        out.extend_from_slice(&fri_final_value.to_be_bytes());

        for tree in &fri_trees {
            out.extend_from_slice(&tree.root());
        }

        for q in 0..(num_queries as u32) {
            let q_idx = squeeze_query_index(&state, q, d);
            out.extend_from_slice(&lde_a[q_idx].to_be_bytes());
            out.extend_from_slice(&lde_b[q_idx].to_be_bytes());
            for sib in trace_tree.open(q_idx) {
                out.extend_from_slice(&sib);
            }
            out.extend_from_slice(&lde_comp[q_idx].to_be_bytes());
            for sib in comp_tree.open(q_idx) {
                out.extend_from_slice(&sib);
            }

            let mut idx = q_idx;
            let mut cur_size = d;
            for r in 0..num_rounds {
                let half = cur_size >> 1;
                let is_neg = idx >= half;
                let pos_idx = if is_neg { idx - half } else { idx };
                let sibling_idx = if is_neg { pos_idx } else { pos_idx + half };

                for sib in fri_trees[r].open(idx) {
                    out.extend_from_slice(&sib);
                }
                out.extend_from_slice(&fri_layers_evals[r][sibling_idx].to_be_bytes());
                for sib in fri_trees[r].open(sibling_idx) {
                    out.extend_from_slice(&sib);
                }

                idx = pos_idx;
                cur_size = half;
            }
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{Groth16VerifyingKey, ProofSchemeStatus};
    use ark_serialize::CanonicalSerialize;
    use cosmwasm_std::Binary;

    fn ser_pt<T: CanonicalSerialize>(pt: &T) -> Binary {
        let mut buf = Vec::new();
        pt.serialize_compressed(&mut buf).unwrap();
        Binary::from(buf)
    }

    #[test]
    fn co_attestation_v2_matches_evm_and_arkhe_tee_golden_vector() {
        assert_eq!(CO_ATTESTATION_DOMAIN, b"ARKHE-TEE-COATTEST-V2");
        let action_digest = [0x11u8; 32];
        let proof_digest = [0x22u8; 32];
        let report_data = derive_co_attestation_report_data(
            "PROOF_SCHEME_BN254_GROTH16",
            &action_digest,
            &proof_digest,
        );
        let expected_prefix =
            decode_hex32("976a4f5b8f736171ce6fb33dbdf7863f66cc022dd589784b988029d074aa2049")
                .expect("valid hex");
        assert_eq!(&report_data[..32], &expected_prefix);
        assert_eq!(&report_data[32..], &[0u8; 32]);
    }

    #[test]
    fn parameterized_verifier_backends_fail_closed_on_empty_or_malformed_envelopes() {
        let backends = [
            VerifierBackend::Bn254Groth16,
            VerifierBackend::Bls12381Groth16,
            VerifierBackend::PqHashStark,
        ];
        let inputs = vec![
            "0000000000000000000000000000000000000000000000000000000000000007".to_string(),
            "000000000000000000000000000000000000000000000000000000000000000b".to_string(),
        ];
        for backend in &backends {
            let policy = ProofSchemePolicy {
                scheme_id: format!("{backend:?}"),
                backend: backend.clone(),
                status: ProofSchemeStatus::Active,
                sunset_timestamp: 0,
                requires_tee_co_attestation: true,
                pinned_image_id_hex: String::new(),
                verifying_key: None,
                stark_params: None,
            };
            assert!(
                matches!(
                    verify_proof_by_backend(&policy, &[], &inputs),
                    Err(ContractError::InvalidProof { .. })
                ),
                "envelope vazio deve falhar fechado para {backend:?}"
            );
            assert!(
                matches!(
                    verify_proof_by_backend(&policy, &[0xde, 0xad, 0xbe, 0xef], &inputs),
                    Err(ContractError::InvalidProof { .. })
                ),
                "envelope truncado deve falhar fechado para {backend:?}"
            );
            assert!(
                matches!(
                    verify_proof_by_backend(&policy, &[0u8; 256], &[]),
                    Err(ContractError::InvalidProof { .. })
                ),
                "entradas públicas vazias devem falhar fechado para {backend:?}"
            );
        }
    }

    #[test]
    fn pq_stark_fri_verifies_real_proof_and_rejects_tampering() {
        let image_id = [0x11u8; 32];
        let inp0 = [0x12u8; 32];
        let inp1 = [0x34u8; 32];
        let proof = test_prover::prove_pq_stark_fri(image_id, &[inp0, inp1], 3, 2, 4);

        let policy = ProofSchemePolicy {
            scheme_id: "PROOF_SCHEME_PQ_STARK_HASH".into(),
            backend: VerifierBackend::PqHashStark,
            status: ProofSchemeStatus::Active,
            sunset_timestamp: 0,
            requires_tee_co_attestation: true,
            pinned_image_id_hex: image_id.iter().map(|b| format!("{b:02x}")).collect(),
            verifying_key: None,
            stark_params: Some(StarkParams {
                min_fri_layers: 3,
                min_fri_queries: 4,
                min_log_blowup: 2,
            }),
        };
        let inputs_hex = vec![
            inp0.iter().map(|b| format!("{b:02x}")).collect(),
            inp1.iter().map(|b| format!("{b:02x}")).collect(),
        ];

        verify_proof_by_backend(&policy, &proof, &inputs_hex)
            .expect("prova PQ-STARK/FRI válida deve passar");

        // Adulteração em camada FRI (raiz FRI 0) deve falhar fechado.
        let mut tampered_fri = proof.clone();
        tampered_fri[STARK_HEADER_BYTES] ^= 0x01;
        assert!(matches!(
            verify_proof_by_backend(&policy, &tampered_fri, &inputs_hex),
            Err(ContractError::InvalidProof { .. })
        ));

        // Adulteração no valor OOD deve falhar fechado.
        let mut tampered_ood = proof.clone();
        tampered_ood[120] ^= 0x01;
        assert!(matches!(
            verify_proof_by_backend(&policy, &tampered_ood, &inputs_hex),
            Err(ContractError::InvalidProof { .. })
        ));

        // Entradas públicas divergentes devem falhar fechado.
        let wrong_inputs = vec![
            [0x13u8; 32].iter().map(|b| format!("{b:02x}")).collect(),
            inp1.iter().map(|b| format!("{b:02x}")).collect(),
        ];
        assert!(matches!(
            verify_proof_by_backend(&policy, &proof, &wrong_inputs),
            Err(ContractError::InvalidProof { .. })
        ));
    }

    #[test]
    fn bls12_381_groth16_verifies_governance_pinned_vk_and_rejects_unpinned_or_tampered() {
        let g1 = BlsG1::generator().into_group();
        let g2 = BlsG2::generator().into_group();
        // Chave de verificação de teste com pontos não-triviais em G1/G2.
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

        let x0 = BlsFr::from(42u64);
        let x1 = BlsFr::from(99u64);
        let b_scalar = BlsFr::from(53u64);
        let c_scalar = BlsFr::from(71u64);
        // Equação Groth16: A * B = alpha * beta + (ic0 + x0*ic1 + x1*ic2) * gamma + C * delta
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
        x0_be[24..].copy_from_slice(&42u64.to_be_bytes());
        let mut x1_be = [0u8; 32];
        x1_be[24..].copy_from_slice(&99u64.to_be_bytes());
        let inputs_hex = vec![
            x0_be.iter().map(|b| format!("{b:02x}")).collect(),
            x1_be.iter().map(|b| format!("{b:02x}")).collect(),
        ];

        let policy = ProofSchemePolicy {
            scheme_id: "PROOF_SCHEME_BLS12_381_GROTH16".into(),
            backend: VerifierBackend::Bls12381Groth16,
            status: ProofSchemeStatus::Active,
            sunset_timestamp: 0,
            requires_tee_co_attestation: true,
            pinned_image_id_hex: String::new(),
            verifying_key: Some(vk),
            stark_params: None,
        };

        verify_proof_by_backend(&policy, &proof_env, &inputs_hex)
            .expect("prova BLS12-381 Groth16 válida deve passar");

        // Entrada pública divergente deve falhar fechado.
        let mut bad_x1 = [0u8; 32];
        bad_x1[24..].copy_from_slice(&100u64.to_be_bytes());
        let bad_inputs = vec![
            inputs_hex[0].clone(),
            bad_x1.iter().map(|b| format!("{b:02x}")).collect(),
        ];
        assert!(matches!(
            verify_proof_by_backend(&policy, &proof_env, &bad_inputs),
            Err(ContractError::InvalidProof { .. })
        ));
    }

    #[test]
    fn verifier_query_seam_wire_format_and_fail_closed_behavior() {
        let payload = VerifierQueryMsg::VerifyProofEnvelope {
            proof_scheme_id: "PROOF_SCHEME_BN254_GROTH16".to_string(),
            proof_envelope: Binary::from(b"{\"a\":{\"x\":\"0x01\",\"y\":\"0x02\"}}".as_slice()),
            public_inputs_hex: vec!["0x01".to_string(), "0x02".to_string()],
        };
        let encoded = cosmwasm_std::to_json_binary(&payload).expect("serialização JSON da junta");
        let decoded: VerifierQueryMsg =
            cosmwasm_std::from_json(&encoded).expect("desserialização JSON da junta");
        assert_eq!(decoded, payload);

        // Valida que erros de consulta e envelopes vazios falham fechado.
        let deps = cosmwasm_std::testing::mock_dependencies();
        let verifier = Addr::unchecked("verifier-contract");
        let empty_err = verify_proof_via_contract(
            &deps.as_ref().querier,
            &verifier,
            "PROOF_SCHEME_BN254_GROTH16",
            &Binary::default(),
            &[],
        )
        .unwrap_err();
        assert!(matches!(empty_err, ContractError::InvalidProof { .. }));

        let query_err = verify_proof_via_contract(
            &deps.as_ref().querier,
            &verifier,
            "PROOF_SCHEME_BN254_GROTH16",
            &Binary::from(vec![1u8, 2, 3]),
            &["0x01".to_string()],
        )
        .unwrap_err();
        assert!(matches!(query_err, ContractError::InvalidProof { .. }));
    }

    /// Converte uma assinatura low-`s` (`r || s`) na sua assinatura maleável high-`s` (`r || (n - s)`).
    fn to_high_s_signature(low_s_sig: &cosmwasm_std::Binary) -> cosmwasm_std::Binary {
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
        cosmwasm_std::Binary::from(out)
    }

    /// Spy `Api` que conta invocações a `secp256k1_verify` para provar que `is_low_s`
    /// bloqueia assinaturas high-`s` e malformadas estritamente antes da verificação criptográfica.
    struct CountingSecp256k1Api {
        inner: cosmwasm_std::testing::MockApi,
        verify_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Api for CountingSecp256k1Api {
        fn addr_validate(&self, input: &str) -> cosmwasm_std::StdResult<cosmwasm_std::Addr> {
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
        ) -> cosmwasm_std::StdResult<cosmwasm_std::Addr> {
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
        use cosmwasm_std::Binary;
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
            .to_encoded_point(true)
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

        let now_secs = 1_800_000_000u64;
        let issued_at = now_secs - 10;
        let chain_id = "juno-1";
        let contract_addr = "juno1router";
        let scheme_id = "PROOF_SCHEME_BN254_GROTH16";
        let action_digest = [0x11u8; 32];
        let proof_digest = [0x22u8; 32];
        let report_data =
            derive_co_attestation_report_data(scheme_id, &action_digest, &proof_digest);

        let msg_hash = compute_tee_signing_hash(
            chain_id,
            contract_addr,
            &measurement_hex,
            &report_data,
            issued_at,
        );

        let sig: Signature = sk.sign_prehash(&msg_hash).unwrap();
        let low_s_sig = Binary::from(sig.normalize_s().unwrap_or(sig).to_bytes().to_vec());
        let high_s_sig = to_high_s_signature(&low_s_sig);
        assert!(is_low_s(low_s_sig.as_slice()));
        assert!(!is_low_s(high_s_sig.as_slice()));

        let make_envelope = |signature: Binary| TeeAttestationEnvelope {
            measurement_hex: measurement_hex.clone(),
            report_data: Binary::from(report_data.to_vec()),
            issued_at,
            attestor_pubkey_hex: pubkey_hex.clone(),
            signature,
        };

        // 1. Assinatura high-s é rejeitada com REJECTED_HIGH_S_SIGNATURE antes de secp256k1_verify.
        let err_high_s = verify_tee_co_attestation(
            &spy_api,
            &config,
            chain_id,
            contract_addr,
            now_secs,
            scheme_id,
            &action_digest,
            &proof_digest,
            &make_envelope(high_s_sig),
        )
        .unwrap_err();
        assert!(
            err_high_s.to_string().contains("REJECTED_HIGH_S_SIGNATURE"),
            "erro esperado REJECTED_HIGH_S_SIGNATURE, obtido: {err_high_s}"
        );
        assert_eq!(
            verify_calls.load(Ordering::SeqCst),
            0,
            "api.secp256k1_verify NÃO pode ser chamado para assinatura high-s"
        );

        // 2. Assinatura com r == 0 é rejeitada antes de secp256k1_verify.
        let mut zero_r = low_s_sig.to_vec();
        zero_r[..32].fill(0);
        let err_zero_r = verify_tee_co_attestation(
            &spy_api,
            &config,
            chain_id,
            contract_addr,
            now_secs,
            scheme_id,
            &action_digest,
            &proof_digest,
            &make_envelope(Binary::from(zero_r)),
        )
        .unwrap_err();
        assert!(matches!(
            err_zero_r,
            ContractError::InvalidTeeAttestation { .. }
        ));
        assert_eq!(verify_calls.load(Ordering::SeqCst), 0);

        // 3. Assinatura com r >= N é rejeitada antes de secp256k1_verify.
        let mut r_ge_n = low_s_sig.to_vec();
        r_ge_n[..32].copy_from_slice(&SECP256K1_N);
        let err_r_ge_n = verify_tee_co_attestation(
            &spy_api,
            &config,
            chain_id,
            contract_addr,
            now_secs,
            scheme_id,
            &action_digest,
            &proof_digest,
            &make_envelope(Binary::from(r_ge_n)),
        )
        .unwrap_err();
        assert!(matches!(
            err_r_ge_n,
            ContractError::InvalidTeeAttestation { .. }
        ));
        assert_eq!(verify_calls.load(Ordering::SeqCst), 0);

        // 4. Assinatura com s == 0 é rejeitada antes de secp256k1_verify.
        let mut zero_s = low_s_sig.to_vec();
        zero_s[32..].fill(0);
        let err_zero_s = verify_tee_co_attestation(
            &spy_api,
            &config,
            chain_id,
            contract_addr,
            now_secs,
            scheme_id,
            &action_digest,
            &proof_digest,
            &make_envelope(Binary::from(zero_s)),
        )
        .unwrap_err();
        assert!(matches!(
            err_zero_s,
            ContractError::InvalidTeeAttestation { .. }
        ));
        assert_eq!(verify_calls.load(Ordering::SeqCst), 0);

        // 5. Assinatura com tamanho diferente de 64 bytes é rejeitada antes de secp256k1_verify.
        let err_len = verify_tee_co_attestation(
            &spy_api,
            &config,
            chain_id,
            contract_addr,
            now_secs,
            scheme_id,
            &action_digest,
            &proof_digest,
            &make_envelope(Binary::from(vec![0x11u8; 63])),
        )
        .unwrap_err();
        assert!(matches!(
            err_len,
            ContractError::InvalidTeeAttestation { .. }
        ));
        assert_eq!(verify_calls.load(Ordering::SeqCst), 0);

        // 6. Assinatura canônica low-s válida chama secp256k1_verify exatamente 1 vez e é aprovada.
        verify_tee_co_attestation(
            &spy_api,
            &config,
            chain_id,
            contract_addr,
            now_secs,
            scheme_id,
            &action_digest,
            &proof_digest,
            &make_envelope(low_s_sig),
        )
        .unwrap();
        assert_eq!(verify_calls.load(Ordering::SeqCst), 1);
    }
}
