use ark_bls12_381::{Bls12_381, Fr as BlsFr, G1Affine as BlsG1, G2Affine as BlsG2};
use ark_bn254::{Bn254, Fr as BnFr, G1Affine as BnG1, G2Affine as BnG2};
use ark_ec::{pairing::Pairing, AffineRepr, CurveGroup};
use ark_ff::{BigInteger, PrimeField};
use ark_serialize::CanonicalDeserialize;
use cosmwasm_std::{Api, Binary};
use sha2::{Digest, Sha256};

use crate::error::ContractError;
use crate::msg::TeeAttestationEnvelope;
use crate::state::{Config, ProofSchemePolicy, VerifierBackend};

/// Prefixo de separação de domínio canônico importado diretamente de `arkhe-tee` (`ARKHE-TEE-COATTEST-V2`).
pub use arkhe_tee::co_attestation::CO_ATTESTATION_DOMAIN;

/// Limite máximo de pontos IC aceitos em uma chave de verificação Groth16.
const MAX_GROTH16_IC_LEN: usize = 64;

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

struct ParsedGroth16Vk<G1, G2> {
    alpha_g1: G1,
    beta_g2: G2,
    gamma_g2: G2,
    delta_g2: G2,
    ic: Vec<G1>,
}

fn parse_groth16_vk<G1, G2>(
    raw: &[u8],
    g1_bytes: usize,
    g2_bytes: usize,
    curve_name: &str,
) -> Result<ParsedGroth16Vk<G1, G2>, ContractError>
where
    G1: AffineRepr + CanonicalDeserialize + PartialEq,
    G2: AffineRepr + CanonicalDeserialize + PartialEq,
{
    let header_len = g1_bytes + 3 * g2_bytes + 4;
    if raw.len() < header_len {
        return Err(ContractError::InvalidVerifyingKey {
            reason: format!("chave de verificação {curve_name} vazia ou truncada"),
        });
    }

    let mut offset = 0usize;
    let alpha_g1 = G1::deserialize_compressed(&raw[offset..offset + g1_bytes]).map_err(|_| {
        ContractError::InvalidVerifyingKey {
            reason: format!("ponto alpha G1 inválido em VK {curve_name}"),
        }
    })?;
    offset += g1_bytes;

    let beta_g2 = G2::deserialize_compressed(&raw[offset..offset + g2_bytes]).map_err(|_| {
        ContractError::InvalidVerifyingKey {
            reason: format!("ponto beta G2 inválido em VK {curve_name}"),
        }
    })?;
    offset += g2_bytes;

    let gamma_g2 = G2::deserialize_compressed(&raw[offset..offset + g2_bytes]).map_err(|_| {
        ContractError::InvalidVerifyingKey {
            reason: format!("ponto gamma G2 inválido em VK {curve_name}"),
        }
    })?;
    offset += g2_bytes;

    let delta_g2 = G2::deserialize_compressed(&raw[offset..offset + g2_bytes]).map_err(|_| {
        ContractError::InvalidVerifyingKey {
            reason: format!("ponto delta G2 inválido em VK {curve_name}"),
        }
    })?;
    offset += g2_bytes;

    let ic_len = u32::from_be_bytes([
        raw[offset],
        raw[offset + 1],
        raw[offset + 2],
        raw[offset + 3],
    ]) as usize;
    offset += 4;

    if !(2..=MAX_GROTH16_IC_LEN).contains(&ic_len) {
        return Err(ContractError::InvalidVerifyingKey {
            reason: format!("quantidade de pontos IC inválida ({ic_len}) em VK {curve_name}"),
        });
    }

    let expected_len = header_len + ic_len * g1_bytes;
    if raw.len() != expected_len {
        return Err(ContractError::InvalidVerifyingKey {
            reason: format!(
                "tamanho inválido da VK {curve_name}: esperado {expected_len}, obtido {}",
                raw.len()
            ),
        });
    }

    if alpha_g1.is_zero() || beta_g2.is_zero() || gamma_g2.is_zero() || delta_g2.is_zero() {
        return Err(ContractError::InvalidVerifyingKey {
            reason: format!("ponto identidade rejeitado em VK {curve_name}"),
        });
    }

    if beta_g2 == gamma_g2 || gamma_g2 == delta_g2 || beta_g2 == delta_g2 {
        return Err(ContractError::InvalidVerifyingKey {
            reason: format!("chave de verificação {curve_name} degenerada (pontos G2 repetidos)"),
        });
    }

    let mut ic = Vec::with_capacity(ic_len);
    for idx in 0..ic_len {
        let pt = G1::deserialize_compressed(&raw[offset..offset + g1_bytes]).map_err(|_| {
            ContractError::InvalidVerifyingKey {
                reason: format!("ponto IC[{idx}] inválido em VK {curve_name}"),
            }
        })?;
        if pt.is_zero() {
            return Err(ContractError::InvalidVerifyingKey {
                reason: format!("ponto IC[{idx}] identidade rejeitado em VK {curve_name}"),
            });
        }
        ic.push(pt);
        offset += g1_bytes;
    }

    Ok(ParsedGroth16Vk {
        alpha_g1,
        beta_g2,
        gamma_g2,
        delta_g2,
        ic,
    })
}

/// Valida a chave de verificação serializada fornecida pela governança no registro da política.
pub fn validate_verifying_key(
    backend: &VerifierBackend,
    verifying_key: Option<&Binary>,
) -> Result<(), ContractError> {
    match backend {
        VerifierBackend::Bn254Groth16 => {
            let vk = verifying_key.ok_or_else(|| ContractError::InvalidVerifyingKey {
                reason: "chave de verificação BN254 Groth16 obrigatória".into(),
            })?;
            let _ = parse_groth16_vk::<BnG1, BnG2>(vk.as_slice(), 32, 64, "BN254")?;
            Ok(())
        }
        VerifierBackend::Bls12381Groth16 => {
            let vk = verifying_key.ok_or_else(|| ContractError::InvalidVerifyingKey {
                reason: "chave de verificação BLS12-381 Groth16 obrigatória".into(),
            })?;
            let _ = parse_groth16_vk::<BlsG1, BlsG2>(vk.as_slice(), 48, 96, "BLS12-381")?;
            Ok(())
        }
        VerifierBackend::PqHashStark => Ok(()),
    }
}

fn parse_canonical_fr<F: PrimeField>(raw_hex: &str, curve_name: &str) -> Result<F, ContractError> {
    let bytes = decode_hex32(raw_hex).map_err(|reason| ContractError::InvalidProof { reason })?;
    let scalar = F::from_be_bytes_mod_order(&bytes);
    let canonical = scalar.into_bigint().to_bytes_be();
    let mut canonical_32 = [0u8; 32];
    let pad = 32usize.saturating_sub(canonical.len());
    canonical_32[pad..].copy_from_slice(&canonical[canonical.len().saturating_sub(32)..]);
    if canonical_32 != bytes {
        return Err(ContractError::InvalidProof {
            reason: format!("entrada pública fora do corpo escalar de {curve_name}"),
        });
    }
    Ok(scalar)
}

/// Despacha a verificação criptográfica do envelope de prova conforme o backend da política.
pub fn verify_proof_by_backend(
    policy: &ProofSchemePolicy,
    proof_envelope: &[u8],
    public_inputs_hex: &[String],
) -> Result<(), ContractError> {
    match policy.backend {
        VerifierBackend::Bn254Groth16 => {
            let vk_bytes = policy.verifying_key.as_ref().ok_or_else(|| {
                ContractError::InvalidVerifyingKey {
                    reason: "política BN254 sem chave de verificação fixada".into(),
                }
            })?;
            verify_bn254_groth16(vk_bytes.as_slice(), proof_envelope, public_inputs_hex)
        }
        VerifierBackend::Bls12381Groth16 => {
            let vk_bytes = policy.verifying_key.as_ref().ok_or_else(|| {
                ContractError::InvalidVerifyingKey {
                    reason: "política BLS12-381 sem chave de verificação fixada".into(),
                }
            })?;
            verify_bls12_381_groth16(vk_bytes.as_slice(), proof_envelope, public_inputs_hex)
        }
        VerifierBackend::PqHashStark => verify_pq_hash_stark(&policy.scheme_id),
    }
}

/// Verificador Groth16 BN254 real usando pareamento `ark-bn254` (Juno v30/v31) contra VK fixada.
/// Envelope: `A_compressed (32B) || B_compressed (64B) || C_compressed (32B)` = 128 bytes.
fn verify_bn254_groth16(
    verifying_key_bytes: &[u8],
    proof_envelope: &[u8],
    public_inputs_hex: &[String],
) -> Result<(), ContractError> {
    let vk = parse_groth16_vk::<BnG1, BnG2>(verifying_key_bytes, 32, 64, "BN254")?;

    if proof_envelope.len() != 128 || public_inputs_hex.len() + 1 != vk.ic.len() {
        return Err(ContractError::InvalidProof {
            reason: "envelope BN254 Groth16 ou entradas públicas com tamanho inválido".into(),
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

    let mut vk_x_proj = vk.ic[0].into_group();
    for (idx, inp_hex) in public_inputs_hex.iter().enumerate() {
        let scalar = parse_canonical_fr::<BnFr>(inp_hex, "BN254")?;
        vk_x_proj += vk.ic[idx + 1].into_group() * scalar;
    }
    let vk_x = vk_x_proj.into_affine();

    // Equação canônica de 4 pareamentos Groth16:
    // e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1.
    let pairing = Bn254::multi_pairing(
        [-a, vk.alpha_g1, vk_x, c],
        [b, vk.beta_g2, vk.gamma_g2, vk.delta_g2],
    );
    if pairing.0 != ark_ff::Field::ONE {
        return Err(ContractError::InvalidProof {
            reason: "verificação de pareamento BN254 Groth16 falhou".into(),
        });
    }
    Ok(())
}

/// Verificador Groth16 BLS12-381 real usando pareamento `ark-bls12-381` (~128 bits de segurança) contra VK fixada.
/// Envelope: `A_compressed (48B) || B_compressed (96B) || C_compressed (48B)` = 192 bytes.
fn verify_bls12_381_groth16(
    verifying_key_bytes: &[u8],
    proof_envelope: &[u8],
    public_inputs_hex: &[String],
) -> Result<(), ContractError> {
    let vk = parse_groth16_vk::<BlsG1, BlsG2>(verifying_key_bytes, 48, 96, "BLS12-381")?;

    if proof_envelope.len() != 192 || public_inputs_hex.len() + 1 != vk.ic.len() {
        return Err(ContractError::InvalidProof {
            reason: "envelope BLS12-381 ou entradas públicas com tamanho inválido".into(),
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

    let mut vk_x_proj = vk.ic[0].into_group();
    for (idx, inp_hex) in public_inputs_hex.iter().enumerate() {
        let scalar = parse_canonical_fr::<BlsFr>(inp_hex, "BLS12-381")?;
        vk_x_proj += vk.ic[idx + 1].into_group() * scalar;
    }
    let vk_x = vk_x_proj.into_affine();

    // Equação canônica de 4 pareamentos Groth16:
    // e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1.
    let pairing = Bls12_381::multi_pairing(
        [-a, vk.alpha_g1, vk_x, c],
        [b, vk.beta_g2, vk.gamma_g2, vk.delta_g2],
    );
    if pairing.0 != ark_ff::Field::ONE {
        return Err(ContractError::InvalidProof {
            reason: "verificação de pareamento BLS12-381 falhou".into(),
        });
    }
    Ok(())
}

/// Fail-closed: esquema PQ STARK permanece desabilitado até integração de verificador STARK auditado.
fn verify_pq_hash_stark(scheme_id: &str) -> Result<(), ContractError> {
    Err(ContractError::UnsupportedProofScheme {
        scheme_id: scheme_id.to_string(),
    })
}

/// Verifica a co-atestação TEE WAVS/SGX obrigatória (medição fixada, frescor, `report_data` e assinatura secp256k1).
pub fn verify_tee_co_attestation(
    api: &dyn Api,
    config: &Config,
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
    if tee.signature.len() != 64 {
        return Err(ContractError::InvalidTeeAttestation {
            reason: "assinatura TEE deve ter 64 bytes compactos".into(),
        });
    }

    let mut msg_hasher = Sha256::new();
    msg_hasher.update(CO_ATTESTATION_DOMAIN);
    msg_hasher.update(measurement_norm.as_bytes());
    msg_hasher.update(expected_report_data);
    msg_hasher.update(tee.issued_at.to_be_bytes());
    let msg_hash = msg_hasher.finalize();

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
}
