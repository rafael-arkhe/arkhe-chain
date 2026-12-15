use ark_bls12_381::{
    Bls12_381, Fr as BlsFr, G1Affine as BlsG1, G1Projective as BlsG1Proj, G2Affine as BlsG2,
};
use ark_bn254::{Bn254, Fr as BnFr, G1Affine as BnG1, G1Projective as BnG1Proj, G2Affine as BnG2};
use ark_ec::{pairing::Pairing, AffineRepr, CurveGroup};
use ark_ff::{BigInteger, Field, PrimeField};
use ark_serialize::CanonicalDeserialize;
use cosmwasm_std::Api;
use sha2::{Digest, Sha256};

use crate::error::ContractError;
use crate::msg::TeeAttestationEnvelope;
use crate::state::{
    Config, Groth16VerifyingKeyHex, ProofSchemePolicy, VerifierBackend, SCHEME_PQ_STARK_HASH,
};

/// Prefixo de separação de domínio canônico importado diretamente de `arkhe-tee` (`ARKHE-TEE-COATTEST-V2`).
pub use arkhe_tee::co_attestation::CO_ATTESTATION_DOMAIN;

/// Ordem do subgrupo secp256k1 (`n`) em big-endian de 32 bytes.
pub const SECP256K1_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// Metade da ordem secp256k1 (`floor(n / 2)`) para imposição estrita de normalização low-`s`.
pub const SECP256K1_HALF_N: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

/// Verifica explicitamente se o componente `s` de uma assinatura compacta secp256k1 (`r || s`)
/// satisfaz a invariante canônica low-`s` (`1 <= s <= SECP256K1_HALF_N`).
///
/// DEVE ser executada estritamente antes de `api.secp256k1_verify`, pois o runtime
/// CosmWasm não rejeita assinaturas high-`s` maleáveis por conta própria.
pub fn is_low_s(sig: &[u8]) -> bool {
    if sig.len() != 64 {
        return false;
    }
    let s = &sig[32..];
    let zero = [0u8; 32];
    s != zero && s <= SECP256K1_HALF_N.as_slice()
}

/// Valida os limites da assinatura compacta `r || s` antes de `secp256k1_verify`.
///
/// Retorna `ContractError::HighSSignature` (`REJECTED_HIGH_S_SIGNATURE`) quando `s > SECP256K1_HALF_N`
/// e `ContractError::InvalidTeeAttestation` para assinatura malformada ou `r`/`s` fora do intervalo.
fn validate_compact_signature_low_s(sig: &[u8], signer: &str) -> Result<(), ContractError> {
    if sig.len() != 64 {
        return Err(ContractError::InvalidTeeAttestation {
            reason: format!(
                "assinatura compacta deve ter exatamente 64 bytes; obtidos {} bytes",
                sig.len()
            ),
        });
    }

    let r = &sig[..32];
    let s = &sig[32..];
    let zero = [0u8; 32];

    if r == zero || r >= SECP256K1_N.as_slice() {
        return Err(ContractError::InvalidTeeAttestation {
            reason: "componente r fora do intervalo [1, n - 1]".to_string(),
        });
    }

    if s == zero {
        return Err(ContractError::InvalidTeeAttestation {
            reason: "componente s igual a zero".to_string(),
        });
    }

    if !is_low_s(sig) {
        return Err(ContractError::HighSSignature {
            signer: signer.to_string(),
        });
    }

    Ok(())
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

fn parse_bn254_fr(raw: &str) -> Result<BnFr, String> {
    let bytes = decode_hex32(raw)?;
    let fr = BnFr::from_be_bytes_mod_order(&bytes);
    let canonical = fr.into_bigint().to_bytes_be();
    if canonical.as_slice() != bytes.as_slice() {
        return Err("escalar público fora do corpo escalar BN254 F_r".into());
    }
    Ok(fr)
}

fn parse_bls12_381_fr(raw: &str) -> Result<BlsFr, String> {
    let bytes = decode_hex32(raw)?;
    let fr = BlsFr::from_be_bytes_mod_order(&bytes);
    let canonical = fr.into_bigint().to_bytes_be();
    if canonical.as_slice() != bytes.as_slice() {
        return Err("escalar público fora do corpo escalar BLS12-381 F_r".into());
    }
    Ok(fr)
}

fn parse_bn254_g1_hex(raw: &str) -> Result<BnG1, String> {
    let bytes = decode_hex(raw)?;
    if bytes.len() != 32 {
        return Err("ponto G1 BN254 comprimido deve ter 32 bytes".into());
    }
    let pt = BnG1::deserialize_compressed(bytes.as_slice())
        .map_err(|_| "ponto G1 BN254 inválido ou fora do subgrupo".to_string())?;
    if pt.is_zero() || !pt.is_on_curve() || !pt.is_in_correct_subgroup_assuming_on_curve() {
        return Err("ponto G1 BN254 degenerado ou fora do subgrupo".into());
    }
    Ok(pt)
}

fn parse_bn254_g2_hex(raw: &str) -> Result<BnG2, String> {
    let bytes = decode_hex(raw)?;
    if bytes.len() != 64 {
        return Err("ponto G2 BN254 comprimido deve ter 64 bytes".into());
    }
    let pt = BnG2::deserialize_compressed(bytes.as_slice())
        .map_err(|_| "ponto G2 BN254 inválido ou fora do subgrupo".to_string())?;
    if pt.is_zero() || !pt.is_on_curve() || !pt.is_in_correct_subgroup_assuming_on_curve() {
        return Err("ponto G2 BN254 degenerado ou fora do subgrupo".into());
    }
    Ok(pt)
}

fn parse_bls_g1_hex(raw: &str) -> Result<BlsG1, String> {
    let bytes = decode_hex(raw)?;
    if bytes.len() != 48 {
        return Err("ponto G1 BLS12-381 comprimido deve ter 48 bytes".into());
    }
    let pt = BlsG1::deserialize_compressed(bytes.as_slice())
        .map_err(|_| "ponto G1 BLS12-381 inválido ou fora do subgrupo".to_string())?;
    if pt.is_zero() || !pt.is_on_curve() || !pt.is_in_correct_subgroup_assuming_on_curve() {
        return Err("ponto G1 BLS12-381 degenerado ou fora do subgrupo".into());
    }
    Ok(pt)
}

fn parse_bls_g2_hex(raw: &str) -> Result<BlsG2, String> {
    let bytes = decode_hex(raw)?;
    if bytes.len() != 96 {
        return Err("ponto G2 BLS12-381 comprimido deve ter 96 bytes".into());
    }
    let pt = BlsG2::deserialize_compressed(bytes.as_slice())
        .map_err(|_| "ponto G2 BLS12-381 inválido ou fora do subgrupo".to_string())?;
    if pt.is_zero() || !pt.is_on_curve() || !pt.is_in_correct_subgroup_assuming_on_curve() {
        return Err("ponto G2 BLS12-381 degenerado ou fora do subgrupo".into());
    }
    Ok(pt)
}

/// Valida todos os pontos de curva e subgrupo de uma `Groth16VerifyingKeyHex` fixada pela governança.
pub fn validate_groth16_verifying_key(
    backend: &VerifierBackend,
    vk: &Groth16VerifyingKeyHex,
) -> Result<(), ContractError> {
    if vk.ic_hex.len() < 2 {
        return Err(ContractError::InvalidVerifyingKey {
            reason: "ic_hex deve conter ao menos 2 pontos G1".into(),
        });
    }
    match backend {
        VerifierBackend::Bn254Groth16 => {
            let _ = parse_bn254_g1_hex(&vk.alpha1_hex)
                .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
            let _ = parse_bn254_g2_hex(&vk.beta2_hex)
                .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
            let _ = parse_bn254_g2_hex(&vk.gamma2_hex)
                .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
            let _ = parse_bn254_g2_hex(&vk.delta2_hex)
                .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
            for ic in &vk.ic_hex {
                let _ = parse_bn254_g1_hex(ic)
                    .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
            }
            Ok(())
        }
        VerifierBackend::Bls12381Groth16 => {
            let _ = parse_bls_g1_hex(&vk.alpha1_hex)
                .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
            let _ = parse_bls_g2_hex(&vk.beta2_hex)
                .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
            let _ = parse_bls_g2_hex(&vk.gamma2_hex)
                .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
            let _ = parse_bls_g2_hex(&vk.delta2_hex)
                .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
            for ic in &vk.ic_hex {
                let _ = parse_bls_g1_hex(ic)
                    .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
            }
            Ok(())
        }
        VerifierBackend::PqHashStark => Ok(()),
    }
}

/// Despacha a verificação criptográfica do envelope de prova conforme a política do esquema.
pub fn verify_proof_by_backend(
    policy: &ProofSchemePolicy,
    proof_envelope: &[u8],
    public_inputs_hex: &[String],
) -> Result<(), ContractError> {
    match policy.backend {
        VerifierBackend::Bn254Groth16 => {
            let vk = policy
                .verifying_key
                .as_ref()
                .ok_or_else(|| ContractError::InvalidProof {
                    reason: "chave de verificação BN254 não fixada na política".into(),
                })?;
            verify_bn254_groth16(vk, proof_envelope, public_inputs_hex)
        }
        VerifierBackend::Bls12381Groth16 => {
            let vk = policy
                .verifying_key
                .as_ref()
                .ok_or_else(|| ContractError::InvalidProof {
                    reason: "chave de verificação BLS12-381 não fixada na política".into(),
                })?;
            verify_bls12_381_groth16(vk, proof_envelope, public_inputs_hex)
        }
        VerifierBackend::PqHashStark => verify_pq_hash_stark(&policy.scheme_id),
    }
}

/// Verificador Groth16 BN254 real usando pareamento `ark-bn254` com VK fixada pela governança.
/// Envelope: `A_compressed (32B) || B_compressed (64B) || C_compressed (32B)` = 128 bytes.
fn verify_bn254_groth16(
    vk: &Groth16VerifyingKeyHex,
    proof_envelope: &[u8],
    public_inputs_hex: &[String],
) -> Result<(), ContractError> {
    if proof_envelope.len() != 128
        || public_inputs_hex.is_empty()
        || public_inputs_hex.len() + 1 != vk.ic_hex.len()
    {
        return Err(ContractError::InvalidProof {
            reason: "envelope BN254 Groth16 ou entradas públicas com tamanho inválido".into(),
        });
    }

    let alpha1 = parse_bn254_g1_hex(&vk.alpha1_hex)
        .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
    let beta2 = parse_bn254_g2_hex(&vk.beta2_hex)
        .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
    let gamma2 = parse_bn254_g2_hex(&vk.gamma2_hex)
        .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
    let delta2 = parse_bn254_g2_hex(&vk.delta2_hex)
        .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;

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

    if a.is_zero()
        || !a.is_on_curve()
        || !a.is_in_correct_subgroup_assuming_on_curve()
        || b.is_zero()
        || !b.is_on_curve()
        || !b.is_in_correct_subgroup_assuming_on_curve()
        || c.is_zero()
        || !c.is_on_curve()
        || !c.is_in_correct_subgroup_assuming_on_curve()
    {
        return Err(ContractError::InvalidProof {
            reason: "ponto degenerado ou fora do subgrupo em prova BN254".into(),
        });
    }

    let ic0 = parse_bn254_g1_hex(&vk.ic_hex[0])
        .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
    let mut vk_x_proj = BnG1Proj::from(ic0);
    for (ic_hex, inp_hex) in vk.ic_hex[1..].iter().zip(public_inputs_hex.iter()) {
        let ic_pt = parse_bn254_g1_hex(ic_hex)
            .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
        let scalar =
            parse_bn254_fr(inp_hex).map_err(|reason| ContractError::InvalidProof { reason })?;
        vk_x_proj += ic_pt * scalar;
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

/// Verificador Groth16 BLS12-381 real usando pareamento `ark-bls12-381` (~128 bits de segurança)
/// com VK fixada pela governança.
/// Envelope: `A_compressed (48B) || B_compressed (96B) || C_compressed (48B)` = 192 bytes.
fn verify_bls12_381_groth16(
    vk: &Groth16VerifyingKeyHex,
    proof_envelope: &[u8],
    public_inputs_hex: &[String],
) -> Result<(), ContractError> {
    if proof_envelope.len() != 192
        || public_inputs_hex.is_empty()
        || public_inputs_hex.len() + 1 != vk.ic_hex.len()
    {
        return Err(ContractError::InvalidProof {
            reason: "envelope BLS12-381 ou entradas públicas com tamanho inválido".into(),
        });
    }

    let alpha1 = parse_bls_g1_hex(&vk.alpha1_hex)
        .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
    let beta2 = parse_bls_g2_hex(&vk.beta2_hex)
        .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
    let gamma2 = parse_bls_g2_hex(&vk.gamma2_hex)
        .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
    let delta2 = parse_bls_g2_hex(&vk.delta2_hex)
        .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;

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

    if a.is_zero()
        || !a.is_on_curve()
        || !a.is_in_correct_subgroup_assuming_on_curve()
        || b.is_zero()
        || !b.is_on_curve()
        || !b.is_in_correct_subgroup_assuming_on_curve()
        || c.is_zero()
        || !c.is_on_curve()
        || !c.is_in_correct_subgroup_assuming_on_curve()
    {
        return Err(ContractError::InvalidProof {
            reason: "ponto degenerado ou fora do subgrupo em prova BLS12-381".into(),
        });
    }

    let ic0 = parse_bls_g1_hex(&vk.ic_hex[0])
        .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
    let mut vk_x_proj = BlsG1Proj::from(ic0);
    for (ic_hex, inp_hex) in vk.ic_hex[1..].iter().zip(public_inputs_hex.iter()) {
        let ic_pt = parse_bls_g1_hex(ic_hex)
            .map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
        let scalar =
            parse_bls12_381_fr(inp_hex).map_err(|reason| ContractError::InvalidProof { reason })?;
        vk_x_proj += ic_pt * scalar;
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

/// Fail-closed para `PROOF_SCHEME_PQ_STARK_HASH` até que um verificador STARK AIR + FRI
/// criptograficamente completo substitua o stub baseado apenas em hash.
fn verify_pq_hash_stark(scheme_id: &str) -> Result<(), ContractError> {
    let id = if scheme_id.is_empty() {
        SCHEME_PQ_STARK_HASH.to_string()
    } else {
        scheme_id.to_string()
    };
    Err(ContractError::UnsupportedProofScheme { scheme_id: id })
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
mod tests {
    use super::*;
    use crate::state::{ProofSchemeStatus, SCHEME_BLS12_381_GROTH16, SCHEME_BN254_GROTH16};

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

    fn assert_backend_rejects_malformed_and_empty_inputs(backend: VerifierBackend) {
        let scheme_id = match backend {
            VerifierBackend::Bn254Groth16 => SCHEME_BN254_GROTH16,
            VerifierBackend::Bls12381Groth16 => SCHEME_BLS12_381_GROTH16,
            VerifierBackend::PqHashStark => SCHEME_PQ_STARK_HASH,
        };
        let policy = ProofSchemePolicy {
            scheme_id: scheme_id.to_string(),
            backend,
            status: ProofSchemeStatus::Active,
            sunset_timestamp: 0,
            requires_tee_co_attestation: true,
            pinned_image_id_hex: String::new(),
            verifying_key: None,
        };
        let malformed = [0xde, 0xad, 0xbe, 0xef];
        let inputs = vec![
            "0000000000000000000000000000000000000000000000000000000000000001".to_string(),
            "0000000000000000000000000000000000000000000000000000000000000002".to_string(),
        ];
        assert!(
            verify_proof_by_backend(&policy, &malformed, &inputs).is_err(),
            "envelope malformado deve falhar fechado para {:?}",
            policy.backend
        );
        assert!(
            verify_proof_by_backend(&policy, &malformed, &[]).is_err(),
            "entradas públicas vazias devem falhar fechado para {:?}",
            policy.backend
        );
    }

    #[test]
    fn parameterized_verifier_contract_rejects_malformed_and_empty_inputs() {
        for backend in [
            VerifierBackend::Bn254Groth16,
            VerifierBackend::Bls12381Groth16,
            VerifierBackend::PqHashStark,
        ] {
            assert_backend_rejects_malformed_and_empty_inputs(backend);
        }
    }

    #[test]
    fn pq_stark_fails_closed_with_unsupported_proof_scheme() {
        let policy = ProofSchemePolicy {
            scheme_id: SCHEME_PQ_STARK_HASH.to_string(),
            backend: VerifierBackend::PqHashStark,
            status: ProofSchemeStatus::Active,
            sunset_timestamp: 0,
            requires_tee_co_attestation: true,
            pinned_image_id_hex: "11".repeat(32),
            verifying_key: None,
        };
        let err = verify_proof_by_backend(&policy, &[0xaa; 128], &["00".repeat(32)]).unwrap_err();
        assert_eq!(
            err,
            ContractError::UnsupportedProofScheme {
                scheme_id: SCHEME_PQ_STARK_HASH.to_string(),
            }
        );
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
