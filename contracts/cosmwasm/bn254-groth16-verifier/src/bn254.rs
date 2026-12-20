use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G1Projective, G2Affine};
use ark_ec::pairing::Pairing;
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{BigInteger, PrimeField};

use crate::error::ContractError;
use crate::msg::PUBLIC_INPUTS_LEN;
use crate::state::{G1PointHex, G2PointHex, VerifyingKeyHex};

/// Custo estimado em gás na Juno mainnet v30/v31 para o pré-compilado/hostcall BN254:
/// 2x ecMul (12_000) + 2x ecAdd (300) + ecPairing(3 pares com e(alpha,beta) pré-computável: 147_000)
/// ou ecPairing(4 pares nativo Juno v30/v31: 181_000 - otimização de Miller loop = ~172_300).
pub const ESTIMATED_JUNO_V30_BN254_GAS: u64 = 172_300;

/// Prova Groth16 BN254 no mesmo formato EIP-197 do contrato EVM `Groth16Verifier.sol`.
#[cosmwasm_schema::cw_serde]
pub struct Groth16ProofHex {
    pub a: G1PointHex,
    pub b: G2PointHex,
    pub c: G1PointHex,
}

pub fn decode_hex_32(raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if stripped.is_empty() || stripped.len() > 64 {
        return Err(format!("comprimento hex inválido: {}", stripped.len()));
    }
    let padded = format!("{:0>64}", stripped);
    let bytes = decode_hex_bytes(&padded)?;
    bytes
        .try_into()
        .map_err(|_| "esperados exatamente 32 bytes".to_string())
}

pub fn decode_hex_bytes(raw: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if stripped.is_empty() || !stripped.len().is_multiple_of(2) {
        return Err("string hexadecimal vazia ou de comprimento ímpar".to_string());
    }
    let mut out = Vec::with_capacity(stripped.len() / 2);
    let (pairs, _) = stripped.as_bytes().as_chunks::<2>();
    for pair in pairs {
        let hi = nibble(pair[0])?;
        let lo = nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("caractere hex inválido: '{}'", b as char)),
    }
}

fn parse_fq(raw: &str) -> Result<Fq, String> {
    let bytes = decode_hex_32(raw)?;
    let fq = Fq::from_be_bytes_mod_order(&bytes);
    // Verifica redução estrita (< PRIME_Q) comparando a serialização big-endian canônica.
    let canonical = fq.into_bigint().to_bytes_be();
    if canonical.as_slice() != bytes.as_slice() {
        return Err("coordenada fora do corpo base F_p".to_string());
    }
    Ok(fq)
}

pub fn parse_fr(raw: &str) -> Result<Fr, String> {
    let bytes = decode_hex_32(raw)?;
    let fr = Fr::from_be_bytes_mod_order(&bytes);
    let canonical = fr.into_bigint().to_bytes_be();
    if canonical.as_slice() != bytes.as_slice() {
        return Err("escalar público fora do corpo escalar F_r".to_string());
    }
    Ok(fr)
}

pub fn parse_g1(p: &G1PointHex) -> Result<G1Affine, String> {
    let x = parse_fq(&p.x)?;
    let y = parse_fq(&p.y)?;
    let pt = G1Affine::new_unchecked(x, y);
    if pt.is_zero() || !pt.is_on_curve() || !pt.is_in_correct_subgroup_assuming_on_curve() {
        return Err("ponto G1 inválido ou fora do subgrupo BN254".to_string());
    }
    Ok(pt)
}

/// Decodifica G2 seguindo convenção EIP-197: x = [x_im, x_re], y = [y_im, y_re].
pub fn parse_g2(p: &G2PointHex) -> Result<G2Affine, String> {
    let x_im = parse_fq(&p.x[0])?;
    let x_re = parse_fq(&p.x[1])?;
    let y_im = parse_fq(&p.y[0])?;
    let y_re = parse_fq(&p.y[1])?;
    let pt = G2Affine::new_unchecked(Fq2::new(x_re, x_im), Fq2::new(y_re, y_im));
    if pt.is_zero() || !pt.is_on_curve() || !pt.is_in_correct_subgroup_assuming_on_curve() {
        return Err("ponto G2 inválido ou fora do subgrupo BN254".to_string());
    }
    Ok(pt)
}

pub fn validate_verifying_key(vk: &VerifyingKeyHex) -> Result<(), ContractError> {
    let _ = parse_g1(&vk.alpha1).map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
    let _ = parse_g2(&vk.beta2).map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
    let _ = parse_g2(&vk.gamma2).map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
    let _ = parse_g2(&vk.delta2).map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
    for ic_pt in &vk.ic {
        let _ = parse_g1(ic_pt).map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
    }
    Ok(())
}

/// Verifica uma prova Groth16 BN254 real via `Bn254::multi_pairing`:
/// `e(-A, B) * e(alpha1, beta2) * e(vk_x, gamma2) * e(C, delta2) == 1`.
pub fn verify_groth16(
    vk: &VerifyingKeyHex,
    proof: &Groth16ProofHex,
    public_inputs: &[String; PUBLIC_INPUTS_LEN],
) -> Result<bool, ContractError> {
    let alpha1 =
        parse_g1(&vk.alpha1).map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
    let beta2 =
        parse_g2(&vk.beta2).map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
    let gamma2 =
        parse_g2(&vk.gamma2).map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
    let delta2 =
        parse_g2(&vk.delta2).map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
    let ic0 =
        parse_g1(&vk.ic[0]).map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
    let ic1 =
        parse_g1(&vk.ic[1]).map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
    let ic2 =
        parse_g1(&vk.ic[2]).map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
    let ic3 =
        parse_g1(&vk.ic[3]).map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
    let ic4 =
        parse_g1(&vk.ic[4]).map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;

    let a = match parse_g1(&proof.a) {
        Ok(pt) => pt,
        Err(_) => return Ok(false),
    };
    let b = match parse_g2(&proof.b) {
        Ok(pt) => pt,
        Err(_) => return Ok(false),
    };
    let c = match parse_g1(&proof.c) {
        Ok(pt) => pt,
        Err(_) => return Ok(false),
    };

    let in0 = match parse_fr(&public_inputs[0]) {
        Ok(v) => v,
        Err(_) => return Ok(false),
    };
    let in1 = match parse_fr(&public_inputs[1]) {
        Ok(v) => v,
        Err(_) => return Ok(false),
    };
    let in2 = match parse_fr(&public_inputs[2]) {
        Ok(v) => v,
        Err(_) => return Ok(false),
    };
    let in3 = match parse_fr(&public_inputs[3]) {
        Ok(v) => v,
        Err(_) => return Ok(false),
    };

    let vk_x_proj = G1Projective::from(ic0) + ic1 * in0 + ic2 * in1 + ic3 * in2 + ic4 * in3;
    let vk_x = vk_x_proj.into_affine();

    let neg_a = -a;
    let pairing = Bn254::multi_pairing([neg_a, alpha1, vk_x, c], [b, beta2, gamma2, delta2]);
    Ok(pairing.0 == ark_ff::Field::ONE)
}
