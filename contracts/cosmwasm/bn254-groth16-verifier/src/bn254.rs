use arkhe_bn254_groth16::{
    decode_hex_32 as shared_decode_hex_32, decode_hex_bytes as shared_decode_hex_bytes,
    parse_fr_hex, parse_g1_hex, parse_g2_hex, verify_groth16 as shared_verify_groth16, Fr,
    G1Affine, G2Affine, Groth16Proof, VerifyingKey,
};

use crate::error::ContractError;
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
    shared_decode_hex_32(raw).map_err(|e| e.to_string())
}

pub fn decode_hex_bytes(raw: &str) -> Result<Vec<u8>, String> {
    shared_decode_hex_bytes(raw).map_err(|e| e.to_string())
}

pub fn parse_fr(raw: &str) -> Result<Fr, String> {
    parse_fr_hex(raw).map_err(|e| e.to_string())
}

pub fn parse_g1(p: &G1PointHex) -> Result<G1Affine, String> {
    parse_g1_hex(&p.x, &p.y).map_err(|e| e.to_string())
}

/// Decodifica G2 seguindo convenção EIP-197: x = [x_im, x_re], y = [y_im, y_re].
pub fn parse_g2(p: &G2PointHex) -> Result<G2Affine, String> {
    parse_g2_hex(
        &[p.x[0].as_str(), p.x[1].as_str()],
        &[p.y[0].as_str(), p.y[1].as_str()],
    )
    .map_err(|e| e.to_string())
}

fn decode_verifying_key(vk: &VerifyingKeyHex) -> Result<VerifyingKey, ContractError> {
    let alpha1 =
        parse_g1(&vk.alpha1).map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
    let beta2 =
        parse_g2(&vk.beta2).map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
    let gamma2 =
        parse_g2(&vk.gamma2).map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
    let delta2 =
        parse_g2(&vk.delta2).map_err(|reason| ContractError::InvalidVerifyingKey { reason })?;
    let mut ic = Vec::with_capacity(vk.ic.len());
    for ic_pt in &vk.ic {
        ic.push(parse_g1(ic_pt).map_err(|reason| ContractError::InvalidVerifyingKey { reason })?);
    }
    Ok(VerifyingKey {
        alpha1,
        beta2,
        gamma2,
        delta2,
        ic,
    })
}

pub fn validate_verifying_key(vk: &VerifyingKeyHex) -> Result<(), ContractError> {
    let _ = decode_verifying_key(vk)?;
    Ok(())
}

/// Verifica uma prova Groth16 BN254 real delegando ao crate compartilhado `arkhe-bn254-groth16`:
/// `e(-A, B) * e(alpha1, beta2) * e(vk_x, gamma2) * e(C, delta2) == 1`.
pub fn verify_groth16(
    vk: &VerifyingKeyHex,
    proof: &Groth16ProofHex,
    public_inputs: &[String; 2],
) -> Result<bool, ContractError> {
    let decoded_vk = decode_verifying_key(vk)?;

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

    let decoded_proof = Groth16Proof { a, b, c };
    shared_verify_groth16(&decoded_vk, &decoded_proof, &[in0, in1]).map_err(|e| {
        ContractError::InvalidVerifyingKey {
            reason: e.to_string(),
        }
    })
}
