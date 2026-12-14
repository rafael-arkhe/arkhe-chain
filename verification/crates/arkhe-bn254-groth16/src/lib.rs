//! Verificador canônico `no_std` de provas Groth16 sobre a curva BN254 (convenção EIP-197).
//!
//! Compartilhado entre `kernel/arkhe-chain` e `contracts/cosmwasm/bn254-groth16-verifier`
//! para garantir validação idêntica de pontos G1/G2, verificação de subgrupo e emparelhamento
//! `Bn254::multi_pairing` tanto em alvos nativos quanto em `wasm32-unknown-unknown`.

#![no_std]

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

pub use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G1Projective, G2Affine, G2Projective};
use ark_ec::pairing::Pairing;
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{BigInteger, Field, PrimeField};

/// Tamanho canônico (em bytes) de uma prova Groth16 BN254 no layout EIP-197:
/// `A (G1: 64 bytes) || B (G2: 128 bytes) || C (G1: 64 bytes)`.
pub const PROOF_BYTES_LEN: usize = 256;

/// Erros de decodificação e validação de provas e chaves Groth16 BN254.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bn254Error {
    /// String hexadecimal vazia, malformada ou com comprimento inválido.
    InvalidHex(String),
    /// Elemento fora do corpo base `F_p` ou do corpo escalar `F_r`.
    InvalidFieldElement(&'static str),
    /// Ponto G1 no infinito, fora da curva ou fora do subgrupo de ordem prima.
    InvalidG1Point,
    /// Ponto G2 no infinito, fora da curva ou fora do subgrupo de ordem prima.
    InvalidG2Point,
    /// Comprimento da prova EIP-197 diferente de 256 bytes.
    InvalidProofLength { expected: usize, got: usize },
    /// Chave de verificação inválida (ex.: vetor `ic` vazio).
    InvalidVerifyingKey(String),
    /// Quantidade de entradas públicas incompatível com `vk.ic.len() - 1`.
    PublicInputCountMismatch { expected: usize, got: usize },
}

impl fmt::Display for Bn254Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHex(reason) => write!(f, "hexadecimal inválido: {reason}"),
            Self::InvalidFieldElement(field) => {
                write!(f, "elemento fora do corpo canônico {field}")
            }
            Self::InvalidG1Point => write!(f, "ponto G1 inválido ou fora do subgrupo BN254"),
            Self::InvalidG2Point => write!(f, "ponto G2 inválido ou fora do subgrupo BN254"),
            Self::InvalidProofLength { expected, got } => {
                write!(
                    f,
                    "comprimento de prova BN254 inválido: esperado {expected}, obtido {got}"
                )
            }
            Self::InvalidVerifyingKey(reason) => {
                write!(f, "chave de verificação Groth16 inválida: {reason}")
            }
            Self::PublicInputCountMismatch { expected, got } => {
                write!(
                    f,
                    "quantidade de entradas públicas incompatível: esperado {expected}, obtido {got}"
                )
            }
        }
    }
}

/// Chave de verificação Groth16 BN254 já validada nos subgrupos canônicos de G1 e G2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyingKey {
    pub alpha1: G1Affine,
    pub beta2: G2Affine,
    pub gamma2: G2Affine,
    pub delta2: G2Affine,
    pub ic: Vec<G1Affine>,
}

/// Prova Groth16 BN254 decodificada nos pontos afins `(A, B, C)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Groth16Proof {
    pub a: G1Affine,
    pub b: G2Affine,
    pub c: G1Affine,
}

impl Groth16Proof {
    /// Decodifica uma prova Groth16 BN254 de 256 bytes no layout big-endian EIP-197:
    /// `A.x || A.y || B.x_im || B.x_re || B.y_im || B.y_re || C.x || C.y`.
    pub fn from_eip197_bytes(bytes: &[u8]) -> Result<Self, Bn254Error> {
        if bytes.len() != PROOF_BYTES_LEN {
            return Err(Bn254Error::InvalidProofLength {
                expected: PROOF_BYTES_LEN,
                got: bytes.len(),
            });
        }

        let a = parse_g1_bytes(chunk_32(bytes, 0), chunk_32(bytes, 32))?;
        let b = parse_g2_bytes(
            chunk_32(bytes, 64),
            chunk_32(bytes, 96),
            chunk_32(bytes, 128),
            chunk_32(bytes, 160),
        )?;
        let c = parse_g1_bytes(chunk_32(bytes, 192), chunk_32(bytes, 224))?;

        Ok(Self { a, b, c })
    }

    /// Serializa a prova Groth16 BN254 no layout big-endian EIP-197 de 256 bytes.
    pub fn to_eip197_bytes(&self) -> [u8; PROOF_BYTES_LEN] {
        let mut out = [0u8; PROOF_BYTES_LEN];
        out[0..32].copy_from_slice(&encode_fq_be(self.a.x));
        out[32..64].copy_from_slice(&encode_fq_be(self.a.y));
        out[64..96].copy_from_slice(&encode_fq_be(self.b.x.c1));
        out[96..128].copy_from_slice(&encode_fq_be(self.b.x.c0));
        out[128..160].copy_from_slice(&encode_fq_be(self.b.y.c1));
        out[160..192].copy_from_slice(&encode_fq_be(self.b.y.c0));
        out[192..224].copy_from_slice(&encode_fq_be(self.c.x));
        out[224..256].copy_from_slice(&encode_fq_be(self.c.y));
        out
    }
}

fn chunk_32(bytes: &[u8], offset: usize) -> &[u8; 32] {
    bytes[offset..offset + 32]
        .try_into()
        .expect("fatia de 32 bytes verificada pelo comprimento total")
}

/// Decodifica uma string hexadecimal (com ou sem prefixo `0x`) em bytes.
pub fn decode_hex_bytes(raw: &str) -> Result<Vec<u8>, Bn254Error> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if stripped.is_empty() || !stripped.len().is_multiple_of(2) {
        return Err(Bn254Error::InvalidHex(
            "string hexadecimal vazia ou de comprimento ímpar".to_string(),
        ));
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

/// Decodifica uma string hexadecimal (até 64 caracteres hex) em array big-endian de 32 bytes.
pub fn decode_hex_32(raw: &str) -> Result<[u8; 32], Bn254Error> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if stripped.is_empty() || stripped.len() > 64 {
        return Err(Bn254Error::InvalidHex(format!(
            "comprimento hex inválido: {}",
            stripped.len()
        )));
    }
    let padded = format!("{stripped:0>64}");
    let bytes = decode_hex_bytes(&padded)?;
    bytes
        .try_into()
        .map_err(|_| Bn254Error::InvalidHex("esperados exatamente 32 bytes".to_string()))
}

fn nibble(b: u8) -> Result<u8, Bn254Error> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(Bn254Error::InvalidHex(format!(
            "caractere hex inválido: '{}'",
            b as char
        ))),
    }
}

/// Serializa um elemento de `F_q` em 32 bytes big-endian canônicos.
pub fn encode_fq_be(v: Fq) -> [u8; 32] {
    let bytes = v.into_bigint().to_bytes_be();
    let mut out = [0u8; 32];
    let offset = 32 - bytes.len();
    out[offset..].copy_from_slice(&bytes);
    out
}

/// Serializa um escalar de `F_r` em 32 bytes big-endian canônicos.
pub fn encode_fr_be(v: Fr) -> [u8; 32] {
    let bytes = v.into_bigint().to_bytes_be();
    let mut out = [0u8; 32];
    let offset = 32 - bytes.len();
    out[offset..].copy_from_slice(&bytes);
    out
}

/// Converte 32 bytes big-endian em string hexadecimal com prefixo `0x`.
pub fn encode_hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(66);
    out.push_str("0x");
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodifica 32 bytes big-endian em `F_q` verificando redução canônica estrita (`< PRIME_Q`).
pub fn parse_fq_bytes(bytes: &[u8; 32]) -> Result<Fq, Bn254Error> {
    let fq = Fq::from_be_bytes_mod_order(bytes);
    let canonical = encode_fq_be(fq);
    if canonical != *bytes {
        return Err(Bn254Error::InvalidFieldElement("F_p"));
    }
    Ok(fq)
}

/// Decodifica uma string hexadecimal em `F_q` com verificação de redução canônica estrita.
pub fn parse_fq_hex(raw: &str) -> Result<Fq, Bn254Error> {
    let bytes = decode_hex_32(raw)?;
    parse_fq_bytes(&bytes)
}

/// Decodifica 32 bytes big-endian em `F_r` verificando redução canônica estrita (`< PRIME_R`).
pub fn parse_fr_bytes(bytes: &[u8; 32]) -> Result<Fr, Bn254Error> {
    let fr = Fr::from_be_bytes_mod_order(bytes);
    let canonical = encode_fr_be(fr);
    if canonical != *bytes {
        return Err(Bn254Error::InvalidFieldElement("F_r"));
    }
    Ok(fr)
}

/// Decodifica uma string hexadecimal em `F_r` com verificação de redução canônica estrita.
pub fn parse_fr_hex(raw: &str) -> Result<Fr, Bn254Error> {
    let bytes = decode_hex_32(raw)?;
    parse_fr_bytes(&bytes)
}

/// Decodifica um ponto afim `G1` a partir de coordenadas big-endian `(x, y)` validando curva e subgrupo.
pub fn parse_g1_bytes(x: &[u8; 32], y: &[u8; 32]) -> Result<G1Affine, Bn254Error> {
    let x_fq = parse_fq_bytes(x)?;
    let y_fq = parse_fq_bytes(y)?;
    let pt = G1Affine::new_unchecked(x_fq, y_fq);
    if pt.is_zero() || !pt.is_on_curve() || !pt.is_in_correct_subgroup_assuming_on_curve() {
        return Err(Bn254Error::InvalidG1Point);
    }
    Ok(pt)
}

/// Decodifica um ponto afim `G1` em hexadecimal validando curva e subgrupo BN254.
pub fn parse_g1_hex(x: &str, y: &str) -> Result<G1Affine, Bn254Error> {
    let x_bytes = decode_hex_32(x)?;
    let y_bytes = decode_hex_32(y)?;
    parse_g1_bytes(&x_bytes, &y_bytes)
}

/// Decodifica um ponto afim `G2` na convenção EIP-197 (`x = [x_im, x_re]`, `y = [y_im, y_re]`)
/// validando pertencimento à curva e ao subgrupo de ordem prima.
pub fn parse_g2_bytes(
    x_im: &[u8; 32],
    x_re: &[u8; 32],
    y_im: &[u8; 32],
    y_re: &[u8; 32],
) -> Result<G2Affine, Bn254Error> {
    let x_im_fq = parse_fq_bytes(x_im)?;
    let x_re_fq = parse_fq_bytes(x_re)?;
    let y_im_fq = parse_fq_bytes(y_im)?;
    let y_re_fq = parse_fq_bytes(y_re)?;
    let pt = G2Affine::new_unchecked(Fq2::new(x_re_fq, x_im_fq), Fq2::new(y_re_fq, y_im_fq));
    if pt.is_zero() || !pt.is_on_curve() || !pt.is_in_correct_subgroup_assuming_on_curve() {
        return Err(Bn254Error::InvalidG2Point);
    }
    Ok(pt)
}

/// Decodifica um ponto afim `G2` em hexadecimal na convenção EIP-197 (`[im, re]`).
pub fn parse_g2_hex(x: &[&str; 2], y: &[&str; 2]) -> Result<G2Affine, Bn254Error> {
    let x_im = decode_hex_32(x[0])?;
    let x_re = decode_hex_32(x[1])?;
    let y_im = decode_hex_32(y[0])?;
    let y_re = decode_hex_32(y[1])?;
    parse_g2_bytes(&x_im, &x_re, &y_im, &y_re)
}

/// Verifica uma prova Groth16 BN254 via `Bn254::multi_pairing`:
/// `e(-A, B) * e(alpha1, beta2) * e(vk_x, gamma2) * e(C, delta2) == 1`.
pub fn verify_groth16(
    vk: &VerifyingKey,
    proof: &Groth16Proof,
    public_inputs: &[Fr],
) -> Result<bool, Bn254Error> {
    if vk.ic.is_empty() {
        return Err(Bn254Error::InvalidVerifyingKey(
            "vetor IC não pode ser vazio".to_string(),
        ));
    }
    let expected_inputs = vk.ic.len() - 1;
    if public_inputs.len() != expected_inputs {
        return Err(Bn254Error::PublicInputCountMismatch {
            expected: expected_inputs,
            got: public_inputs.len(),
        });
    }

    let mut vk_x_proj = G1Projective::from(vk.ic[0]);
    for (ic_point, scalar) in vk.ic[1..].iter().zip(public_inputs.iter()) {
        vk_x_proj += *ic_point * *scalar;
    }
    let vk_x = vk_x_proj.into_affine();

    let neg_a = -proof.a;
    let pairing = Bn254::multi_pairing(
        [neg_a, vk.alpha1, vk_x, proof.c],
        [proof.b, vk.beta2, vk.gamma2, vk.delta2],
    );
    Ok(pairing.0 == Field::ONE)
}

/// Verifica uma prova Groth16 BN254 serializada no layout EIP-197 (256 bytes).
///
/// Retorna `Err(Bn254Error::InvalidProofLength)` se o comprimento for diferente de 256 bytes,
/// `Err(Bn254Error::PublicInputCountMismatch)` se a aridade da VK divergir, e `Ok(false)` em
/// modo fail-closed se qualquer coordenada ou ponto da prova for inválido ou o emparelhamento falhar.
pub fn verify_groth16_eip197(
    vk: &VerifyingKey,
    proof_bytes: &[u8],
    public_inputs: &[Fr],
) -> Result<bool, Bn254Error> {
    if proof_bytes.len() != PROOF_BYTES_LEN {
        return Err(Bn254Error::InvalidProofLength {
            expected: PROOF_BYTES_LEN,
            got: proof_bytes.len(),
        });
    }
    let proof = match Groth16Proof::from_eip197_bytes(proof_bytes) {
        Ok(p) => p,
        Err(_) => return Ok(false),
    };
    verify_groth16(vk, &proof, public_inputs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// Gera um vetor determinístico válido de Groth16 BN254 compatível com
    /// `DualFactorBn254Tee.t.sol` e `contracts/cosmwasm/bn254-groth16-verifier`.
    fn deterministic_groth16_fixture(in0: Fr, in1: Fr) -> (VerifyingKey, Groth16Proof) {
        let g1 = G1Affine::generator();
        let g2 = G2Affine::generator();

        let alpha = Fr::from(2u64);
        let beta = Fr::from(3u64);
        let gamma = Fr::from(5u64);
        let delta = Fr::from(7u64);
        let ic0_s = Fr::from(11u64);
        let ic1_s = Fr::from(13u64);
        let ic2_s = Fr::from(17u64);

        let a_s = Fr::from(19u64);
        let b_s = Fr::from(23u64);
        let vk_x_s = ic0_s + ic1_s * in0 + ic2_s * in1;
        let c_s =
            (a_s * b_s - alpha * beta - vk_x_s * gamma) * delta.inverse().expect("delta não nulo");

        let vk = VerifyingKey {
            alpha1: (g1 * alpha).into_affine(),
            beta2: (g2 * beta).into_affine(),
            gamma2: (g2 * gamma).into_affine(),
            delta2: (g2 * delta).into_affine(),
            ic: vec![
                (g1 * ic0_s).into_affine(),
                (g1 * ic1_s).into_affine(),
                (g1 * ic2_s).into_affine(),
            ],
        };
        let proof = Groth16Proof {
            a: (g1 * a_s).into_affine(),
            b: (g2 * b_s).into_affine(),
            c: (g1 * c_s).into_affine(),
        };
        (vk, proof)
    }

    #[test]
    fn verifies_valid_bn254_proof_and_roundtrips_eip197_bytes() {
        let in0 = Fr::from(42u64);
        let in1 = Fr::from(99u64);
        let (vk, proof) = deterministic_groth16_fixture(in0, in1);

        assert_eq!(verify_groth16(&vk, &proof, &[in0, in1]), Ok(true));

        let encoded = proof.to_eip197_bytes();
        let decoded = Groth16Proof::from_eip197_bytes(&encoded).expect("roundtrip válido");
        assert_eq!(decoded, proof);
        assert_eq!(verify_groth16_eip197(&vk, &encoded, &[in0, in1]), Ok(true));
    }

    #[test]
    fn rejects_mutated_proof_and_mutated_public_inputs() {
        let in0 = Fr::from(42u64);
        let in1 = Fr::from(99u64);
        let (vk, proof) = deterministic_groth16_fixture(in0, in1);

        // Mutação de 1 bit nas entradas públicas deve falhar o emparelhamento.
        assert_eq!(
            verify_groth16(&vk, &proof, &[in0 + Fr::from(1u64), in1]),
            Ok(false)
        );

        // Mutação de 1 bit nos bytes EIP-197 da prova deve falhar fechado.
        let mut mutated = proof.to_eip197_bytes();
        mutated[0] ^= 0x01;
        assert_eq!(verify_groth16_eip197(&vk, &mutated, &[in0, in1]), Ok(false));
    }

    #[test]
    fn rejects_non_canonical_field_elements_and_wrong_length() {
        // Todos 0xff ultrapassa tanto F_p quanto F_r.
        let overflow = [0xffu8; 32];
        assert_eq!(
            parse_fq_bytes(&overflow),
            Err(Bn254Error::InvalidFieldElement("F_p"))
        );
        assert_eq!(
            parse_fr_bytes(&overflow),
            Err(Bn254Error::InvalidFieldElement("F_r"))
        );

        let (vk, _) = deterministic_groth16_fixture(Fr::from(1u64), Fr::from(2u64));
        assert_eq!(
            verify_groth16_eip197(&vk, &[0u8; 10], &[Fr::from(1u64), Fr::from(2u64)]),
            Err(Bn254Error::InvalidProofLength {
                expected: PROOF_BYTES_LEN,
                got: 10
            })
        );
    }
}
