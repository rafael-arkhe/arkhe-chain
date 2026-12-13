//! Verificação pura `no_std` de assinaturas ECDSA secp256r1 (NIST P-256)
//! com normalização obrigatória low-s e validação canônica de ponto na curva.

use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::EncodedPoint;

/// Primo do corpo finito F_p da curva NIST P-256 (secp256r1).
pub const P256_P: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];

/// Ordem n do subgrupo gerador da curva NIST P-256.
pub const P256_N: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

/// Metade inferior da ordem n (floor(n / 2)) para rejeição de maleabilidade high-s.
pub const P256_HALF_N: [u8; 32] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42, 0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8,
];

const ZERO_32: [u8; 32] = [0u8; 32];

/// Verifica se `value` é estritamente menor que `bound` em big-endian de 256 bits.
#[inline]
pub fn is_lt_be(value: &[u8; 32], bound: &[u8; 32]) -> bool {
    for i in 0..32 {
        if value[i] < bound[i] {
            return true;
        }
        if value[i] > bound[i] {
            return false;
        }
    }
    false
}

/// Verifica se `value` é menor ou igual a `bound` em big-endian de 256 bits.
#[inline]
pub fn is_le_be(value: &[u8; 32], bound: &[u8; 32]) -> bool {
    for i in 0..32 {
        if value[i] < bound[i] {
            return true;
        }
        if value[i] > bound[i] {
            return false;
        }
    }
    true
}

/// Verifica uma assinatura ECDSA P-256 sobre `message_hash` (pré-hash de 32 bytes).
///
/// Regras estritas:
/// - `1 <= r < N`
/// - `1 <= s <= floor(N / 2)` (rejeita assinaturas maleáveis high-s)
/// - `qx < P`, `qy < P` e `(qx, qy) != (0, 0)`
/// - `(qx, qy)` deve satisfazer a equação canônica da curva NIST P-256
pub fn verify_p256(
    message_hash: [u8; 32],
    r: [u8; 32],
    s: [u8; 32],
    qx: [u8; 32],
    qy: [u8; 32],
) -> bool {
    // 1. Faixa canônica de r e normalização low-s obrigatória.
    if r == ZERO_32 || !is_lt_be(&r, &P256_N) {
        return false;
    }
    if s == ZERO_32 || !is_le_be(&s, &P256_HALF_N) {
        return false;
    }

    // 2. Coordenadas canônicas no corpo F_p e exclusão do ponto no infinito.
    if !is_lt_be(&qx, &P256_P) || !is_lt_be(&qy, &P256_P) {
        return false;
    }
    if qx == ZERO_32 && qy == ZERO_32 {
        return false;
    }

    // 3. Decodificação SEC1 não comprimida [0x04 || qx || qy] e validação na curva.
    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..33].copy_from_slice(&qx);
    sec1[33..65].copy_from_slice(&qy);

    let encoded = match EncodedPoint::from_bytes(sec1) {
        Ok(point) => point,
        Err(_) => return false,
    };

    let verifying_key = match VerifyingKey::from_encoded_point(&encoded) {
        Ok(vk) => vk,
        Err(_) => return false,
    };

    // 4. Construção da assinatura (r || s) e verificação sobre o digest de 32 bytes.
    let mut sig_bytes = [0u8; 64];
    sig_bytes[0..32].copy_from_slice(&r);
    sig_bytes[32..64].copy_from_slice(&s);

    let signature = match Signature::from_slice(&sig_bytes) {
        Ok(sig) => sig,
        Err(_) => return false,
    };

    verifying_key
        .verify_prehash(&message_hash, &signature)
        .is_ok()
}
