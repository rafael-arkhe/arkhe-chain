//! Validador compartilhado `no_std` de assinaturas compactas `secp256k1` (`r || s`)
//! com imposição estrita da invariante canônica low-`s` para contratos CosmWasm da Arkhe.
//!
//! O runtime CosmWasm (`deps.api.secp256k1_verify`) não rejeita assinaturas maleáveis
//! `(r, N - s)` por padrão. Todo contrato CosmWasm que invoque `secp256k1_verify` DEVE
//! chamar [`validate_compact_low_s_signature`] (ou [`is_low_s`]) estritamente antes da
//! verificação criptográfica.

#![no_std]

use core::fmt;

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

/// Erros determinísticos retornados na validação prévia de assinaturas compactas `secp256k1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompactSignatureError {
    /// Assinatura compacta não possui exatamente 64 bytes (`r || s`).
    InvalidLength { actual: usize },
    /// Componente `r` fora do intervalo canônico `[1, SECP256K1_N - 1]`.
    InvalidR,
    /// Componente `s` igual a zero.
    ZeroS,
    /// Componente `s` excede `SECP256K1_HALF_N` (assinatura maleável high-`s`).
    HighS,
}

impl fmt::Display for CompactSignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { actual } => write!(
                f,
                "assinatura compacta deve ter exatamente 64 bytes; obtidos {actual} bytes"
            ),
            Self::InvalidR => write!(f, "componente r fora do intervalo [1, n - 1]"),
            Self::ZeroS => write!(f, "componente s igual a zero"),
            Self::HighS => write!(
                f,
                "REJECTED_HIGH_S_SIGNATURE: componente s excede SECP256K1_HALF_N"
            ),
        }
    }
}

/// Verifica explicitamente se o componente `s` de uma assinatura compacta secp256k1 (`r || s`)
/// satisfaz a invariante canônica low-`s` (`1 <= s <= SECP256K1_HALF_N`).
///
/// DEVE ser executada estritamente antes de `deps.api.secp256k1_verify`, pois o runtime
/// CosmWasm não rejeita assinaturas high-`s` maleáveis por conta própria.
#[inline]
pub fn is_low_s(sig: &[u8]) -> bool {
    if sig.len() != 64 {
        return false;
    }
    let s = &sig[32..];
    let zero = [0u8; 32];
    s != zero && s <= SECP256K1_HALF_N.as_slice()
}

/// Valida os limites canônicos de uma assinatura compacta secp256k1 (`r || s`)
/// estritamente antes de qualquer chamada a `secp256k1_verify`:
///
/// - `sig.len() == 64`
/// - `1 <= r < SECP256K1_N`
/// - `1 <= s <= SECP256K1_HALF_N`
///
/// Retorna [`CompactSignatureError::HighS`] quando `s > SECP256K1_HALF_N`.
#[inline]
pub fn validate_compact_low_s_signature(sig: &[u8]) -> Result<(), CompactSignatureError> {
    if sig.len() != 64 {
        return Err(CompactSignatureError::InvalidLength { actual: sig.len() });
    }

    let r = &sig[..32];
    let s = &sig[32..];
    let zero = [0u8; 32];

    if r == zero || r >= SECP256K1_N.as_slice() {
        return Err(CompactSignatureError::InvalidR);
    }

    if s == zero {
        return Err(CompactSignatureError::ZeroS);
    }

    if !is_low_s(sig) {
        return Err(CompactSignatureError::HighS);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_sig(r: [u8; 32], s: [u8; 32]) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&r);
        out[32..].copy_from_slice(&s);
        out
    }

    fn one_be() -> [u8; 32] {
        let mut out = [0u8; 32];
        out[31] = 1;
        out
    }

    fn add_one_be(mut val: [u8; 32]) -> [u8; 32] {
        for byte in val.iter_mut().rev() {
            let (next, overflow) = byte.overflowing_add(1);
            *byte = next;
            if !overflow {
                break;
            }
        }
        val
    }

    fn sub_one_be(mut val: [u8; 32]) -> [u8; 32] {
        for byte in val.iter_mut().rev() {
            let (next, underflow) = byte.overflowing_sub(1);
            *byte = next;
            if !underflow {
                break;
            }
        }
        val
    }

    #[test]
    fn half_n_invariant_matches_secp256k1_order() {
        // 2 * SECP256K1_HALF_N + 1 == SECP256K1_N (pois N é ímpar)
        let mut doubled = [0u8; 32];
        let mut carry = 1u16;
        for i in (0..32).rev() {
            let sum = u16::from(SECP256K1_HALF_N[i]) * 2 + carry;
            doubled[i] = (sum & 0xff) as u8;
            carry = sum >> 8;
        }
        assert_eq!(carry, 0);
        assert_eq!(doubled, SECP256K1_N);
    }

    #[test]
    fn accepts_valid_low_s_boundaries() {
        let min_sig = make_sig(one_be(), one_be());
        assert!(is_low_s(&min_sig));
        assert_eq!(validate_compact_low_s_signature(&min_sig), Ok(()));

        let max_sig = make_sig(sub_one_be(SECP256K1_N), SECP256K1_HALF_N);
        assert!(is_low_s(&max_sig));
        assert_eq!(validate_compact_low_s_signature(&max_sig), Ok(()));
    }

    #[test]
    fn rejects_high_s_signatures() {
        let half_n_plus_one = add_one_be(SECP256K1_HALF_N);
        let sig_min_high = make_sig(one_be(), half_n_plus_one);
        assert!(!is_low_s(&sig_min_high));
        assert_eq!(
            validate_compact_low_s_signature(&sig_min_high),
            Err(CompactSignatureError::HighS)
        );

        let sig_n_minus_one = make_sig(one_be(), sub_one_be(SECP256K1_N));
        assert!(!is_low_s(&sig_n_minus_one));
        assert_eq!(
            validate_compact_low_s_signature(&sig_n_minus_one),
            Err(CompactSignatureError::HighS)
        );

        let sig_n = make_sig(one_be(), SECP256K1_N);
        assert!(!is_low_s(&sig_n));
        assert_eq!(
            validate_compact_low_s_signature(&sig_n),
            Err(CompactSignatureError::HighS)
        );
    }

    #[test]
    fn rejects_zero_r_overflow_r_zero_s_and_wrong_lengths() {
        let zero_r = make_sig([0u8; 32], one_be());
        assert_eq!(
            validate_compact_low_s_signature(&zero_r),
            Err(CompactSignatureError::InvalidR)
        );

        let r_eq_n = make_sig(SECP256K1_N, one_be());
        assert_eq!(
            validate_compact_low_s_signature(&r_eq_n),
            Err(CompactSignatureError::InvalidR)
        );

        let r_gt_n = make_sig([0xffu8; 32], one_be());
        assert_eq!(
            validate_compact_low_s_signature(&r_gt_n),
            Err(CompactSignatureError::InvalidR)
        );

        let zero_s = make_sig(one_be(), [0u8; 32]);
        assert!(!is_low_s(&zero_s));
        assert_eq!(
            validate_compact_low_s_signature(&zero_s),
            Err(CompactSignatureError::ZeroS)
        );

        assert!(!is_low_s(&[]));
        assert_eq!(
            validate_compact_low_s_signature(&[]),
            Err(CompactSignatureError::InvalidLength { actual: 0 })
        );
        assert!(!is_low_s(&[1u8; 63]));
        assert_eq!(
            validate_compact_low_s_signature(&[1u8; 63]),
            Err(CompactSignatureError::InvalidLength { actual: 63 })
        );
        assert!(!is_low_s(&[1u8; 65]));
        assert_eq!(
            validate_compact_low_s_signature(&[1u8; 65]),
            Err(CompactSignatureError::InvalidLength { actual: 65 })
        );
    }
}
