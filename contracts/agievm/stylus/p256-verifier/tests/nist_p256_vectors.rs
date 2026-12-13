//! Testes de integração para o verificador P-256 Arbitrum Stylus:
//! - Vetores oficiais NIST P-256 (CAVP / RFC 6979)
//! - Rejeição estrita de assinaturas maleáveis high-s
//! - Rejeição de pontos inválidos, fora da curva, >= P ou no infinito
//! - Compatibilidade exata de seletor e calldata ABI com `ActionGate.sol`

use agievm_p256_stylus_verifier::{
    dispatch_evm_calldata, encode_verify_calldata, verify_p256, P256_N, P256_P,
    VERIFY_CALLDATA_LEN, VERIFY_SELECTOR,
};
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256};

fn decode32(hex_str: &str) -> [u8; 32] {
    let bytes = hex::decode(hex_str).expect("hex válido de 32 bytes");
    bytes.try_into().expect("comprimento exato de 32 bytes")
}

/// Subtrai `b` de `a` em big-endian de 256 bits (assume `a >= b`).
fn sub_be(a: [u8; 32], b: [u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow: u16 = 0;
    for i in (0..32).rev() {
        let ai = u16::from(a[i]);
        let bi = u16::from(b[i]) + borrow;
        if ai >= bi {
            out[i] = (ai - bi) as u8;
            borrow = 0;
        } else {
            out[i] = (ai + 256 - bi) as u8;
            borrow = 1;
        }
    }
    out
}

/// Vetor oficial RFC 6979 §A.2.5 (ECDSA, 256 bits, NIST P-256, SHA-256, mensagem = "sample").
/// Chave privada x = C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
#[test]
fn test_nist_p256_rfc6979_sample_vector_passes() {
    let msg_hash: [u8; 32] = Sha256::digest(b"sample").into();
    let qx = decode32("60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6");
    let qy = decode32("7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299");
    let r = decode32("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716");
    // No vetor RFC 6979 "sample", s original está na metade superior (> N/2):
    let s_high = decode32("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8");
    // Normalizando para low-s (N - s):
    let s_low = sub_be(P256_N, s_high);

    // 1. Assinatura high-s original deve ser REJEITADA (proteção contra maleabilidade).
    assert!(
        !verify_p256(msg_hash, r, s_high, qx, qy),
        "assinatura high-s maleável deve ser rejeitada"
    );

    // 2. Assinatura low-s normalizada deve ser APROVADA.
    assert!(
        verify_p256(msg_hash, r, s_low, qx, qy),
        "vetor NIST P-256 RFC 6979 normalizado (low-s) deve passar"
    );
}

/// Vetor oficial RFC 6979 §A.2.5 (mensagem = "test", SHA-256), cujo s já está na metade inferior.
#[test]
fn test_nist_p256_rfc6979_test_vector_low_s_passes() {
    let msg_hash: [u8; 32] = Sha256::digest(b"test").into();
    let qx = decode32("60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6");
    let qy = decode32("7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299");
    let r = decode32("F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367");
    let s = decode32("019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083");

    assert!(verify_p256(msg_hash, r, s, qx, qy));

    // Versão maleável (N - s) deve ser rejeitada.
    let s_malleable = sub_be(P256_N, s);
    assert!(!verify_p256(msg_hash, r, s_malleable, qx, qy));
}

#[test]
fn test_rejects_invalid_and_non_canonical_curve_points() {
    let msg_hash: [u8; 32] = Sha256::digest(b"test").into();
    let qx = decode32("60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6");
    let qy = decode32("7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299");
    let r = decode32("F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367");
    let s = decode32("019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083");

    // 1. Ponto no infinito (0, 0)
    assert!(!verify_p256(msg_hash, r, s, [0u8; 32], [0u8; 32]));

    // 2. Ponto fora da curva (alterando 1 bit em qy)
    let mut off_curve_qy = qy;
    off_curve_qy[31] ^= 0x01;
    assert!(!verify_p256(msg_hash, r, s, qx, off_curve_qy));

    // 3. Coordenada não canônica (qx == P)
    assert!(!verify_p256(msg_hash, r, s, P256_P, qy));

    // 4. Coordenada não canônica (qy == P)
    assert!(!verify_p256(msg_hash, r, s, qx, P256_P));

    // 5. Escalares r == 0, s == 0 ou r >= N
    assert!(!verify_p256(msg_hash, [0u8; 32], s, qx, qy));
    assert!(!verify_p256(msg_hash, r, [0u8; 32], qx, qy));
    assert!(!verify_p256(msg_hash, P256_N, s, qx, qy));

    // 6. Mensagem alterada (1 bit)
    let mut tampered_hash = msg_hash;
    tampered_hash[0] ^= 0x80;
    assert!(!verify_p256(tampered_hash, r, s, qx, qy));
}

#[test]
fn test_evm_abi_selector_and_calldata_dispatch_match_action_gate() {
    // Seletor exato de IP256StylusVerifier.verify(bytes32,bytes32,bytes32,bytes32,bytes32)
    assert_eq!(VERIFY_SELECTOR, [0x7c, 0xd6, 0x33, 0xd8]);

    let sk_bytes = decode32("1111111111111111111111111111111111111111111111111111111111111111");
    let signing_key = SigningKey::from_bytes(&sk_bytes.into()).expect("chave privada válida");
    let verifying_key = signing_key.verifying_key();
    let encoded_point = verifying_key.to_encoded_point(false);
    let point_bytes = encoded_point.as_bytes();
    let qx: [u8; 32] = point_bytes[1..33].try_into().unwrap();
    let qy: [u8; 32] = point_bytes[33..65].try_into().unwrap();

    let message_hash: [u8; 32] = Sha256::digest(b"agievm-stage3-action-gate-digest").into();
    let sig: Signature = signing_key
        .sign_prehash(&message_hash)
        .expect("assinatura prehash");
    let low_s_sig = sig.normalize_s().unwrap_or(sig);
    let sig_bytes = low_s_sig.to_bytes();
    let r: [u8; 32] = sig_bytes[0..32].try_into().unwrap();
    let s: [u8; 32] = sig_bytes[32..64].try_into().unwrap();

    let calldata = encode_verify_calldata(message_hash, r, s, qx, qy);
    assert_eq!(calldata.len(), VERIFY_CALLDATA_LEN);
    assert_eq!(&calldata[0..4], &VERIFY_SELECTOR);

    let ret = dispatch_evm_calldata(&calldata).expect("calldata ABI válido");
    let mut expected_true = [0u8; 32];
    expected_true[31] = 1;
    assert_eq!(ret, expected_true);

    // Assinatura maleável high-s via calldata ABI retorna palavra 0 (false).
    let s_high = sub_be(P256_N, s);
    let bad_calldata = encode_verify_calldata(message_hash, r, s_high, qx, qy);
    let bad_ret = dispatch_evm_calldata(&bad_calldata).expect("calldata ABI válido");
    assert_eq!(bad_ret, [0u8; 32]);

    // Seletor inválido retorna None.
    let mut wrong_selector = calldata;
    wrong_selector[0] ^= 0xFF;
    assert!(dispatch_evm_calldata(&wrong_selector).is_none());
}
