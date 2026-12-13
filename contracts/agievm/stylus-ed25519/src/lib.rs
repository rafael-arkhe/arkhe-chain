#![cfg_attr(not(any(test, feature = "export-abi")), no_main)]
#![cfg_attr(not(any(test, feature = "export-abi")), no_std)]
extern crate alloc;

use alloc::{vec, vec::Vec};
use ed25519_dalek::{Signature, VerifyingKey};
use stylus_sdk::abi::Bytes;
use stylus_sdk::alloy_primitives::{keccak256, FixedBytes};
use stylus_sdk::prelude::*;

/// Tamanho obrigatório de chave pública Ed25519 (32 bytes).
pub const ED25519_PUBKEY_LEN: usize = 32;
/// Tamanho obrigatório de assinatura Ed25519 (64 bytes).
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Códigos de razão canônicos alinhados a `ReasonCodes.sol`.
pub fn scheme_ed25519() -> FixedBytes<32> {
    keccak256(b"ED25519")
}

pub fn reason_approved() -> FixedBytes<32> {
    keccak256(b"APPROVED")
}

pub fn reason_unsupported_scheme() -> FixedBytes<32> {
    keccak256(b"REJECTED_UNSUPPORTED_SIGNATURE_SCHEME")
}

pub fn reason_invalid_signature() -> FixedBytes<32> {
    keccak256(b"REJECTED_INVALID_SIGNATURE")
}

/// Verifica estritamente uma assinatura Ed25519 sobre `message_hash` (32 bytes).
///
/// Usa `VerifyingKey::verify_strict` para rejeitar assinaturas maleáveis,
/// pontos de pequena ordem, chaves malformadas ou comprimentos inválidos.
pub fn verify_ed25519_raw(message_hash: &[u8; 32], signature: &[u8], pubkey: &[u8]) -> bool {
    if pubkey.len() != ED25519_PUBKEY_LEN || signature.len() != ED25519_SIGNATURE_LEN {
        return false;
    }

    let pubkey_bytes: [u8; ED25519_PUBKEY_LEN] = match pubkey.try_into() {
        Ok(arr) => arr,
        Err(_) => return false,
    };

    let sig_bytes: [u8; ED25519_SIGNATURE_LEN] = match signature.try_into() {
        Ok(arr) => arr,
        Err(_) => return false,
    };

    let verifying_key = match VerifyingKey::from_bytes(&pubkey_bytes) {
        Ok(vk) => vk,
        Err(_) => return false,
    };

    let sig = Signature::from_bytes(&sig_bytes);
    verifying_key.verify_strict(message_hash, &sig).is_ok()
}

/// Implementação pura da interface `ISignatureVerifier.verify`.
pub fn verify_with_scheme(
    message_hash: FixedBytes<32>,
    signature: &[u8],
    pubkey: &[u8],
    signature_scheme: FixedBytes<32>,
) -> (bool, FixedBytes<32>) {
    if signature_scheme != scheme_ed25519() {
        return (false, reason_unsupported_scheme());
    }

    if verify_ed25519_raw(&message_hash.0, signature, pubkey) {
        (true, reason_approved())
    } else {
        (false, reason_invalid_signature())
    }
}

sol_storage! {
    #[entrypoint]
    pub struct Ed25519Verifier {}
}

#[public]
impl Ed25519Verifier {
    /// Verifica uma assinatura Ed25519 (64 bytes) sobre `messageHash` (32 bytes)
    /// com chave pública de 32 bytes.
    pub fn verify_ed25519(
        &self,
        message_hash: FixedBytes<32>,
        signature: Bytes,
        pubkey: Bytes,
    ) -> bool {
        verify_ed25519_raw(&message_hash.0, &signature[..], &pubkey[..])
    }

    /// Compatível com `ISignatureVerifier.verify(bytes32,bytes,bytes,bytes32)`.
    pub fn verify(
        &self,
        message_hash: FixedBytes<32>,
        signature: Bytes,
        pubkey: Bytes,
        signature_scheme: FixedBytes<32>,
    ) -> (bool, FixedBytes<32>) {
        verify_with_scheme(message_hash, &signature[..], &pubkey[..], signature_scheme)
    }

    /// Verifica uma assinatura Ed25519 sobre uma mensagem arbitrária `message`.
    pub fn verify_message(&self, message: Bytes, signature: Bytes, pubkey: Bytes) -> bool {
        let sig_slice: &[u8] = &signature[..];
        let pk_slice: &[u8] = &pubkey[..];
        if pk_slice.len() != ED25519_PUBKEY_LEN || sig_slice.len() != ED25519_SIGNATURE_LEN {
            return false;
        }
        let pubkey_bytes: [u8; ED25519_PUBKEY_LEN] = match pk_slice.try_into() {
            Ok(arr) => arr,
            Err(_) => return false,
        };
        let sig_bytes: [u8; ED25519_SIGNATURE_LEN] = match sig_slice.try_into() {
            Ok(arr) => arr,
            Err(_) => return false,
        };
        let verifying_key = match VerifyingKey::from_bytes(&pubkey_bytes) {
            Ok(vk) => vk,
            Err(_) => return false,
        };
        let sig = Signature::from_bytes(&sig_bytes);
        verifying_key.verify_strict(&message[..], &sig).is_ok()
    }

    /// Retorna os bytes do esquema suportado (`keccak256("ED25519")`).
    pub fn supported_scheme(&self) -> FixedBytes<32> {
        scheme_ed25519()
    }

    /// Retorna versão da interface do verificador em UTF-8.
    pub fn verifier_version(&self) -> Vec<u8> {
        b"arkhe-stylus-ed25519-v0.1.0".to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn verifies_valid_ed25519_signature_on_message_hash() {
        let secret: [u8; 32] = [0x42; 32];
        let signing_key = SigningKey::from_bytes(&secret);
        let pubkey = signing_key.verifying_key().to_bytes();

        let msg_hash = keccak256(b"arkhe-stage2-proposal-001");
        let sig = signing_key.sign(&msg_hash.0).to_bytes();

        assert!(verify_ed25519_raw(&msg_hash.0, &sig, &pubkey));

        let (valid, reason) = verify_with_scheme(msg_hash, &sig, &pubkey, scheme_ed25519());
        assert!(valid);
        assert_eq!(reason, reason_approved());
    }

    #[test]
    fn rejects_forged_signature_and_wrong_key() {
        let signing_key = SigningKey::from_bytes(&[0x11; 32]);
        let other_key = SigningKey::from_bytes(&[0x22; 32]);
        let msg_hash = keccak256(b"arkhe-stage2-proposal-002");
        let mut sig = signing_key.sign(&msg_hash.0).to_bytes();

        // Wrong public key must be rejected.
        let other_pk = other_key.verifying_key().to_bytes();
        assert!(!verify_ed25519_raw(&msg_hash.0, &sig, &other_pk));
        let (valid, reason) = verify_with_scheme(msg_hash, &sig, &other_pk, scheme_ed25519());
        assert!(!valid);
        assert_eq!(reason, reason_invalid_signature());

        // Single-bit tamper in signature must be rejected.
        sig[0] ^= 0x01;
        let pk = signing_key.verifying_key().to_bytes();
        assert!(!verify_ed25519_raw(&msg_hash.0, &sig, &pk));
    }

    #[test]
    fn rejects_malformed_lengths_and_invalid_curve_points() {
        let msg_hash = keccak256(b"arkhe-stage2-malformed");
        assert!(!verify_ed25519_raw(&msg_hash.0, &[0u8; 63], &[0u8; 32]));
        assert!(!verify_ed25519_raw(&msg_hash.0, &[0u8; 65], &[0u8; 32]));
        assert!(!verify_ed25519_raw(&msg_hash.0, &[0u8; 64], &[0u8; 31]));
        assert!(!verify_ed25519_raw(&msg_hash.0, &[0u8; 64], &[0u8; 33]));

        // Small-order identity point (all zeros except low bit) must fail strict verification.
        let mut small_order_pk = [0u8; 32];
        small_order_pk[0] = 1;
        assert!(!verify_ed25519_raw(
            &msg_hash.0,
            &[0u8; 64],
            &small_order_pk
        ));
    }

    #[test]
    fn rejects_unsupported_signature_scheme() {
        let signing_key = SigningKey::from_bytes(&[0x33; 32]);
        let pk = signing_key.verifying_key().to_bytes();
        let msg_hash = keccak256(b"arkhe-stage2-scheme");
        let sig = signing_key.sign(&msg_hash.0).to_bytes();

        let ecdsa_scheme = keccak256(b"ECDSA_SECP256K1");
        let (valid, reason) = verify_with_scheme(msg_hash, &sig, &pk, ecdsa_scheme);
        assert!(!valid);
        assert_eq!(reason, reason_unsupported_scheme());
    }

    #[test]
    fn verifies_rfc8032_test_vector_3_style_32byte_message() {
        // Deterministically verify a 32-byte message matching RFC 8032 signing semantics.
        let seed = hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .expect("valid hex");
        let seed_arr: [u8; 32] = seed.try_into().expect("32 bytes");
        let signing_key = SigningKey::from_bytes(&seed_arr);
        let expected_pk =
            hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                .expect("valid hex");
        assert_eq!(
            signing_key.verifying_key().as_bytes(),
            expected_pk.as_slice()
        );

        let msg: [u8; 32] = [0xAB; 32];
        let sig = signing_key.sign(&msg).to_bytes();
        assert!(verify_ed25519_raw(&msg, &sig, &expected_pk));
    }
}
