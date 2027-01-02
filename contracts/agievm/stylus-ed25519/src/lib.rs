//! Verificador criptográfico Ed25519 isolado em Arbitrum Stylus para o AGIEVM Stage 2.
//!
//! Implementa integralmente a interface Solidity `IEd25519Verifier` (`ISignatureVerifier`):
//! - `verify(bytes32 messageHash, bytes calldata signature, bytes calldata pubkey, bytes32 signatureScheme) -> (bool, bytes32)`
//! - `verifyEd25519(bytes32 messageHash, bytes calldata signature, bytes calldata pubkey) -> bool`
//! - `verifyMessage(bytes calldata message, bytes calldata signature, bytes calldata pubkey) -> bool`
//! - `supportedScheme() -> bytes32`
//!
//! Usa verificação estrita RFC 8032 (`VerifyingKey::verify_strict`) via `ed25519-dalek`
//! para rejeitar assinaturas maleáveis, pontos de pequena ordem e codificações não canônicas.
//! Compila de forma independente, excluído do workspace raiz e sem dependência de `arkhe-core`.

#![cfg_attr(not(any(test, feature = "export-abi")), no_main)]
#![cfg_attr(not(any(test, feature = "export-abi")), no_std)]

extern crate alloc;

use alloc::{vec, vec::Vec};
use ed25519_dalek::{Signature, VerifyingKey};
use stylus_sdk::abi::Bytes;
use stylus_sdk::alloy_primitives::{fixed_bytes, keccak256, B256};
use stylus_sdk::prelude::*;

/// `keccak256("APPROVED")` — idêntico a `ReasonCodes.APPROVED`.
pub const REASON_APPROVED: B256 =
    fixed_bytes!("e321069d1ac41cdfb1421ffa231cd2dc5e3a334703a998a5f84566b6fbf3f7bd");

/// `keccak256("REJECTED_UNSUPPORTED_SIGNATURE_SCHEME")` — idêntico a `ReasonCodes.sol`.
pub const REASON_UNSUPPORTED_SIGNATURE_SCHEME: B256 =
    fixed_bytes!("390a4fbd34d7e0bb4665b3be956f07304e452b50a7e7799ec6e2809577875e8f");

/// `keccak256("REJECTED_INVALID_SIGNATURE")` — idêntico a `ReasonCodes.sol`.
pub const REASON_INVALID_SIGNATURE: B256 =
    fixed_bytes!("ffa354f788e9e17a83d509a92b93aca07a07d9d1a3aa38f97fa4dc58217b3ff3");

/// `keccak256("ED25519")` — idêntico a `ReasonCodes.SCHEME_ED25519`.
pub const SCHEME_ED25519: B256 =
    fixed_bytes!("ee84c76c1e42c9ba9a1fa8a78ef86e69b10a2533fca7160ac7bbb096eef94959");

/// `keccak256("REJECTED_CLASSICAL_ALGORITHM_DISALLOWED")` — idêntico a `PqcTransitionPolicy.sol`.
pub const REASON_CLASSICAL_ALGORITHM_DISALLOWED: B256 =
    fixed_bytes!("a94509dbaab95b76642c5adcdaa8b041ace21627fabb8adf6d53831aacbde7d8");

/// Timestamp Unix de corte padrão da janela de transição PQC (`2028-01-01T00:00:00Z`).
pub const DEFAULT_PQC_CUTOFF_TIMESTAMP: u64 = 1_830_297_600;

/// Classificação normativa da janela de transição PQC (em paridade com `PqcTransitionPolicy.sol`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PqcTransitionStatus {
    /// Verificador clássico legado/depreciado dentro da janela pré-corte.
    LegacyDeprecated = 1,
    /// Verificador clássico proibido isoladamente pós-corte (exige rota híbrida/PQC).
    DisallowedPostCutoff = 2,
}

/// Núcleo puro de verificação Ed25519 estrita compatível com `ISignatureVerifier.verify`.
pub fn verify_ed25519_core(
    message_hash: B256,
    signature: &[u8],
    pubkey: &[u8],
    signature_scheme: B256,
) -> (bool, B256) {
    if signature_scheme != SCHEME_ED25519 {
        return (false, REASON_UNSUPPORTED_SIGNATURE_SCHEME);
    }

    let Ok(pk_bytes): Result<[u8; 32], _> = pubkey.try_into() else {
        return (false, REASON_INVALID_SIGNATURE);
    };

    let Ok(sig_bytes): Result<[u8; 64], _> = signature.try_into() else {
        return (false, REASON_INVALID_SIGNATURE);
    };

    let Ok(verifying_key) = VerifyingKey::from_bytes(&pk_bytes) else {
        return (false, REASON_INVALID_SIGNATURE);
    };

    let sig = Signature::from_bytes(&sig_bytes);

    if verifying_key
        .verify_strict(message_hash.as_slice(), &sig)
        .is_ok()
    {
        (true, REASON_APPROVED)
    } else {
        (false, REASON_INVALID_SIGNATURE)
    }
}

/// Núcleo puro de verificação Ed25519 sobre `keccak256(message)` compatível com `IEd25519Verifier.verifyMessage`.
pub fn verify_ed25519_message_core(message: &[u8], signature: &[u8], pubkey: &[u8]) -> bool {
    let message_hash = keccak256(message);
    verify_ed25519_core(message_hash, signature, pubkey, SCHEME_ED25519).0
}

/// Retorna a tag de esquema suportada (`SCHEME_ED25519`) compatível com `IEd25519Verifier.supportedScheme`.
pub const fn supported_scheme_core() -> B256 {
    SCHEME_ED25519
}

/// Classifica explicitamente este verificador Ed25519 como legado clássico sujeito ao corte PQC.
pub const fn is_classical_legacy_verifier_core() -> bool {
    true
}

/// Retorna o timestamp Unix de corte PQC padrão (`2028-01-01T00:00:00Z`).
pub const fn pqc_cutoff_timestamp_core() -> u64 {
    DEFAULT_PQC_CUTOFF_TIMESTAMP
}

/// Classifica o estado de transição PQC do verificador Ed25519 no timestamp informado.
pub const fn pqc_transition_status_core(evaluation_timestamp: u64) -> PqcTransitionStatus {
    if evaluation_timestamp >= DEFAULT_PQC_CUTOFF_TIMESTAMP {
        PqcTransitionStatus::DisallowedPostCutoff
    } else {
        PqcTransitionStatus::LegacyDeprecated
    }
}

/// Verificação Ed25519 com política de corte PQC fail-closed (rejeita clássico isolado pós-corte ou sob `pqc_strict`).
pub fn verify_ed25519_with_policy_core(
    message_hash: B256,
    signature: &[u8],
    pubkey: &[u8],
    signature_scheme: B256,
    evaluation_timestamp: u64,
    pqc_strict: bool,
) -> (bool, B256) {
    if signature_scheme != SCHEME_ED25519 {
        return (false, REASON_UNSUPPORTED_SIGNATURE_SCHEME);
    }
    if pqc_strict || evaluation_timestamp >= DEFAULT_PQC_CUTOFF_TIMESTAMP {
        return (false, REASON_CLASSICAL_ALGORITHM_DISALLOWED);
    }
    verify_ed25519_core(message_hash, signature, pubkey, signature_scheme)
}

/// Contrato Arbitrum Stylus que implementa `IEd25519Verifier` (`ISignatureVerifier`) para Ed25519.
#[storage]
#[entrypoint]
pub struct Ed25519Verifier;

#[public]
impl Ed25519Verifier {
    /// Verifica uma assinatura Ed25519 conforme o contrato `ISignatureVerifier.verify`.
    pub fn verify(
        &self,
        message_hash: B256,
        signature: Bytes,
        pubkey: Bytes,
        signature_scheme: B256,
    ) -> (bool, B256) {
        verify_ed25519_core(
            message_hash,
            signature.as_ref(),
            pubkey.as_ref(),
            signature_scheme,
        )
    }

    /// Auxiliar direto que retorna `true` apenas para assinaturas Ed25519 estritas válidas.
    pub fn verify_ed25519(&self, message_hash: B256, signature: Bytes, pubkey: Bytes) -> bool {
        verify_ed25519_core(
            message_hash,
            signature.as_ref(),
            pubkey.as_ref(),
            SCHEME_ED25519,
        )
        .0
    }

    /// Calcula `keccak256(message)` via hostio nativo da VM Stylus e verifica a assinatura Ed25519 estrita.
    pub fn verify_message(&self, message: Bytes, signature: Bytes, pubkey: Bytes) -> bool {
        let message_hash = self.vm().native_keccak256(message.as_ref());
        verify_ed25519_core(
            message_hash,
            signature.as_ref(),
            pubkey.as_ref(),
            SCHEME_ED25519,
        )
        .0
    }

    /// Retorna a tag de esquema suportada (`keccak256("ED25519")`), idêntica a `ReasonCodes.SCHEME_ED25519`.
    pub fn supported_scheme(&self) -> B256 {
        supported_scheme_core()
    }

    /// Indica explicitamente que Ed25519 é um verificador clássico legado sujeito ao corte PQC.
    pub fn is_classical_legacy_verifier(&self) -> bool {
        is_classical_legacy_verifier_core()
    }

    /// Retorna o timestamp Unix de corte PQC (`2028-01-01T00:00:00Z`).
    pub fn pqc_cutoff_timestamp(&self) -> u64 {
        pqc_cutoff_timestamp_core()
    }

    /// Retorna o estado de transição PQC (`1` = legado/depreciado, `2` = proibido pós-corte).
    pub fn pqc_transition_status(&self, evaluation_timestamp: u64) -> u8 {
        pqc_transition_status_core(evaluation_timestamp) as u8
    }

    /// Verifica Ed25519 aplicando corte temporal PQC e modo estrito em modo fail-closed.
    pub fn verify_with_pqc_policy(
        &self,
        message_hash: B256,
        signature: Bytes,
        pubkey: Bytes,
        signature_scheme: B256,
        evaluation_timestamp: u64,
        pqc_strict: bool,
    ) -> (bool, B256) {
        verify_ed25519_with_policy_core(
            message_hash,
            signature.as_ref(),
            pubkey.as_ref(),
            signature_scheme,
            evaluation_timestamp,
            pqc_strict,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    const SCHEME_ECDSA_SECP256K1: B256 =
        fixed_bytes!("96eac0935664d19b611cbe212cd7f5eddedcaa2eba334832172d3b2e06dcf8c5");

    fn test_signing_key(seed_byte: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed_byte; 32])
    }

    #[test]
    fn valid_ed25519_signature_over_gate_digest_approves() {
        let sk = test_signing_key(0x42);
        let pk = sk.verifying_key().to_bytes();
        let digest = B256::from([0xAB; 32]);
        let sig = sk.sign(digest.as_slice()).to_bytes();

        let (valid, reason) = verify_ed25519_core(digest, &sig, &pk, SCHEME_ED25519);
        assert!(valid);
        assert_eq!(reason, REASON_APPROVED);
    }

    #[test]
    fn tampered_digest_rejects_with_invalid_signature() {
        let sk = test_signing_key(0x42);
        let pk = sk.verifying_key().to_bytes();
        let digest = B256::from([0xAB; 32]);
        let sig = sk.sign(digest.as_slice()).to_bytes();

        let tampered = B256::from([0xAC; 32]);
        let (valid, reason) = verify_ed25519_core(tampered, &sig, &pk, SCHEME_ED25519);
        assert!(!valid);
        assert_eq!(reason, REASON_INVALID_SIGNATURE);
    }

    #[test]
    fn wrong_pubkey_rejects_with_invalid_signature() {
        let sk = test_signing_key(0x42);
        let other_pk = test_signing_key(0x99).verifying_key().to_bytes();
        let digest = B256::from([0x11; 32]);
        let sig = sk.sign(digest.as_slice()).to_bytes();

        let (valid, reason) = verify_ed25519_core(digest, &sig, &other_pk, SCHEME_ED25519);
        assert!(!valid);
        assert_eq!(reason, REASON_INVALID_SIGNATURE);
    }

    #[test]
    fn unsupported_scheme_rejects_before_crypto() {
        let (valid, reason) =
            verify_ed25519_core(B256::ZERO, &[0u8; 4], &[0u8; 4], SCHEME_ECDSA_SECP256K1);
        assert!(!valid);
        assert_eq!(reason, REASON_UNSUPPORTED_SIGNATURE_SCHEME);
    }

    #[test]
    fn invalid_lengths_reject_with_invalid_signature() {
        let sk = test_signing_key(0x07);
        let pk = sk.verifying_key().to_bytes();
        let digest = B256::from([0x22; 32]);
        let sig = sk.sign(digest.as_slice()).to_bytes();

        let (valid_short_sig, reason_sig) =
            verify_ed25519_core(digest, &sig[..63], &pk, SCHEME_ED25519);
        assert!(!valid_short_sig);
        assert_eq!(reason_sig, REASON_INVALID_SIGNATURE);

        let (valid_short_pk, reason_pk) =
            verify_ed25519_core(digest, &sig, &pk[..31], SCHEME_ED25519);
        assert!(!valid_short_pk);
        assert_eq!(reason_pk, REASON_INVALID_SIGNATURE);
    }

    #[test]
    fn malleable_high_s_signature_is_rejected_strictly() {
        let sk = test_signing_key(0x55);
        let pk = sk.verifying_key().to_bytes();
        let digest = B256::from([0x33; 32]);
        let mut sig = sk.sign(digest.as_slice()).to_bytes();

        // Torna o escalar S não canônico (>= ordem L do grupo Ed25519).
        sig[63] |= 0xF0;

        let (valid, reason) = verify_ed25519_core(digest, &sig, &pk, SCHEME_ED25519);
        assert!(!valid);
        assert_eq!(reason, REASON_INVALID_SIGNATURE);
    }

    #[test]
    fn verify_message_hashes_with_keccak256_and_verifies_ed25519() {
        let sk = test_signing_key(0x77);
        let pk = sk.verifying_key().to_bytes();
        let message = b"arkhe-agievm-stage2-ed25519-message";
        let digest = keccak256(message);
        let sig = sk.sign(digest.as_slice()).to_bytes();

        assert!(verify_ed25519_message_core(message, &sig, &pk));
        assert!(!verify_ed25519_message_core(b"tampered-message", &sig, &pk));
    }

    #[test]
    fn supported_scheme_matches_reason_codes_scheme_ed25519() {
        assert_eq!(supported_scheme_core(), SCHEME_ED25519);
        assert_eq!(supported_scheme_core(), keccak256(b"ED25519"));
    }

    #[test]
    fn pqc_transition_classifies_ed25519_as_legacy_and_blocks_post_cutoff_fail_closed() {
        assert!(is_classical_legacy_verifier_core());
        assert_eq!(pqc_cutoff_timestamp_core(), DEFAULT_PQC_CUTOFF_TIMESTAMP);
        assert_eq!(
            REASON_CLASSICAL_ALGORITHM_DISALLOWED,
            keccak256(b"REJECTED_CLASSICAL_ALGORITHM_DISALLOWED")
        );
        assert_eq!(
            pqc_transition_status_core(DEFAULT_PQC_CUTOFF_TIMESTAMP - 1),
            PqcTransitionStatus::LegacyDeprecated
        );
        assert_eq!(
            pqc_transition_status_core(DEFAULT_PQC_CUTOFF_TIMESTAMP),
            PqcTransitionStatus::DisallowedPostCutoff
        );

        let sk = test_signing_key(0x88);
        let pk = sk.verifying_key().to_bytes();
        let digest = B256::from([0xCD; 32]);
        let sig = sk.sign(digest.as_slice()).to_bytes();

        // Pré-corte em modo legado: aprova assinatura Ed25519 válida.
        let (ok_pre, reason_pre) = verify_ed25519_with_policy_core(
            digest,
            &sig,
            &pk,
            SCHEME_ED25519,
            DEFAULT_PQC_CUTOFF_TIMESTAMP - 1,
            false,
        );
        assert!(ok_pre);
        assert_eq!(reason_pre, REASON_APPROVED);

        // Pós-corte (2028-01-01): rejeita fail-closed mesmo com assinatura Ed25519 criptograficamente válida.
        let (ok_post, reason_post) = verify_ed25519_with_policy_core(
            digest,
            &sig,
            &pk,
            SCHEME_ED25519,
            DEFAULT_PQC_CUTOFF_TIMESTAMP,
            false,
        );
        assert!(!ok_post);
        assert_eq!(reason_post, REASON_CLASSICAL_ALGORITHM_DISALLOWED);

        // Modo pqc_strict: rejeita fail-closed mesmo antes do corte.
        let (ok_strict, reason_strict) = verify_ed25519_with_policy_core(
            digest,
            &sig,
            &pk,
            SCHEME_ED25519,
            DEFAULT_PQC_CUTOFF_TIMESTAMP - 100,
            true,
        );
        assert!(!ok_strict);
        assert_eq!(reason_strict, REASON_CLASSICAL_ALGORITHM_DISALLOWED);
    }
}
