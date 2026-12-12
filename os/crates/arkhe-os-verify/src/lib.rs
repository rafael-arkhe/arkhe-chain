pub mod attestation;
pub mod gates;
pub mod trust;
pub mod verify;

#[cfg(test)]
mod tests {
    use super::verify::*;
    use arkhe_os_core::types::GateResult;

    #[test]
    fn test_4_gates_fail_closed_without_evidence() {
        assert!(matches!(verify_4_gates(b"12345678"), GateResult::Fail(_)));
        assert!(matches!(verify_4_gates(b"123"), GateResult::Fail(_)));
        assert!(matches!(verify_4_gates(b""), GateResult::Fail(_)));
    }

    #[test]
    fn test_4_gates_pass_with_signature_and_inclusion() {
        use ed25519_dalek::{Signer, SigningKey};

        let artifact = b"12345678";
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let signature = signing.sign(artifact);
        let expected = *blake3::hash(artifact).as_bytes();
        let digest = blake3::hash(artifact);
        let mut hasher = blake3::Hasher::new();
        hasher.update(&[0x00]);
        hasher.update(digest.as_bytes());
        let root = *hasher.finalize().as_bytes();
        let key = signing.verifying_key().to_bytes();

        let result = super::verify::verify_with_evidence(super::verify::VerificationEvidence {
            artifact,
            expected_blake3: &expected,
            verifying_key: &key,
            signature: &signature.to_bytes(),
            leaf_index: 0,
            siblings: &[],
            root: &root,
        });
        assert_eq!(result, GateResult::Pass);
        assert_eq!(result.code(), "GATE_PASS");
    }

    #[test]
    fn test_gate_structured_codes_and_localization() {
        use arkhe_l10n::Locale;
        let mismatch = super::gates::gate_hash(b"payload", &[0u8; 32]);
        assert_eq!(mismatch.code(), "GATE_HASH_MISMATCH");
        assert!(mismatch
            .localized_message(Locale::PtBr)
            .contains("não confere"));
        assert!(mismatch
            .localized_message(Locale::EnUs)
            .contains("does not match"));

        let empty = super::gates::gate_sanitization(b"");
        assert_eq!(empty.code(), "GATE_EMPTY_INPUT");
        assert_eq!(empty.localized_message(Locale::PtBr), "Entrada vazia.");
        assert_eq!(empty.localized_message(Locale::EnUs), "Empty input.");
    }
}
