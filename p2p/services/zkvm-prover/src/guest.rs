use std::sync::OnceLock;

use risc0_zkvm::sha::{Digest, Digestible};
use risc0_zkvm::{
    Groth16Receipt, Groth16ReceiptVerifierParameters, InnerReceipt, MaybePruned, Receipt,
    ReceiptClaim,
};
use sha2::{Digest as Sha2Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::types::{ProofArtifact, ProverError, GROTH16_SEAL_BYTES};

/// Reproducibly-compiled RISC Zero guest ELF binary for `arkhe-zkvm-guest`.
pub const ARKHE_ZKVM_GUEST_ELF: &[u8] =
    include_bytes!("../../../crates/common/arkhe-zkvm-guest/elf/arkhe-zkvm-guest.elf");

/// Committed pinned `image_id` hex digest for `ARKHE_ZKVM_GUEST_ELF`.
pub const PINNED_ARKHE_ZKVM_IMAGE_ID_HEX: &str =
    include_str!("../../../crates/common/arkhe-zkvm-guest/elf/image_id.hex");

/// Combined RISC Zero v3 `ProgramBinary` (user ELF + `V1COMPAT_ELF` kernel).
pub fn guest_program_binary() -> &'static [u8] {
    static PROGRAM_BINARY: OnceLock<Vec<u8>> = OnceLock::new();
    PROGRAM_BINARY.get_or_init(|| {
        risc0_binfmt::ProgramBinary::new(ARKHE_ZKVM_GUEST_ELF, risc0_zkos_v1compat::V1COMPAT_ELF)
            .encode()
    })
}

/// Deterministic RISC Zero `image_id` derived from the committed `ARKHE_ZKVM_GUEST_ELF`.
pub fn guest_image_id() -> [u8; 32] {
    static IMAGE_ID: OnceLock<[u8; 32]> = OnceLock::new();
    *IMAGE_ID.get_or_init(|| {
        let digest = risc0_binfmt::compute_image_id(guest_program_binary())
            .expect("compiled arkhe-zkvm-guest ELF must have a valid RISC Zero image_id");
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(digest.as_bytes());
        bytes
    })
}

/// Parses the committed `image_id.hex` pin into a 32-byte array.
pub fn pinned_guest_image_id() -> [u8; 32] {
    let trimmed = PINNED_ARKHE_ZKVM_IMAGE_ID_HEX.trim();
    let decoded = hex::decode(trimmed).expect("image_id.hex must contain valid 64-char hex");
    let mut out = [0u8; 32];
    assert_eq!(
        decoded.len(),
        32,
        "image_id.hex must decode to exactly 32 bytes"
    );
    out.copy_from_slice(&decoded);
    out
}

/// Canonical 4-byte RISC Zero `3.1.0` Groth16 verifier parameters selector.
pub fn groth16_selector() -> [u8; 4] {
    let digest = Groth16ReceiptVerifierParameters::default().digest();
    let mut selector = [0u8; 4];
    selector.copy_from_slice(&digest.as_bytes()[..4]);
    selector
}

/// Computes `ReceiptClaim::ok(image_id, public_values).digest()`.
pub fn compute_claim_digest(image_id: [u8; 32], public_values: &[u8]) -> [u8; 32] {
    let claim = ReceiptClaim::ok(Digest::from_bytes(image_id), public_values.to_vec());
    let digest = claim.digest();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_bytes());
    out
}

/// Computes `sha256(public_values)`.
pub fn compute_journal_digest(public_values: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(public_values);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Verifies a canonical 260-byte RISC Zero BN254 Groth16 `ProofArtifact` using `risc0-zkvm`
/// compiled with `disable-dev-mode` (fake/dev-mode receipts unconditionally fail).
pub fn verify_groth16_artifact(artifact: &ProofArtifact) -> Result<(), ProverError> {
    let expected_image_id = guest_image_id();
    if !bool::from(artifact.program_vkey.ct_eq(&expected_image_id)) {
        return Err(ProverError::VerificationFailed(
            "program_vkey diverge do image_id fixado do guest".into(),
        ));
    }

    if artifact.proof_bytes.len() != GROTH16_SEAL_BYTES {
        return Err(ProverError::VerificationFailed(format!(
            "tamanho inválido de selo Groth16: esperado {}, obtido {}",
            GROTH16_SEAL_BYTES,
            artifact.proof_bytes.len()
        )));
    }

    let expected_selector = groth16_selector();
    if artifact.proof_bytes[..4] != expected_selector || artifact.seal_selector != expected_selector
    {
        return Err(ProverError::VerificationFailed(
            "seletor de 4 bytes do selo Groth16 incompatível com RISC Zero 3.1.0".into(),
        ));
    }

    let expected_journal_digest = compute_journal_digest(&artifact.public_values);
    if !bool::from(artifact.journal_digest.ct_eq(&expected_journal_digest)) {
        return Err(ProverError::VerificationFailed(
            "journal_digest diverge de sha256(public_values)".into(),
        ));
    }

    let expected_claim_digest =
        compute_claim_digest(artifact.program_vkey, &artifact.public_values);
    if !bool::from(artifact.claim_digest.ct_eq(&expected_claim_digest)) {
        return Err(ProverError::VerificationFailed(
            "claim_digest diverge de ReceiptClaim::ok(image_id, journal)".into(),
        ));
    }

    let params_digest = Groth16ReceiptVerifierParameters::default().digest();
    let claim = ReceiptClaim::ok(
        Digest::from_bytes(artifact.program_vkey),
        artifact.public_values.clone(),
    );
    let groth16_receipt = Groth16Receipt::new(
        artifact.proof_bytes[4..].to_vec(),
        MaybePruned::Value(claim),
        params_digest,
    );
    let receipt = Receipt::new(
        InnerReceipt::Groth16(groth16_receipt),
        artifact.public_values.clone(),
    );
    receipt
        .verify(Digest::from_bytes(artifact.program_vkey))
        .map_err(|e| ProverError::VerificationFailed(e.to_string()))
}

#[cfg(test)]
pub mod tests {
    use super::*;

    #[test]
    pub fn pinned_guest_image_id_matches_committed_elf() {
        let derived = guest_image_id();
        let pinned = pinned_guest_image_id();
        assert_eq!(
            hex::encode(derived),
            hex::encode(pinned),
            "derived RISC Zero image_id must match committed p2p/crates/common/arkhe-zkvm-guest/elf/image_id.hex"
        );
    }

    #[test]
    fn disable_dev_mode_rejects_fake_receipt_and_zero_groth16_seal() {
        let image_id = guest_image_id();
        let public_values = vec![0xAAu8; 192];
        let claim = ReceiptClaim::ok(Digest::from_bytes(image_id), public_values.clone());

        // Fake dev-mode receipt MUST fail because `disable-dev-mode` is enabled.
        let fake = Receipt::new(
            InnerReceipt::Fake(risc0_zkvm::FakeReceipt::new(claim)),
            public_values.clone(),
        );
        assert!(
            fake.verify(Digest::from_bytes(image_id)).is_err(),
            "fake dev-mode receipt must always fail under disable-dev-mode"
        );

        // Zeroed 260-byte Groth16 seal with valid selector MUST fail verification.
        let selector = groth16_selector();
        let mut proof_bytes = Vec::with_capacity(GROTH16_SEAL_BYTES);
        proof_bytes.extend_from_slice(&selector);
        proof_bytes.extend_from_slice(&[0u8; 256]);
        let forged = ProofArtifact {
            program_vkey: image_id,
            journal_digest: compute_journal_digest(&public_values),
            claim_digest: compute_claim_digest(image_id, &public_values),
            public_values,
            proof_bytes,
            seal_selector: selector,
        };
        assert!(verify_groth16_artifact(&forged).is_err());
    }
}
