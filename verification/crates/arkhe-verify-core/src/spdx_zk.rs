//! Real RISC Zero zkVM receipt verifier for `arkhe/spdx23-obligations/v2-zk`.
//!
//! Inside the reproducible RISC Zero guest ELF (`verification/spdx-zk-guest`):
//! 1. Enforces strict input size caps (512 KiB SBOM, 16 MiB artifact).
//! 2. Verifies the governance Ed25519 signature over `SignedLicensePolicyRegistry`.
//! 3. Verifies the SBOM issuer Ed25519 signature over the SBOM digest.
//! 4. Parses the bounded SPDX-2.3 JSON, verifies the root package SHA-256
//!    checksum matches the artifact bytes, and evaluates all package/file
//!    license expressions against the governance-signed obligation table.
//! 5. Emits a compact cryptographic STARK `ZkSpdxReceipt` committing to
//!    `sbom_digest`, `artifact_digest`, and `policy_registry_digest` without
//!    disclosing raw SBOM JSON or artifact bytes to the verifier.
//!
//! Proving is compute-intensive and lives exclusively in the separate
//! `arkhe-spdx-prover` crate so it runs asynchronously outside the synchronous
//! `arkhe-kernel` admission path. Verification is fast, hardware-independent,
//! and works on both native and `wasm32-unknown-unknown` targets.

use arkhe_core::formal_proof::{LicensePolicy, ZkLicenseConfig, ZkSpdxPublicInputs, ZkSpdxReceipt};
pub use arkhe_spdx_eval::{
    sign_policy_registry, sign_sbom_digest, verify_policy_registry, verify_sbom_issuer_signature,
    CHECKER_ZK,
};
use subtle::ConstantTimeEq;

/// Maximum serialized RISC Zero STARK seal size accepted by the verifier (4 MiB).
pub const MAX_SEAL_BYTES: usize = 4 * 1024 * 1024;
/// Maximum public journal size accepted by the verifier (16 KiB).
pub const MAX_JOURNAL_BYTES: usize = 16 * 1024;

/// Deterministic guest image ID pinned for the compiled RISC Zero guest ELF
/// (`arkhe/spdx23-obligations/v2-zk`) and verified against the ELF in
/// `arkhe-spdx-prover` tests.
pub fn guest_image_id() -> [u8; 32] {
    arkhe_core::formal_proof::PINNED_SPDX_ZK_IMAGE_ID
}

/// Verify a cryptographic RISC Zero `ZkSpdxReceipt` against the operator's
/// pinned `LicensePolicy` and `ZkLicenseConfig` without accessing raw SBOM or
/// artifact bytes.
///
/// Compiled with `risc0-zkvm`'s `disable-dev-mode` feature so simulated or
/// dev-mode fake receipts are unconditionally rejected in all builds.
pub fn verify_spdx_zk_receipt(
    receipt: &ZkSpdxReceipt,
    policy: &LicensePolicy,
) -> Result<(), &'static str> {
    if policy.version != 1 || !policy.require_zk {
        return Err("policy does not require ZK verification");
    }
    let zk_cfg: &ZkLicenseConfig = policy
        .zk_config
        .as_ref()
        .ok_or("missing pinned ZkLicenseConfig in policy")?;

    let expected_image_id = guest_image_id();
    let zero_key = [0u8; 32];
    if bool::from(zk_cfg.pinned_image_id.ct_eq(&zero_key))
        || !bool::from(zk_cfg.pinned_image_id.ct_eq(&expected_image_id))
        || !bool::from(receipt.guest_image_id.ct_eq(&zk_cfg.pinned_image_id))
        || !bool::from(
            receipt
                .public_inputs
                .guest_image_id
                .ct_eq(&zk_cfg.pinned_image_id),
        )
    {
        return Err("unpinned or mismatched zkVM guest image ID");
    }
    if bool::from(zk_cfg.sbom_issuer_public_key.ct_eq(&zero_key))
        || bool::from(zk_cfg.governance_public_key.ct_eq(&zero_key))
        || bool::from(zk_cfg.policy_registry_digest.0.ct_eq(&zero_key))
    {
        return Err("incomplete ZK trust pins in policy");
    }

    if receipt.seal_bytes.is_empty()
        || receipt.seal_bytes.len() > MAX_SEAL_BYTES
        || receipt.journal_bytes.is_empty()
        || receipt.journal_bytes.len() > MAX_JOURNAL_BYTES
    {
        return Err("ZK receipt seal or journal outside strict bounds");
    }

    let inner: risc0_zkvm::InnerReceipt = postcard::from_bytes(&receipt.seal_bytes)
        .map_err(|_| "malformed RISC Zero receipt seal")?;
    if matches!(inner, risc0_zkvm::InnerReceipt::Fake(_)) {
        return Err("fake zkVM receipts are unconditionally rejected");
    }
    let risc0_receipt = risc0_zkvm::Receipt::new(inner, receipt.journal_bytes.clone());
    let image_id_digest = risc0_zkvm::Digest::from_bytes(zk_cfg.pinned_image_id);
    risc0_receipt
        .verify(image_id_digest)
        .map_err(|_| "RISC Zero zkVM receipt verification failed")?;

    let decoded_public: ZkSpdxPublicInputs = postcard::from_bytes(&receipt.journal_bytes)
        .map_err(|_| "malformed zkVM public journal bytes")?;
    if decoded_public != receipt.public_inputs {
        return Err("ZK receipt public inputs diverge from verified journal");
    }

    let pub_in = &receipt.public_inputs;
    let expected_policy_digest = policy.digest();
    if pub_in.checker != CHECKER_ZK
        || !pub_in.compatible
        || !bool::from(pub_in.policy_digest.0.ct_eq(&expected_policy_digest.0))
        || !bool::from(
            pub_in
                .policy_registry_digest
                .0
                .ct_eq(&zk_cfg.policy_registry_digest.0),
        )
        || !bool::from(
            pub_in
                .governance_public_key
                .ct_eq(&zk_cfg.governance_public_key),
        )
        || !bool::from(
            pub_in
                .sbom_issuer_public_key
                .ct_eq(&zk_cfg.sbom_issuer_public_key),
        )
        || bool::from(pub_in.sbom_digest.0.ct_eq(&zero_key))
        || bool::from(pub_in.artifact_digest.0.ct_eq(&zero_key))
    {
        return Err("ZK public inputs mismatch");
    }

    if !bool::from(receipt.journal_digest.0.ct_eq(&pub_in.digest().0)) {
        return Err("ZK journal digest mismatch");
    }
    Ok(())
}
