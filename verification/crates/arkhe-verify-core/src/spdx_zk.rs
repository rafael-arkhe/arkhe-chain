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

pub use arkhe_core::formal_proof::{LicenseInput, SignedLicensePolicyRegistry};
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

/// Deterministic guest image ID derived from the compiled RISC Zero guest ELF
/// and pinned by operators in `ZkLicenseConfig`.
pub fn guest_image_id() -> [u8; 32] {
    arkhe_core::formal_proof::PINNED_SPDX_ZK_IMAGE_ID
}

/// Private witness supplied exclusively to the zkVM guest prover.
/// Never transmitted to `ContainmentGate` or included in `LicenseProof`.
#[derive(Debug, Clone)]
pub struct SpdxZkGuestWitness {
    pub input: LicenseInput,
    pub sbom_issuer_signature_hex: String,
    pub policy_registry: SignedLicensePolicyRegistry,
    /// Optional 32-byte blinding salt retained for caller compatibility.
    pub blinding_salt: [u8; 32],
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

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use std::collections::{BTreeMap, BTreeSet};

    #[test]
    fn guest_image_id_matches_pinned_constant() {
        assert_eq!(
            guest_image_id(),
            arkhe_core::formal_proof::PINNED_SPDX_ZK_IMAGE_ID
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn verify_spdx_zk_receipt_rejects_fake_receipt() {
        let gov_key = SigningKey::from_bytes(&[41u8; 32]);
        let issuer_key = SigningKey::from_bytes(&[42u8; 32]);
        let registry = sign_policy_registry(
            SignedLicensePolicyRegistry {
                version: 1,
                registry_id: "fake-check".into(),
                obligations: BTreeMap::from([("MIT".into(), BTreeSet::from(["attr".into()]))]),
                permitted_obligations: BTreeSet::from(["attr".into()]),
                governance_public_key: [0u8; 32],
                signature_hex: String::new(),
            },
            &gov_key,
        );
        let policy = LicensePolicy {
            version: 1,
            obligations: registry.obligations.clone(),
            permitted_obligations: registry.permitted_obligations.clone(),
            require_zk: true,
            zk_config: Some(ZkLicenseConfig::with_pinned_guest(
                issuer_key.verifying_key().to_bytes(),
                gov_key.verifying_key().to_bytes(),
                registry.digest(),
            )),
            require_tee: false,
            tee_config: None,
            trusted_sbom_issuers: BTreeMap::new(),
            sbom_issuer_threshold: 1,
            sigstore_oidc_policy: None,
        };
        let img = guest_image_id();
        let public_inputs = ZkSpdxPublicInputs {
            checker: CHECKER_ZK.into(),
            guest_image_id: img,
            policy_digest: policy.digest(),
            policy_registry_digest: registry.digest(),
            governance_public_key: gov_key.verifying_key().to_bytes(),
            sbom_issuer_public_key: issuer_key.verifying_key().to_bytes(),
            sbom_digest: arkhe_core::Digest32([1u8; 32]),
            artifact_digest: arkhe_core::Digest32([2u8; 32]),
            compatible: true,
        };
        let journal_bytes = postcard::to_allocvec(&public_inputs).unwrap();
        let fake_inner = risc0_zkvm::InnerReceipt::Fake(risc0_zkvm::FakeReceipt::new(
            risc0_zkvm::MaybePruned::Pruned(risc0_zkvm::Digest::ZERO),
        ));
        let seal_bytes = postcard::to_allocvec(&fake_inner).unwrap();
        let receipt = ZkSpdxReceipt {
            guest_image_id: img,
            journal_digest: public_inputs.digest(),
            public_inputs,
            journal_bytes,
            seal_bytes,
        };
        assert_eq!(
            verify_spdx_zk_receipt(&receipt, &policy).unwrap_err(),
            "fake zkVM receipts are unconditionally rejected"
        );
    }
}
