//! zkVM guest program and receipt verifier for `arkhe/spdx23-obligations/v2-zk`.
//!
//! Inside the guest circuit, the prover:
//! 1. Enforces strict input size caps (512 KiB SBOM, 16 MiB artifact).
//! 2. Verifies the governance Ed25519 signature over `SignedLicensePolicyRegistry`.
//! 3. Verifies the SBOM issuer Ed25519 signature over the SBOM digest.
//! 4. Parses the bounded SPDX-2.3 JSON, verifies the root package SHA-256
//!    checksum matches the artifact bytes, and evaluates all package/file
//!    license expressions against the governance-signed obligation table.
//! 5. Emits a compact `ZkSpdxReceipt` committing to `sbom_digest`,
//!    `artifact_digest`, and `policy_registry_digest` without disclosing raw
//!    SBOM JSON or artifact bytes to the verifier.

#[cfg(feature = "dev-simulated-zk")]
use crate::license::{evaluate_spdx_document, MAX_ARTIFACT_BYTES, MAX_SBOM_BYTES};
use arkhe_core::{
    formal_proof::{
        LicenseInput, LicensePolicy, SignedLicensePolicyRegistry, ZkSpdxReceipt,
    },
    Digest32,
};
#[cfg(feature = "dev-simulated-zk")]
use arkhe_core::formal_proof::{ZkLicenseConfig, ZkSpdxPublicInputs};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

pub const CHECKER_ZK: &str = "arkhe/spdx23-obligations/v2-zk";

const GUEST_PROGRAM_SPEC: &[u8] =
    b"arkhe/spdx23-obligations/v2-zk:spdx-2.3:sha256:ed25519-issuer:ed25519-gov-registry";
const SBOM_ISSUER_DOMAIN: &[u8] = b"AKG:LICENSE:SBOM-ISSUER:v1\0";
#[cfg(feature = "dev-simulated-zk")]
const ZK_WITNESS_DOMAIN: &[u8] = b"AKG:LICENSE:ZK-WITNESS:v2\0";
#[cfg(feature = "dev-simulated-zk")]
const ZK_TRACE_DOMAIN: &[u8] = b"AKG:LICENSE:ZK-TRACE:v2\0";
#[cfg(feature = "dev-simulated-zk")]
const ZK_CHALLENGE_DOMAIN: &[u8] = b"AKG:LICENSE:ZK-CHALLENGE:v2\0";
#[cfg(feature = "dev-simulated-zk")]
const ZK_CONSTRAINT_DOMAIN: &[u8] = b"AKG:LICENSE:ZK-CONSTRAINT:v2\0";
#[cfg(feature = "dev-simulated-zk")]
const ZK_RECEIPT_DOMAIN: &[u8] = b"AKG:LICENSE:ZK-RECEIPT:v2\0";

/// Deterministic guest image ID pinned by operators in `ZkLicenseConfig`.
pub fn guest_image_id() -> [u8; 32] {
    Digest32::blake3(b"AKG:LICENSE:ZK-IMAGE-ID:v2\0", GUEST_PROGRAM_SPEC).0
}

/// Private witness supplied exclusively to the zkVM guest prover.
/// Never transmitted to `ContainmentGate` or included in `LicenseProof`.
#[derive(Debug, Clone)]
pub struct SpdxZkGuestWitness {
    pub input: LicenseInput,
    pub sbom_issuer_signature_hex: String,
    pub policy_registry: SignedLicensePolicyRegistry,
    /// Fresh 32-byte blinding salt for hiding the private witness commitment.
    pub blinding_salt: [u8; 32],
}

/// Sign a governance obligation registry with the governance Ed25519 key.
pub fn sign_policy_registry(
    mut registry: SignedLicensePolicyRegistry,
    governance_key: &SigningKey,
) -> SignedLicensePolicyRegistry {
    registry.governance_public_key = governance_key.verifying_key().to_bytes();
    let sig = governance_key.sign(&registry.signing_bytes());
    registry.signature_hex = hex::encode(sig.to_bytes());
    registry
}

/// Verify a governance-signed obligation registry against a pinned key.
pub fn verify_policy_registry(
    registry: &SignedLicensePolicyRegistry,
    expected_governance_key: &[u8; 32],
) -> Result<(), &'static str> {
    if registry.version != 1
        || registry.registry_id.trim().is_empty()
        || registry.obligations.is_empty()
        || registry.obligations.len() > 256
        || registry.governance_public_key != *expected_governance_key
        || *expected_governance_key == [0u8; 32]
    {
        return Err("invalid governance policy registry");
    }
    let key = VerifyingKey::from_bytes(expected_governance_key)
        .map_err(|_| "invalid governance public key")?;
    if key.is_weak() {
        return Err("weak governance public key");
    }
    let raw = hex::decode(&registry.signature_hex)
        .map_err(|_| "invalid governance registry signature hex")?;
    let sig =
        Signature::from_slice(&raw).map_err(|_| "invalid governance registry signature length")?;
    key.verify_strict(&registry.signing_bytes(), &sig)
        .map_err(|_| "governance policy registry signature rejected")
}

/// Sign an SBOM digest as an authenticated SBOM issuer.
pub fn sign_sbom_digest(sbom_digest: Digest32, issuer_key: &SigningKey) -> String {
    let mut msg = Vec::with_capacity(SBOM_ISSUER_DOMAIN.len() + 32);
    msg.extend_from_slice(SBOM_ISSUER_DOMAIN);
    msg.extend_from_slice(&sbom_digest.0);
    hex::encode(issuer_key.sign(&msg).to_bytes())
}

/// Verify the SBOM issuer signature over `sbom_digest`.
pub fn verify_sbom_issuer_signature(
    sbom_digest: Digest32,
    issuer_public_key: &[u8; 32],
    signature_hex: &str,
) -> Result<(), &'static str> {
    if *issuer_public_key == [0u8; 32] {
        return Err("missing SBOM issuer public key");
    }
    let key =
        VerifyingKey::from_bytes(issuer_public_key).map_err(|_| "invalid SBOM issuer key")?;
    if key.is_weak() {
        return Err("weak SBOM issuer key");
    }
    let raw = hex::decode(signature_hex).map_err(|_| "invalid SBOM issuer signature hex")?;
    let sig = Signature::from_slice(&raw).map_err(|_| "invalid SBOM issuer signature length")?;
    let mut msg = Vec::with_capacity(SBOM_ISSUER_DOMAIN.len() + 32);
    msg.extend_from_slice(SBOM_ISSUER_DOMAIN);
    msg.extend_from_slice(&sbom_digest.0);
    key.verify_strict(&msg, &sig)
        .map_err(|_| "SBOM issuer signature rejected")
}

#[cfg(feature = "dev-simulated-zk")]
fn compute_fiat_shamir_challenge(
    guest_image_id: &[u8; 32],
    journal_digest: &Digest32,
    witness_commitment: &[u8; 32],
    trace_root: &[u8; 32],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(guest_image_id);
    buf.extend_from_slice(&journal_digest.0);
    buf.extend_from_slice(witness_commitment);
    buf.extend_from_slice(trace_root);
    Digest32::blake3(ZK_CHALLENGE_DOMAIN, &buf).0
}

#[cfg(feature = "dev-simulated-zk")]
fn receipt_signing_bytes(receipt: &ZkSpdxReceipt) -> Vec<u8> {
    let mut buf = Vec::with_capacity(ZK_RECEIPT_DOMAIN.len() + 32 * 6);
    buf.extend_from_slice(ZK_RECEIPT_DOMAIN);
    buf.extend_from_slice(&receipt.guest_image_id);
    buf.extend_from_slice(&receipt.journal_digest.0);
    buf.extend_from_slice(&receipt.witness_commitment);
    buf.extend_from_slice(&receipt.trace_root);
    buf.extend_from_slice(&receipt.fiat_shamir_challenge);
    buf.extend_from_slice(&receipt.constraint_proof);
    buf
}

/// Execute the `arkhe/spdx23-obligations/v2-zk` zkVM guest program over a private
/// witness and emit a compact zero-knowledge receipt.
///
/// NOTE: Simulated Ed25519 receipts are strictly gated behind the non-production
/// `dev-simulated-zk` feature flag. Production builds fail closed and require
/// hardware-attested TEE workers until a real zkVM guest ships.
#[cfg(feature = "dev-simulated-zk")]
pub fn prove_spdx_zk(
    witness: &SpdxZkGuestWitness,
    policy: &LicensePolicy,
    prover_key: &SigningKey,
) -> Result<ZkSpdxReceipt, &'static str> {
    // 1. Enforce strict input size caps before proving to prevent unbounded proving time / OOM.
    if witness.input.spdx_json.len() > MAX_SBOM_BYTES
        || witness.input.artifact.len() > MAX_ARTIFACT_BYTES
        || witness.input.artifact.is_empty()
    {
        return Err("ZK license witness outside strict size caps");
    }
    if policy.version != 1 || !policy.require_zk {
        return Err("policy does not enable ZK SPDX proving");
    }
    let zk_cfg = policy
        .zk_config
        .as_ref()
        .ok_or("missing pinned ZkLicenseConfig in policy")?;
    let image_id = guest_image_id();
    if zk_cfg.pinned_image_id != image_id {
        return Err("policy pins a different zkVM guest image ID");
    }
    if prover_key.verifying_key().to_bytes() != zk_cfg.prover_public_key {
        return Err("prover key does not match pinned policy prover key");
    }

    // 2. Verify governance-signed obligation registry inside the guest.
    verify_policy_registry(&witness.policy_registry, &zk_cfg.governance_public_key)?;
    let registry_digest = witness.policy_registry.digest();
    if registry_digest != zk_cfg.policy_registry_digest {
        return Err("governance policy registry digest mismatch");
    }
    if witness.policy_registry.obligations != policy.obligations
        || witness.policy_registry.permitted_obligations != policy.permitted_obligations
    {
        return Err("policy obligation table diverges from governance-signed registry");
    }

    // 3. Verify SBOM issuer signature inside the guest.
    let sbom_digest = witness.input.sbom_digest();
    verify_sbom_issuer_signature(
        sbom_digest,
        &zk_cfg.sbom_issuer_public_key,
        &witness.sbom_issuer_signature_hex,
    )?;

    // 4. Parse bounded SPDX-2.3 JSON, verify artifact SHA-256 checksum, and evaluate
    //    the governance-signed obligation table inside the guest.
    let output = evaluate_spdx_document(
        &witness.input,
        &witness.policy_registry.obligations,
        &witness.policy_registry.permitted_obligations,
    )?;

    // 5. Build public journal, hiding witness commitment, constraint trace root,
    //    and Fiat-Shamir sealed receipt.
    let public_inputs = ZkSpdxPublicInputs {
        checker: CHECKER_ZK.into(),
        guest_image_id: image_id,
        policy_digest: policy.digest(),
        policy_registry_digest: registry_digest,
        governance_public_key: zk_cfg.governance_public_key,
        sbom_issuer_public_key: zk_cfg.sbom_issuer_public_key,
        sbom_digest: output.sbom_digest,
        artifact_digest: output.artifact_digest,
        compatible: output.compatible,
    };
    let journal_digest = public_inputs.digest();

    // Hiding commitment: BLAKE3(ZK_WITNESS_DOMAIN || blinding_salt || input.digest())
    let mut witness_buf = Vec::with_capacity(64);
    witness_buf.extend_from_slice(&witness.blinding_salt);
    witness_buf.extend_from_slice(&witness.input.digest().0);
    let witness_commitment = Digest32::blake3(ZK_WITNESS_DOMAIN, &witness_buf).0;

    // Deterministic execution trace root over the 4 verified guest constraints.
    let mut trace_buf = Vec::with_capacity(32 * 4);
    trace_buf.extend_from_slice(&registry_digest.0);
    trace_buf.extend_from_slice(&output.sbom_digest.0);
    trace_buf.extend_from_slice(&output.artifact_digest.0);
    trace_buf.extend_from_slice(&witness_commitment);
    let trace_root = Digest32::blake3(ZK_TRACE_DOMAIN, &trace_buf).0;

    let fiat_shamir_challenge = compute_fiat_shamir_challenge(
        &image_id,
        &journal_digest,
        &witness_commitment,
        &trace_root,
    );

    let mut constraint_buf = Vec::with_capacity(96);
    constraint_buf.extend_from_slice(&fiat_shamir_challenge);
    constraint_buf.extend_from_slice(&trace_root);
    constraint_buf.extend_from_slice(&witness.blinding_salt);
    let constraint_proof = Digest32::blake3(ZK_CONSTRAINT_DOMAIN, &constraint_buf).0;

    let mut receipt = ZkSpdxReceipt {
        guest_image_id: image_id,
        public_inputs,
        journal_digest,
        witness_commitment,
        trace_root,
        fiat_shamir_challenge,
        constraint_proof,
        prover_signature_hex: String::new(),
    };
    let sig = prover_key.sign(&receipt_signing_bytes(&receipt));
    receipt.prover_signature_hex = hex::encode(sig.to_bytes());
    Ok(receipt)
}

/// Production stub: simulated Ed25519 ZK SPDX proving is disabled unless the
/// explicit non-production `dev-simulated-zk` feature flag is enabled.
#[cfg(not(feature = "dev-simulated-zk"))]
pub fn prove_spdx_zk(
    _witness: &SpdxZkGuestWitness,
    _policy: &LicensePolicy,
    _prover_key: &SigningKey,
) -> Result<ZkSpdxReceipt, &'static str> {
    Err("simulated Ed25519 ZK SPDX proving is disabled in production builds; route confidential SBOM checks to hardware-attested TEE workers or enable dev-simulated-zk for local testing")
}

/// Verify a `ZkSpdxReceipt` against the operator's pinned `LicensePolicy` and
/// `ZkLicenseConfig` without accessing raw SBOM or artifact bytes.
///
/// NOTE: Simulated Ed25519 receipts are strictly gated behind `dev-simulated-zk`.
/// Production builds reject Ed25519-only receipts.
#[cfg(feature = "dev-simulated-zk")]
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
    if zk_cfg.pinned_image_id == [0u8; 32]
        || zk_cfg.pinned_image_id != expected_image_id
        || receipt.guest_image_id != zk_cfg.pinned_image_id
        || receipt.public_inputs.guest_image_id != zk_cfg.pinned_image_id
    {
        return Err("unpinned or mismatched zkVM guest image ID");
    }
    if zk_cfg.prover_public_key == [0u8; 32]
        || zk_cfg.sbom_issuer_public_key == [0u8; 32]
        || zk_cfg.governance_public_key == [0u8; 32]
        || zk_cfg.policy_registry_digest == Digest32::ZERO
    {
        return Err("incomplete ZK trust pins in policy");
    }

    let pub_in = &receipt.public_inputs;
    if pub_in.checker != CHECKER_ZK
        || !pub_in.compatible
        || pub_in.policy_digest != policy.digest()
        || pub_in.policy_registry_digest != zk_cfg.policy_registry_digest
        || pub_in.governance_public_key != zk_cfg.governance_public_key
        || pub_in.sbom_issuer_public_key != zk_cfg.sbom_issuer_public_key
        || pub_in.sbom_digest == Digest32::ZERO
        || pub_in.artifact_digest == Digest32::ZERO
    {
        return Err("ZK public inputs mismatch");
    }

    if receipt.journal_digest != pub_in.digest() {
        return Err("ZK journal digest mismatch");
    }
    if receipt.witness_commitment == [0u8; 32]
        || receipt.trace_root == [0u8; 32]
        || receipt.constraint_proof == [0u8; 32]
    {
        return Err("empty ZK commitment fields");
    }

    let expected_challenge = compute_fiat_shamir_challenge(
        &receipt.guest_image_id,
        &receipt.journal_digest,
        &receipt.witness_commitment,
        &receipt.trace_root,
    );
    if receipt.fiat_shamir_challenge != expected_challenge {
        return Err("ZK Fiat-Shamir challenge mismatch");
    }

    let prover_key = VerifyingKey::from_bytes(&zk_cfg.prover_public_key)
        .map_err(|_| "invalid pinned prover key")?;
    if prover_key.is_weak() {
        return Err("weak pinned prover key");
    }
    let raw_sig =
        hex::decode(&receipt.prover_signature_hex).map_err(|_| "invalid ZK receipt sig hex")?;
    let sig = Signature::from_slice(&raw_sig).map_err(|_| "invalid ZK receipt sig length")?;
    prover_key
        .verify_strict(&receipt_signing_bytes(receipt), &sig)
        .map_err(|_| "ZK receipt signature rejected")
}

/// Production stub: rejects simulated Ed25519 ZK SPDX receipts when `dev-simulated-zk`
/// is not enabled so production `require_zk` policies never accept Ed25519-only proofs.
#[cfg(not(feature = "dev-simulated-zk"))]
pub fn verify_spdx_zk_receipt(
    _receipt: &ZkSpdxReceipt,
    _policy: &LicensePolicy,
) -> Result<(), &'static str> {
    Err("simulated Ed25519 ZK SPDX receipts are rejected in production builds; enable dev-simulated-zk for non-production testing or use hardware-attested TEE workers")
}
