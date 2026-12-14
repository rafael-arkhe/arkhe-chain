//! Pure bounded SPDX-2.3 evaluator and governance/issuer signature verification
//! shared by `arkhe-verify-core` (host/WASM) and the `spdx-zk-guest` zkVM guest.
//!
//! Any modification to `evaluate_spdx_document`, `verify_policy_registry`, or
//! `verify_sbom_issuer_signature` is compiled directly into the reproducible
//! RISC Zero guest ELF and therefore changes `guest_image_id()`.

use arkhe_core::{
    formal_proof::{
        LicenseInput, LicenseOutput, LicensePolicy, SignedLicensePolicyRegistry, ZkSpdxPublicInputs,
    },
    Digest32,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};

pub const CHECKER_ZK: &str = "arkhe/spdx23-obligations/v2-zk";
pub const MAX_SBOM_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_SPDX_PACKAGES: usize = 4096;
pub const MAX_ARTIFACT_BYTES: usize = 16 * 1024 * 1024;
const SBOM_ISSUER_DOMAIN: &[u8] = b"AKG:LICENSE:SBOM-ISSUER:v1\0";

/// Private witness + policy context passed from the host into the zkVM guest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpdxZkGuestInput {
    pub guest_image_id: [u8; 32],
    pub input: LicenseInput,
    pub sbom_issuer_signature_hex: String,
    pub policy_registry: SignedLicensePolicyRegistry,
    pub policy: LicensePolicy,
}

/// Encode `SpdxZkGuestInput` using self-describing JSON so `skip_serializing_if`
/// optional fields on `LicensePolicy` round-trip reliably across host and guest.
pub fn encode_guest_input(input: &SpdxZkGuestInput) -> Result<Vec<u8>, &'static str> {
    serde_json::to_vec(input).map_err(|_| "failed to encode ZK guest input")
}

/// Decode `SpdxZkGuestInput` inside the zkVM guest.
pub fn decode_guest_input(bytes: &[u8]) -> Result<SpdxZkGuestInput, &'static str> {
    serde_json::from_slice(bytes).map_err(|_| "failed to decode SpdxZkGuestInput")
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Document {
    spdx_version: String,
    data_license: String,
    #[serde(rename = "SPDXID")]
    id: String,
    name: String,
    document_namespace: String,
    creation_info: Creation,
    document_describes: Vec<String>,
    packages: Vec<Package>,
    #[serde(default)]
    files: Vec<File>,
    #[serde(default)]
    snippets: Vec<serde_json::Value>,
    #[serde(default)]
    external_document_refs: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
struct Creation {
    creators: Vec<String>,
    created: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PackageVerificationCode {
    package_verification_code_value: String,
    #[serde(default)]
    package_verification_code_excluded_files: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Package {
    #[serde(rename = "SPDXID")]
    id: String,
    name: String,
    download_location: String,
    files_analyzed: bool,
    #[serde(default)]
    package_verification_code: Option<PackageVerificationCode>,
    license_concluded: String,
    license_declared: String,
    copyright_text: String,
    #[serde(default)]
    checksums: Vec<Checksum>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct File {
    #[serde(rename = "SPDXID")]
    id: String,
    file_name: String,
    license_concluded: String,
    license_info_in_files: Vec<String>,
    copyright_text: String,
    checksums: Vec<Checksum>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Checksum {
    algorithm: String,
    checksum_value: String,
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn is_valid_sha1_hex(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn expression_allowed(
    text: &str,
    obligations: &BTreeMap<String, BTreeSet<String>>,
    permitted_obligations: &BTreeSet<String>,
) -> Result<bool, &'static str> {
    if text.len() > 4096 {
        return Err("license expression too long");
    }
    let expr = spdx::Expression::parse(text).map_err(|_| "unsupported SPDX expression")?;
    Ok(expr.evaluate(|req| {
        obligations
            .get(&req.to_string())
            .is_some_and(|required| required.is_subset(permitted_obligations))
    }))
}

/// Core bounded SPDX-2.3 parser and obligation evaluator shared by transparent
/// mode (`v1`) and the zkVM guest circuit (`v2-zk`).
pub fn evaluate_spdx_document(
    input: &LicenseInput,
    obligations: &BTreeMap<String, BTreeSet<String>>,
    permitted_obligations: &BTreeSet<String>,
) -> Result<LicenseOutput, &'static str> {
    if input.spdx_json.len() > MAX_SBOM_BYTES
        || input.artifact.len() > MAX_ARTIFACT_BYTES
        || input.artifact.is_empty()
        || obligations.is_empty()
        || obligations.len() > 256
    {
        return Err("license input or policy outside bounds");
    }
    // Struct deserialization rejects duplicate recognized fields. This parser
    // intentionally supports a strict subset, not arbitrary SPDX documents.
    let doc: Document =
        serde_json::from_str(&input.spdx_json).map_err(|_| "invalid SPDX document")?;
    if doc.spdx_version != "SPDX-2.3"
        || doc.data_license != "CC0-1.0"
        || doc.id != "SPDXRef-DOCUMENT"
        || doc.name.trim().is_empty()
        || !doc.document_namespace.starts_with("https://")
        || doc.creation_info.creators.is_empty()
        || doc.creation_info.created.trim().is_empty()
        || doc.document_describes.len() != 1
        || doc.packages.is_empty()
        || doc.packages.len() > MAX_SPDX_PACKAGES
        || doc.files.len() > 4096
        || !doc.snippets.is_empty()
        || !doc.external_document_refs.is_empty()
    {
        return Err("SPDX document outside licensing subset");
    }
    let mut ids = HashSet::from([doc.id.as_str()]);
    let mut root_found = false;
    for p in &doc.packages {
        if !p.id.starts_with("SPDXRef-")
            || !ids.insert(&p.id)
            || p.name.trim().is_empty()
            || p.download_location.trim().is_empty()
            || p.copyright_text.trim().is_empty()
            || p.license_declared.trim().is_empty()
            || !expression_allowed(&p.license_concluded, obligations, permitted_obligations)?
        {
            return Err("package license obligations rejected");
        }
        if p.files_analyzed {
            let Some(pvc) = &p.package_verification_code else {
                return Err("filesAnalyzed=true package missing packageVerificationCode");
            };
            if !is_valid_sha1_hex(&pvc.package_verification_code_value)
                || pvc.package_verification_code_excluded_files.len() > 256
                || pvc
                    .package_verification_code_excluded_files
                    .iter()
                    .any(|f| f.trim().is_empty())
            {
                return Err("invalid packageVerificationCode");
            }
        } else if p.package_verification_code.is_some() {
            return Err("packageVerificationCode forbidden when filesAnalyzed is false");
        }
        if p.id == doc.document_describes[0] {
            let sums: Vec<_> = p
                .checksums
                .iter()
                .filter(|c| c.algorithm == "SHA256")
                .collect();
            if sums.len() != 1 || sums[0].checksum_value != hex::encode(sha256(&input.artifact)) {
                return Err("SPDX root package does not bind artifact SHA256");
            }
            root_found = true;
        }
    }
    for f in &doc.files {
        if !f.id.starts_with("SPDXRef-")
            || !ids.insert(&f.id)
            || f.file_name.trim().is_empty()
            || f.copyright_text.trim().is_empty()
            || f.checksums.is_empty()
            || f.license_info_in_files.is_empty()
            || !expression_allowed(&f.license_concluded, obligations, permitted_obligations)?
        {
            return Err("file license obligations rejected");
        }
        // Do not discard separately discovered licensing information.
        for expr in &f.license_info_in_files {
            if !expression_allowed(expr, obligations, permitted_obligations)? {
                return Err("file discovered license rejected");
            }
        }
    }
    if !root_found {
        return Err("missing described root package");
    }
    Ok(LicenseOutput {
        compatible: true,
        sbom_digest: input.sbom_digest(),
        artifact_digest: input.artifact_digest(),
    })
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
    let key = VerifyingKey::from_bytes(issuer_public_key).map_err(|_| "invalid SBOM issuer key")?;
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

/// Execute the full zkVM guest verification circuit over `SpdxZkGuestInput` and
/// return the public journal outputs to commit.
pub fn execute_spdx_zk_guest(
    guest_input: &SpdxZkGuestInput,
) -> Result<ZkSpdxPublicInputs, &'static str> {
    // 1. Enforce strict input size caps (512 KiB SBOM, 16 MiB artifact).
    if guest_input.input.spdx_json.len() > MAX_SBOM_BYTES
        || guest_input.input.artifact.len() > MAX_ARTIFACT_BYTES
        || guest_input.input.artifact.is_empty()
    {
        return Err("ZK license witness outside strict size caps");
    }
    if guest_input.policy.version != 1 || !guest_input.policy.require_zk {
        return Err("policy does not enable ZK SPDX proving");
    }
    let zk_cfg = guest_input
        .policy
        .zk_config
        .as_ref()
        .ok_or("missing pinned ZkLicenseConfig in policy")?;
    if guest_input.guest_image_id == [0u8; 32]
        || zk_cfg.pinned_image_id != guest_input.guest_image_id
    {
        return Err("policy pins a different zkVM guest image ID");
    }

    // 2. Verify governance-signed obligation registry inside the guest.
    verify_policy_registry(&guest_input.policy_registry, &zk_cfg.governance_public_key)?;
    let registry_digest = guest_input.policy_registry.digest();
    if registry_digest != zk_cfg.policy_registry_digest {
        return Err("governance policy registry digest mismatch");
    }
    if guest_input.policy_registry.obligations != guest_input.policy.obligations
        || guest_input.policy_registry.permitted_obligations
            != guest_input.policy.permitted_obligations
    {
        return Err("policy obligation table diverges from governance-signed registry");
    }

    // 3. Verify SBOM issuer signature inside the guest.
    let sbom_digest = guest_input.input.sbom_digest();
    verify_sbom_issuer_signature(
        sbom_digest,
        &zk_cfg.sbom_issuer_public_key,
        &guest_input.sbom_issuer_signature_hex,
    )?;

    // 4. Parse bounded SPDX-2.3 JSON, verify artifact SHA-256 checksum, and evaluate
    //    the governance-signed obligation table inside the guest.
    let output = evaluate_spdx_document(
        &guest_input.input,
        &guest_input.policy_registry.obligations,
        &guest_input.policy_registry.permitted_obligations,
    )?;

    Ok(ZkSpdxPublicInputs {
        checker: CHECKER_ZK.into(),
        guest_image_id: guest_input.guest_image_id,
        policy_digest: guest_input.policy.digest(),
        policy_registry_digest: registry_digest,
        governance_public_key: zk_cfg.governance_public_key,
        sbom_issuer_public_key: zk_cfg.sbom_issuer_public_key,
        sbom_digest: output.sbom_digest,
        artifact_digest: output.artifact_digest,
        compatible: output.compatible,
    })
}
