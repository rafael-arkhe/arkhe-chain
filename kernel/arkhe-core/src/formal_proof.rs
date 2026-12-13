//! Data for opt-in transparent/ZK license and role-validated AP2 payment predicates.
//! Neither the data nor the producer grants authority.
use crate::{canonical::encode_value, Digest32};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub fn commitment(domain: &[u8], value: &impl Serialize) -> Digest32 {
    Digest32::blake3(
        domain,
        &encode_value(&serde_json::to_value(value).expect("typed proof data")),
    )
}

pub const SBOM_ORIGIN_DOMAIN: &[u8] = b"AKG:LICENSE:SBOM-ORIGIN:v1\0";

fn default_sbom_issuer_threshold() -> u16 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SbomIssuerSignature {
    pub key_id: String,
    pub signature_hex: String,
}

/// Pinned RISC Zero zkVM guest ELF image ID for `arkhe/spdx23-obligations/v2-zk`.
///
/// Updated deterministically by `scripts/build-spdx-zk-guest.sh` and verified in CI
/// against `risc0_binfmt::compute_image_id(SPDX_ZK_GUEST_ELF)`.
pub const PINNED_SPDX_ZK_IMAGE_ID: [u8; 32] = [
    0x89, 0x71, 0xae, 0x99, 0x6a, 0xc0, 0x38, 0x20, 0x16, 0x9c, 0x8d, 0x81, 0x4e, 0xd3, 0x30, 0x8b,
    0xbb, 0x30, 0x9c, 0xe8, 0x8a, 0xbb, 0x34, 0x94, 0xd5, 0x8e, 0x60, 0xc5, 0x83, 0x6b, 0x19, 0xe6,
];

/// Pinned ZK verifier configuration inside an operator's `LicensePolicy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZkLicenseConfig {
    /// Pinned zkVM guest image ID for `arkhe/spdx23-obligations/v2-zk`.
    pub pinned_image_id: [u8; 32],
    /// Pinned SBOM issuer verifying key whose signature is checked inside the guest.
    pub sbom_issuer_public_key: [u8; 32],
    /// Pinned governance verifying key that signed the obligation registry.
    pub governance_public_key: [u8; 32],
    /// Canonical digest of the governance-signed obligation registry.
    pub policy_registry_digest: Digest32,
}

impl ZkLicenseConfig {
    /// Construct a `ZkLicenseConfig` pinned to the compiled `arkhe/spdx23-obligations/v2-zk`
    /// guest ELF image ID.
    pub fn with_pinned_guest(
        sbom_issuer_public_key: [u8; 32],
        governance_public_key: [u8; 32],
        policy_registry_digest: Digest32,
    ) -> Self {
        Self {
            pinned_image_id: PINNED_SPDX_ZK_IMAGE_ID,
            sbom_issuer_public_key,
            governance_public_key,
            policy_registry_digest,
        }
    }
}

/// Governance-signed obligation table committed by digest into ZK public inputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedLicensePolicyRegistry {
    pub version: u16,
    pub registry_id: String,
    pub obligations: BTreeMap<String, BTreeSet<String>>,
    pub permitted_obligations: BTreeSet<String>,
    pub governance_public_key: [u8; 32],
    pub signature_hex: String,
}

impl SignedLicensePolicyRegistry {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = b"AKG:LICENSE:REGISTRY:v1\0".to_vec();
        bytes.extend(encode_value(
            &serde_json::to_value(serde_json::json!({
                "version": self.version,
                "registry_id": self.registry_id,
                "obligations": self.obligations,
                "permitted_obligations": self.permitted_obligations,
                "governance_public_key": self.governance_public_key,
            }))
            .expect("typed registry"),
        ));
        bytes
    }

    pub fn digest(&self) -> Digest32 {
        commitment(b"AKG:LICENSE:REGISTRY-DIGEST:v1\0", self)
    }
}

/// Public journal outputs emitted by the `arkhe/spdx23-obligations/v2-zk` guest.
/// Contains only cryptographic commitments; never raw SBOM or artifact bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZkSpdxPublicInputs {
    pub checker: String,
    pub guest_image_id: [u8; 32],
    pub policy_digest: Digest32,
    pub policy_registry_digest: Digest32,
    pub governance_public_key: [u8; 32],
    pub sbom_issuer_public_key: [u8; 32],
    pub sbom_digest: Digest32,
    pub artifact_digest: Digest32,
    pub compatible: bool,
}

impl ZkSpdxPublicInputs {
    pub fn digest(&self) -> Digest32 {
        commitment(b"AKG:LICENSE:ZK-PUBLIC-INPUTS:v2\0", self)
    }
}

/// Compact zero-knowledge receipt proving SPDX-2.3 compliance without disclosing
/// raw SBOM JSON or artifact bytes to the verifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZkSpdxReceipt {
    /// Pinned zkVM guest image ID (`[u8; 32]`).
    pub guest_image_id: [u8; 32],
    /// Public journal outputs verified against `journal_bytes`.
    pub public_inputs: ZkSpdxPublicInputs,
    /// Canonical digest of `public_inputs`.
    pub journal_digest: Digest32,
    /// Raw public journal bytes committed by the zkVM guest.
    pub journal_bytes: Vec<u8>,
    /// Serialized zkVM cryptographic proof seal (`InnerReceipt`).
    pub seal_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LicensePolicy {
    pub version: u16,
    /// Governance-authored semantics, not an obligation table supplied by SPDX.
    pub obligations: BTreeMap<String, BTreeSet<String>>,
    pub permitted_obligations: BTreeSet<String>,
    pub require_zk: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zk_config: Option<ZkLicenseConfig>,
    /// Pinned Ed25519 verifying keys of trusted SBOM issuers (`key_id -> [u8; 32]`).
    #[serde(default)]
    pub trusted_sbom_issuers: BTreeMap<String, [u8; 32]>,
    /// Minimum distinct issuer signatures required from `trusted_sbom_issuers`.
    #[serde(default = "default_sbom_issuer_threshold")]
    pub sbom_issuer_threshold: u16,
}
impl LicensePolicy {
    pub fn digest(&self) -> Digest32 {
        commitment(b"AKG:LICENSE:POLICY:v1\0", self)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LicenseInput {
    pub spdx_json: String,
    pub artifact: Vec<u8>,
    /// Authenticated issuer signatures over `sbom_origin_message()`.
    #[serde(default)]
    pub sbom_signatures: Vec<SbomIssuerSignature>,
}
impl LicenseInput {
    pub fn digest(&self) -> Digest32 {
        commitment(b"AKG:LICENSE:INPUT:v1\0", self)
    }
    pub fn sbom_digest(&self) -> Digest32 {
        Digest32::blake3(b"AKG:LICENSE:SPDX:v1\0", self.spdx_json.as_bytes())
    }
    pub fn artifact_digest(&self) -> Digest32 {
        Digest32::blake3(b"AKG:LICENSE:ARTIFACT:v1\0", &self.artifact)
    }
    pub fn sbom_origin_message(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SBOM_ORIGIN_DOMAIN.len() + 64);
        out.extend_from_slice(SBOM_ORIGIN_DOMAIN);
        out.extend_from_slice(&self.sbom_digest().0);
        out.extend_from_slice(&self.artifact_digest().0);
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LicenseOutput {
    pub compatible: bool,
    pub sbom_digest: Digest32,
    pub artifact_digest: Digest32,
}
impl LicenseOutput {
    pub fn digest(&self) -> Digest32 {
        commitment(b"AKG:LICENSE:OUTPUT:v1\0", self)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LicenseProof {
    pub checker: String,
    pub policy_digest: Digest32,
    pub spec_digest: Digest32,
    pub intent_digest: Digest32,
    pub worker_digest: Digest32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<LicenseInput>,
    pub output: LicenseOutput,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zk_receipt: Option<ZkSpdxReceipt>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "spec", deny_unknown_fields)]
pub enum FormalPredicate {
    License(LicensePolicy),
    PaymentMandate(PaymentPolicy),
}
impl FormalPredicate {
    pub fn digest(&self) -> Digest32 {
        commitment(b"AKG:FORMAL:SPEC:v1\0", self)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "proof", deny_unknown_fields)]
pub enum ProofCarryingOutput {
    License(Box<LicenseProof>),
    PaymentMandate(Box<PaymentProof>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", deny_unknown_fields)]
pub enum Ap2Flow {
    Direct,
    Autonomous,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentExecution {
    pub network: String,
    pub payee: String,
    pub currency: String,
    pub amount_minor: u64,
    pub instrument_digest: Digest32,
    pub checkout_sha256: [u8; 32],
}
impl PaymentExecution {
    pub fn digest(&self) -> Digest32 {
        commitment(b"AKG:AP2:EXECUTION:v1\0", self)
    }
}

/// Signed by a trusted AP2 role AFTER its protocol verifier has validated
/// credentials, disclosures, signatures, vct, checkout binding and constraints.
/// This is an Arkhe bridge attestation, not an AP2 Payment Receipt or JWT.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ap2RoleAttestation {
    pub bridge_profile: String,
    pub ap2_version: String,
    pub role_id: String,
    pub flow: Ap2Flow,
    pub principal: String,
    pub operation_id: Digest32,
    pub policy_digest: Digest32,
    pub closed_sha256: [u8; 32],
    /// Role-authenticated credential identity, stable across SD-JWT presentations
    /// and disclosure/key-binding variants. Used for single-use consumption.
    pub closed_mandate_id: Digest32,
    pub open_sha256: Option<[u8; 32]>,
    pub execution: PaymentExecution,
    pub signatures_validated: bool,
    pub constraints_validated: bool,
    pub checkout_binding_validated: bool,
    pub open_issued_at: Option<i64>,
    pub closed_issued_at: i64,
    pub validated_at: i64,
    pub expires_at: i64,
}
impl Ap2RoleAttestation {
    pub fn digest(&self) -> Digest32 {
        commitment(b"AKG:AP2:ROLE:v1\0", self)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentCheckpoint {
    pub profile_digest: String,
    pub root: [u8; 32],
    pub leaf_count: u32,
    pub issued_at: i64,
}
impl PaymentCheckpoint {
    pub fn digest(&self) -> Digest32 {
        commitment(b"AKG:AP2:CHECKPOINT:v1\0", self)
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedJwk {
    pub kid: String,
    pub kty: String,
    pub crv: String,
    /// Base64url-encoded (no padding) 32-byte Ed25519 public key.
    pub x: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedJwks {
    pub keys: Vec<PinnedJwk>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentPolicy {
    pub version: u16,
    pub role_id: String,
    pub role_public_key: [u8; 32],
    pub log_public_key: [u8; 32],
    pub retained_checkpoint: PaymentCheckpoint,
    pub now: i64,
    pub max_role_age: i64,
    pub max_checkpoint_age: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_jwks: Option<PinnedJwks>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentStep {
    pub kind: String,
    pub direction: String,
    pub hash: [u8; 32],
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentProof {
    pub role: Ap2RoleAttestation,
    pub role_signature: Vec<u8>,
    pub closed_sd_jwt: String,
    pub open_sd_jwt: Option<String>,
    pub checkout_jwt: String,
    pub checkpoint_signature: Vec<u8>,
    pub leaf_index: u32,
    pub steps: Vec<PaymentStep>,
}
impl ProofCarryingOutput {
    pub fn digest(&self) -> Digest32 {
        commitment(b"AKG:FORMAL:PROOF:v1\0", self)
    }
}
