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
pub const CHECKER_SPDX_V1: &str = "arkhe/spdx23-obligations/v1";
pub const CHECKER_SPDX_V2_ZK: &str = "arkhe/spdx23-obligations/v2-zk";
pub const CHECKER_SPDX_V2_TEE: &str = "arkhe/spdx23-obligations/v2-tee";

/// Pinned RISC Zero zkVM guest ELF image ID for `arkhe/spdx23-obligations/v2-zk`.
///
/// Updated deterministically by `scripts/build-spdx-zk-guest.sh` and verified in CI
/// against `risc0_binfmt::compute_image_id(SPDX_ZK_GUEST_ELF)`.
pub const PINNED_SPDX_ZK_IMAGE_ID: [u8; 32] = [
    0xe1, 0xf8, 0xb8, 0x73, 0x34, 0x18, 0x56, 0xf9, 0x6b, 0xfe, 0x61, 0xee, 0xdf, 0xe2, 0x16, 0x04,
    0x52, 0x9d, 0xf8, 0x4b, 0x05, 0xea, 0xe4, 0xac, 0x80, 0x1b, 0x51, 0x39, 0x78, 0x4a, 0x04, 0xdc,
];

fn default_sbom_issuer_threshold() -> u16 {
    1
}

fn default_tee_collateral_ttl_secs() -> u64 {
    24 * 60 * 60
}

fn default_allowed_tcb_statuses() -> Vec<String> {
    vec!["UpToDate".into()]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SbomIssuerSignature {
    pub key_id: String,
    pub signature_hex: String,
}

/// Pinned keyless Sigstore OIDC identity policy for offline SBOM provenance verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigstoreOidcPolicy {
    /// Exact Fulcio SAN certificate identity (e.g. GitHub Actions workflow ref URI).
    pub certificate_identity: String,
    /// Exact OIDC token issuer URL (e.g. `https://token.actions.githubusercontent.com`).
    pub certificate_oidc_issuer: String,
    /// Pinned lowercase 64-char SHA-256 hex digest of `trusted_root.json`.
    pub trusted_root_sha256: String,
}

/// Collateral freshness posture for TEE-attested SPDX verification.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TeeCollateralPolicy {
    /// Fail closed whenever collateral did not come from a fresh live PCCS fetch
    /// (`degraded == true` or `StaleCache` is rejected via `enforce_strict_collateral`).
    #[default]
    StrictLivePccs,
    /// Allow fresh local cached collateral within `max_collateral_ttl_secs`;
    /// expired/stale collateral is still rejected fail-closed.
    FreshLocalCacheAllowed,
}

/// Pinned Intel TDX enclave measurement (`MRTD` and optional `RTMR0..3`, 48-byte lowercase hex).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeeMeasurementPin {
    /// Required 48-byte `MRTD` measurement (96 lowercase hex chars).
    pub mr_td_hex: String,
    /// Optional pinned `RTMR0..RTMR3` measurements (each 96 lowercase hex chars when `Some`).
    #[serde(default)]
    pub rtmrs_hex: [Option<String>; 4],
}

/// Pinned Intel TDX TEE attestation policy inside an operator's `LicensePolicy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeeLicenseConfig {
    /// Non-empty set of allowed TDX enclave measurement pins (`MRTD` + `RTMR0..3`).
    pub pinned_measurements: Vec<TeeMeasurementPin>,
    /// Collateral freshness and degradation posture enforced during DCAP verification.
    #[serde(default)]
    pub collateral_policy: TeeCollateralPolicy,
    /// Maximum allowed collateral age in seconds before it is treated as expired/stale.
    #[serde(default = "default_tee_collateral_ttl_secs")]
    pub max_collateral_ttl_secs: u64,
    /// Pinned governance Ed25519 verifying key that signed the `SignedPolicyBundle`.
    pub governance_public_key: [u8; 32],
    /// Pinned governance `key_id` in the deployment `TrustStore`.
    pub governance_key_id: String,
    /// Canonical digest of the governance-signed `SignedPolicyBundle`.
    pub policy_bundle_digest: Digest32,
    /// Minimum governance policy bundle version accepted by the enclave.
    pub min_policy_version: u64,
    /// Allowed Intel DCAP TCB status strings (defaults to `["UpToDate"]`).
    #[serde(default = "default_allowed_tcb_statuses")]
    pub allowed_tcb_statuses: Vec<String>,
}

/// Public journal outputs emitted by a TDX-attested `arkhe/spdx23-obligations/v2-tee` worker.
/// Contains only cryptographic commitments; never raw SBOM or artifact bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeeSpdxPublicInputs {
    pub checker: String,
    pub policy_digest: Digest32,
    pub policy_bundle_digest: Digest32,
    pub governance_public_key: [u8; 32],
    pub sbom_digest: Digest32,
    pub artifact_digest: Digest32,
    pub compatible: bool,
    pub evaluated_at_unix_secs: u64,
}

impl TeeSpdxPublicInputs {
    pub fn digest(&self) -> Digest32 {
        commitment(b"AKG:LICENSE:TEE-PUBLIC-INPUTS:v2\0", self)
    }
}

/// Serialized PCCS collateral and provenance bundled with a TEE receipt for
/// deterministic offline verification inside pure verifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeeSpdxCollateral {
    /// JSON-serialized `dcap_qvl::QuoteCollateralV3`.
    pub collateral_json: String,
    /// Unix timestamp in microseconds when the collateral was fetched.
    pub fetched_at_unix_us: u64,
    /// Live PCCS URL if fetched directly from PCCS; `None` indicates local cache (`degraded = true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pccs_url: Option<String>,
}

/// Hardware-attested confidential SPDX-2.3 receipt backed by an Intel TDX DCAP quote.
/// Binds `journal_digest` into the 64-byte TDX `report_data` via `arkhe_tee::derive_report_data`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeeSpdxReceipt {
    pub public_inputs: TeeSpdxPublicInputs,
    pub journal_digest: Digest32,
    /// Raw binary Intel TDX DCAP quote (v4 or v5), lowercase hex-encoded.
    pub tdx_quote_hex: String,
    /// PCCS collateral and provenance used to verify the DCAP quote deterministically.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collateral: Option<TeeSpdxCollateral>,
    /// Explicit verification timestamp (Unix seconds) for deterministic DCAP and TTL checks.
    pub verified_at_unix_secs: u64,
}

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
    #[serde(default)]
    pub require_tee: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tee_config: Option<TeeLicenseConfig>,
    /// Pinned Ed25519 verifying keys of trusted SBOM issuers (`key_id -> [u8; 32]`).
    #[serde(default)]
    pub trusted_sbom_issuers: BTreeMap<String, [u8; 32]>,
    /// Minimum distinct issuer signatures required from `trusted_sbom_issuers`.
    #[serde(default = "default_sbom_issuer_threshold")]
    pub sbom_issuer_threshold: u16,
    /// Optional pinned keyless Sigstore OIDC identity policy for offline SBOM provenance verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sigstore_oidc_policy: Option<SigstoreOidcPolicy>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tee_receipt: Option<TeeSpdxReceipt>,
}

/// Política formal de refinamento Lean 4 (`lean4-ffi`) exigida para emissão de [`AuthorityToken`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lean4RefinementPolicy {
    pub required_kernel_mode: String,
    pub quorum_threshold: u32,
    pub total_verifiers: u32,
    pub policy_digest: Digest32,
    pub trusted_verifiers: BTreeMap<String, [u8; 32]>,
}

/// Assinatura Ed25519 de um verificador confiável do quórum Lean 4 (`lean4-ffi`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lean4VerifierSignature {
    pub verifier_id: String,
    pub signature: Vec<u8>,
}

/// Prova de refinamento formal emitida pelo quórum Lean 4 (`lean4-ffi`) vinculada ao relógio lógico.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lean4RefinementProof {
    pub intent_digest: Digest32,
    pub proposal_digest: Digest32,
    pub verdict_digest: Digest32,
    pub commit_certificate_digest: Digest32,
    pub policy_digest: Digest32,
    pub kernel_mode: String,
    pub verdict_code: i32,
    pub approved: bool,
    pub commit_lamport: u64,
    pub quorum_signatures: Vec<Lean4VerifierSignature>,
}
impl Lean4RefinementProof {
    pub fn digest(&self) -> Digest32 {
        commitment(b"AKG:LEAN4:REFINEMENT:v1\0", self)
    }

    /// Calcula o digest canônico assinado pelos verificadores do quórum Lean 4,
    /// cobrindo todos os campos exceto `quorum_signatures`.
    pub fn signing_digest(&self) -> Digest32 {
        #[derive(Serialize)]
        struct SigningPayload<'a> {
            intent_digest: Digest32,
            proposal_digest: Digest32,
            verdict_digest: Digest32,
            commit_certificate_digest: Digest32,
            policy_digest: Digest32,
            kernel_mode: &'a str,
            verdict_code: i32,
            approved: bool,
            commit_lamport: u64,
        }
        commitment(
            b"AKG:LEAN4:REFINEMENT:SIGN:v1\0",
            &SigningPayload {
                intent_digest: self.intent_digest,
                proposal_digest: self.proposal_digest,
                verdict_digest: self.verdict_digest,
                commit_certificate_digest: self.commit_certificate_digest,
                policy_digest: self.policy_digest,
                kernel_mode: &self.kernel_mode,
                verdict_code: self.verdict_code,
                approved: self.approved,
                commit_lamport: self.commit_lamport,
            },
        )
    }
}

/// Token tipado de autoridade (L8/L9) condicionado à aprovação formal em `lean4-ffi`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityToken {
    pub token_id: String,
    pub intent_digest: Digest32,
    pub proposal_digest: Digest32,
    pub verdict_digest: Digest32,
    pub commit_certificate_digest: Digest32,
    pub policy_digest: Digest32,
    pub kernel_mode: String,
    pub issued_lamport: u64,
    pub signer_public_key: [u8; 32],
    pub signature: Vec<u8>,
}
impl AuthorityToken {
    pub fn digest(&self) -> Digest32 {
        commitment(b"AKG:AUTHORITY:TOKEN:v1\0", self)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "spec", deny_unknown_fields)]
#[allow(clippy::large_enum_variant)]
pub enum FormalPredicate {
    License(LicensePolicy),
    PaymentMandate(PaymentPolicy),
    Lean4Refinement(Lean4RefinementPolicy),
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
    Lean4Refinement(Box<Lean4RefinementProof>),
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
pub struct PaymentProof {
    pub role: Ap2RoleAttestation,
    pub role_signature: Vec<u8>,
    pub closed_sd_jwt: String,
    pub open_sd_jwt: Option<String>,
    pub checkout_jwt: String,
    pub checkpoint_signature: Vec<u8>,
    pub leaf_index: u32,
    pub proof: arkhe_mmr::InclusionProof,
}
impl ProofCarryingOutput {
    pub fn digest(&self) -> Digest32 {
        commitment(b"AKG:FORMAL:PROOF:v1\0", self)
    }
}
