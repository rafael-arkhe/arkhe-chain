//! Opt-in signed governance profile. Deployment supplies independently trusted roots.
use crate::classification::ClassificationPolicy;
use arkhe_core::{
    canonical::encode_value,
    work::{WorkIntent, WorkIntentType},
    worker::CognitiveOperation,
    Digest32,
};
pub use arkhe_governance::policy_bundle::{
    CustodyModel, GovernanceApproval, GovernanceTrustRegistry, TrustRegistryError,
    TrustedGovernanceKey, VerifiedQuorum, TRUST_REGISTRY_SCHEMA_VERSION,
};
use arkhe_governance::{EvidenceKindRequirement, PolicyBinding, PolicyResolver, PolicyVerdict};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TriagePolicyProfile {
    pub version: u16,
    pub policy_id: String,
    pub policy_version: u64,
    pub requested_by: String,
    pub classification_policy: ClassificationPolicy,
    pub allowed_modules: Vec<String>,
    pub required_evidence: Vec<RequiredTriageEvidence>,
    pub valid_from_ms: i64,
    pub valid_until_ms: i64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RequiredTriageEvidence {
    ClassificationDigest,
    ClassificationPolicyDigest,
}
impl TriagePolicyProfile {
    pub fn digest(&self) -> Digest32 {
        Digest32::blake3(
            b"AKG:TRIAGE:GOVERNANCE-PROFILE:v1\0",
            &encode_value(&serde_json::json!({
                "version":self.version,"policy_id":self.policy_id,"policy_version":self.policy_version,
                "requested_by":self.requested_by,"classification_policy":self.classification_policy.digest().to_hex(),
                "allowed_modules":self.allowed_modules,"required_evidence":self.required_evidence,"valid_from_ms":self.valid_from_ms,"valid_until_ms":self.valid_until_ms
            })),
        )
    }
    pub fn validate(&self) -> Result<(), String> {
        self.classification_policy
            .validate()
            .map_err(|e| e.to_string())?;
        if self.version != 1
            || self.policy_version == 0
            || self.policy_id.trim().is_empty()
            || self.policy_id.len() > 128
            || self.requested_by.trim().is_empty()
            || self.requested_by.len() > 256
            || self.allowed_modules.is_empty()
            || self.allowed_modules.len() > 32
            || self
                .allowed_modules
                .iter()
                .any(|id| id.trim().is_empty() || id.len() > 128)
            || self
                .allowed_modules
                .iter()
                .enumerate()
                .any(|(i, id)| self.allowed_modules[..i].contains(id))
            || self.valid_from_ms < 0
            || self.valid_until_ms <= self.valid_from_ms
            || self.required_evidence.len() != 2
            || !self
                .required_evidence
                .contains(&RequiredTriageEvidence::ClassificationDigest)
            || !self
                .required_evidence
                .contains(&RequiredTriageEvidence::ClassificationPolicyDigest)
        {
            return Err("invalid triage governance profile".into());
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedTriagePolicyProfile {
    pub profile: TriagePolicyProfile,
    pub registry_digest: Digest32,
    pub approvals: Vec<GovernanceApproval>,
}
impl SignedTriagePolicyProfile {
    pub fn signing_bytes(&self, key_id: &str) -> Vec<u8> {
        let mut bytes = b"AKG:TRIAGE:GOVERNANCE-APPROVAL:v1\0".to_vec();
        bytes.extend(encode_value(&serde_json::json!({"profile_digest":self.profile.digest().to_hex(),"registry_digest":self.registry_digest.to_hex(),"key_id":key_id})));
        bytes
    }
}
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or(-1)
}
/// Cannot be constructed from an unsigned profile or a key supplied inside that profile.
pub struct VerifiedTriagePolicy {
    profile: TriagePolicyProfile,
    approval_valid_until_ms: i64,
}
impl VerifiedTriagePolicy {
    pub fn verify(
        signed: SignedTriagePolicyProfile,
        registry: &GovernanceTrustRegistry,
        independently_pinned_registry_digest: Digest32,
    ) -> Result<Self, String> {
        let now_secs = now_ms() / 1_000;
        Self::verify_with_freshness(
            signed,
            registry,
            independently_pinned_registry_digest,
            0,
            now_secs,
            now_secs,
        )
    }

    pub fn verify_with_freshness(
        signed: SignedTriagePolicyProfile,
        registry: &GovernanceTrustRegistry,
        independently_pinned_registry_digest: Digest32,
        pinned_min_epoch: u64,
        snapshot_issued_at: i64,
        now_secs: i64,
    ) -> Result<Self, String> {
        signed.profile.validate()?;
        if independently_pinned_registry_digest == Digest32::ZERO
            || signed.registry_digest != independently_pinned_registry_digest
        {
            return Err("registry does not match independently pinned trust root".into());
        }
        let quorum = registry
            .verify_quorum(
                &signed.approvals,
                &signed.profile.policy_id,
                independently_pinned_registry_digest,
                pinned_min_epoch,
                snapshot_issued_at,
                now_secs,
                |key_id| signed.signing_bytes(key_id),
            )
            .map_err(|err| err.to_string())?;
        let snapshot_expires_at_ms = quorum
            .snapshot_expires_at
            .saturating_mul(1_000)
            .saturating_add(999);
        let approval_valid_until_ms = signed
            .profile
            .valid_until_ms
            .min(quorum.approval_valid_until_ms)
            .min(snapshot_expires_at_ms);
        let result = Self {
            profile: signed.profile,
            approval_valid_until_ms,
        };
        if !result.current() {
            return Err("governance profile expired or not yet valid".into());
        }
        Ok(result)
    }
    fn current(&self) -> bool {
        let now = now_ms();
        now >= self.profile.valid_from_ms && now < self.approval_valid_until_ms
    }
    fn matches(&self, intent: &WorkIntent, binding: &PolicyBinding) -> bool {
        self.current()
            && intent.intent_type == WorkIntentType::TriageReport
            && intent.requested_by == self.profile.requested_by
            && binding.policy_id == self.profile.policy_id
            && binding.version == self.profile.policy_version
            && binding.policy_digest == self.profile.digest()
    }
    pub fn binding(&self) -> PolicyBinding {
        PolicyBinding {
            policy_id: self.profile.policy_id.clone(),
            version: self.profile.policy_version,
            policy_digest: self.profile.digest(),
        }
    }
    pub fn classification_policy(&self) -> &ClassificationPolicy {
        &self.profile.classification_policy
    }
}
impl PolicyResolver for VerifiedTriagePolicy {
    fn required_classification_policy(
        &self,
        intent: &WorkIntent,
        binding: &PolicyBinding,
    ) -> Option<Digest32> {
        self.matches(intent, binding)
            .then(|| self.profile.classification_policy.digest())
    }
    fn required_worker_evidence(
        &self,
        intent: &WorkIntent,
        binding: &PolicyBinding,
    ) -> Option<EvidenceKindRequirement> {
        self.matches(intent, binding)
            .then(|| EvidenceKindRequirement {
                allowed_modules: self.profile.allowed_modules.clone(),
                allowed_operations: vec![CognitiveOperation::Decide],
            })
    }
    fn resolve(&self, intent: &WorkIntent, binding: &PolicyBinding) -> PolicyVerdict {
        if self.matches(intent, binding) {
            PolicyVerdict::Allow
        } else {
            PolicyVerdict::Deny(
                "triage profile is inactive or does not match caller and binding".into(),
            )
        }
    }
}
