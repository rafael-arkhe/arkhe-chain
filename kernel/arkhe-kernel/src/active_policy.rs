//! Active policy document and production signed-bundle resolver.
//!
//! Available unconditionally (no SQLite feature required) so PostgreSQL-backed
//! runtimes enforce `SignedPolicyBundle` + `TrustStore` (`SignaturePolicy::Required`)
//! without splitting operational state across SQLite and PostgreSQL.

use arkhe_core::{
    work::{WorkIntent, WorkIntentType},
    worker::CognitiveOperation,
};
use arkhe_governance::{
    policy_bundle::{SignaturePolicy, SignedPolicyBundle, TrustStore},
    EvidenceKindRequirement, PolicyBinding, PolicyResolver, PolicyVerdict,
};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

pub const ACTIVE_POLICY_SCHEMA: &str = "arkhe.kernel.active-policy/1";

/// Declarative default-deny policy document carried inside the candidate bytes
/// of an activated `SignedPolicyBundle`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivePolicyDocument {
    pub schema: String,
    pub allowed_intents: Vec<WorkIntentType>,
    /// Subset of `allowed_intents` that require a signed, exact, single-use
    /// review approval before any effect may execute.
    #[serde(default)]
    pub review_required_intents: Vec<WorkIntentType>,
}

impl ActivePolicyDocument {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let doc: Self = serde_json::from_slice(bytes)
            .map_err(|e| format!("invalid active policy document JSON: {e}"))?;
        if doc.schema != ACTIVE_POLICY_SCHEMA {
            return Err(format!("unknown active policy schema {:?}", doc.schema));
        }
        Ok(doc)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        serde_json::to_vec(self).map_err(|e| format!("serialize active policy document: {e}"))
    }
}

/// Default-deny [`PolicyResolver`] backed by an [`ActivePolicyDocument`].
#[derive(Debug, Clone)]
pub struct ActivePolicyResolver(pub ActivePolicyDocument);

impl PolicyResolver for ActivePolicyResolver {
    fn review_routing_required(&self, intent: &WorkIntent, _binding: &PolicyBinding) -> bool {
        self.0.review_required_intents.contains(&intent.intent_type)
    }

    fn resolve(&self, intent: &WorkIntent, _binding: &PolicyBinding) -> PolicyVerdict {
        if self.0.allowed_intents.contains(&intent.intent_type) {
            PolicyVerdict::Allow
        } else {
            PolicyVerdict::Deny(format!(
                "intent {:?} not permitted by active policy",
                intent.intent_type
            ))
        }
    }
}

/// Policy statements carried inside `SignedPolicyBundle::payload.statements`
/// for live runtime deployments using admitted evidence and review routing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPolicyStatements {
    pub schema: String,
    pub allowed_intents: Vec<WorkIntentType>,
    #[serde(default)]
    pub review_required_intents: Vec<WorkIntentType>,
    #[serde(default)]
    pub allowed_worker_modules: Vec<String>,
    #[serde(default)]
    pub allowed_worker_operations: Vec<CognitiveOperation>,
    #[serde(default)]
    pub human_review_modules: Vec<String>,
    #[serde(default)]
    pub automatic_review_approved: bool,
    /// When true, the runtime must fail closed at startup if `ARKHE_AP2_ROLE_URL` is absent.
    #[serde(default)]
    pub ap2_verification_enabled: bool,
}

impl SignedPolicyStatements {
    pub fn from_value(value: serde_json::Value) -> Result<Self, String> {
        let statements: Self = serde_json::from_value(value)
            .map_err(|e| format!("invalid signed policy statements JSON: {e}"))?;
        if statements.schema != ACTIVE_POLICY_SCHEMA {
            return Err(format!(
                "unknown active policy schema {:?}",
                statements.schema
            ));
        }
        Ok(statements)
    }

    pub fn active_policy_document(&self) -> ActivePolicyDocument {
        ActivePolicyDocument {
            schema: self.schema.clone(),
            allowed_intents: self.allowed_intents.clone(),
            review_required_intents: self.review_required_intents.clone(),
        }
    }
}

/// Production [`PolicyResolver`] backed by a verified [`SignedPolicyBundle`],
/// deployment [`TrustStore`] (`SignaturePolicy::Required`), rollback floor, and
/// [`ActivePolicyResolver`].
///
/// Fails closed at both construction (startup) and request evaluation time if
/// the trust store is empty, the bundle is unsigned/expired/rolled back, or
/// the presented [`PolicyBinding`] does not match the verified bundle.
#[derive(Debug, Clone)]
pub struct SignedPolicyResolver {
    bundle: SignedPolicyBundle,
    trust_store: TrustStore,
    min_version: u64,
    inner: ActivePolicyResolver,
    allowed_worker_modules: Vec<String>,
    allowed_worker_operations: Vec<CognitiveOperation>,
    human_review_modules: Vec<String>,
    automatic_review_approved: bool,
    ap2_verification_enabled: bool,
}

impl SignedPolicyResolver {
    /// Verify `bundle` against `trust_store` with `SignaturePolicy::Required`
    /// at timestamp `now` (Unix seconds) and rollback floor `min_version`.
    pub fn from_bundle(
        bundle: SignedPolicyBundle,
        trust_store: TrustStore,
        min_version: u64,
        now: i64,
    ) -> Result<(Self, PolicyBinding), String> {
        let binding = bundle
            .verify(&trust_store, min_version, SignaturePolicy::Required, now)
            .map_err(|e| format!("signed policy bundle rejected: {e:?}"))?;
        let statements = SignedPolicyStatements::from_value(bundle.payload.statements.clone())?;
        let inner = ActivePolicyResolver(statements.active_policy_document());
        let resolver = Self {
            bundle,
            trust_store,
            min_version,
            inner,
            allowed_worker_modules: statements.allowed_worker_modules,
            allowed_worker_operations: statements.allowed_worker_operations,
            human_review_modules: statements.human_review_modules,
            automatic_review_approved: statements.automatic_review_approved,
            ap2_verification_enabled: statements.ap2_verification_enabled,
        };
        Ok((resolver, binding))
    }

    /// Re-verify the active bundle against the trust store and rollback floor
    /// at `now` and confirm `binding` matches the verified bundle exactly.
    pub fn verify_at(&self, binding: &PolicyBinding, now: i64) -> Result<(), String> {
        let verified = self
            .bundle
            .verify(
                &self.trust_store,
                self.min_version,
                SignaturePolicy::Required,
                now,
            )
            .map_err(|e| format!("signed policy bundle invalid at request time: {e:?}"))?;
        if &verified != binding {
            return Err("policy binding does not match active signed policy bundle".into());
        }
        Ok(())
    }

    pub fn bundle(&self) -> &SignedPolicyBundle {
        &self.bundle
    }

    pub fn ap2_verification_enabled(&self) -> bool {
        self.ap2_verification_enabled
    }
}

fn current_unix_secs() -> Result<i64, String> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock before unix epoch".to_string())?
        .as_secs();
    i64::try_from(secs).map_err(|_| "system clock overflow".to_string())
}

impl PolicyResolver for SignedPolicyResolver {
    fn review_routing_required(&self, intent: &WorkIntent, binding: &PolicyBinding) -> bool {
        self.inner.review_routing_required(intent, binding)
    }

    fn human_review_modules(&self, _intent: &WorkIntent, _binding: &PolicyBinding) -> Vec<String> {
        self.human_review_modules.clone()
    }

    fn automatic_review_approved(&self, _intent: &WorkIntent, _binding: &PolicyBinding) -> bool {
        self.automatic_review_approved
    }

    fn required_worker_evidence(
        &self,
        _intent: &WorkIntent,
        _binding: &PolicyBinding,
    ) -> Option<EvidenceKindRequirement> {
        if self.allowed_worker_modules.is_empty() || self.allowed_worker_operations.is_empty() {
            return None;
        }
        Some(EvidenceKindRequirement {
            allowed_modules: self.allowed_worker_modules.clone(),
            allowed_operations: self.allowed_worker_operations.clone(),
        })
    }

    fn resolve(&self, intent: &WorkIntent, binding: &PolicyBinding) -> PolicyVerdict {
        let now = match current_unix_secs() {
            Ok(now) => now,
            Err(reason) => return PolicyVerdict::Deny(reason),
        };
        if let Err(reason) = self.verify_at(binding, now) {
            return PolicyVerdict::Deny(reason);
        }
        self.inner.resolve(intent, binding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_core::{work::RequestIdentity, Digest32};
    use arkhe_governance::policy_bundle::{sign_policy_bundle, PolicyPayload};
    use ed25519_dalek::SigningKey;
    use serde_json::json;

    fn now_secs() -> i64 {
        current_unix_secs().unwrap()
    }

    fn sample_intent(intent_type: WorkIntentType) -> WorkIntent {
        WorkIntent {
            requested_by: "operator".into(),
            intent_type,
            target: Digest32([1; 32]),
            parameters_digest: Digest32([2; 32]),
            context: vec![],
            context_refs: vec![],
            request_identity: RequestIdentity::new(b"signed-policy-test"),
            claimed_created_at: 0,
        }
    }

    fn sample_bundle(
        version: u64,
        min_version: u64,
        issued_at: i64,
        expires_at: i64,
        signer: &SigningKey,
    ) -> SignedPolicyBundle {
        let payload = PolicyPayload {
            policy_id: "prod-policy-v1".into(),
            statements: json!({
                "schema": ACTIVE_POLICY_SCHEMA,
                "allowed_intents": ["Publish", "Simulate"],
                "review_required_intents": ["Publish"],
                "allowed_worker_modules": ["analyzer-v1"],
                "allowed_worker_operations": ["Analyze"],
                "human_review_modules": ["human-review-v1"],
                "automatic_review_approved": false
            }),
        };
        sign_policy_bundle(
            payload,
            version,
            min_version,
            "arkhe-governance",
            "prod-key-1",
            issued_at,
            expires_at,
            signer,
        )
    }

    #[test]
    fn signed_policy_resolver_verifies_and_enforces_allowed_intents() {
        let now = now_secs();
        let signer = SigningKey::from_bytes(&[9u8; 32]);
        let mut trust = TrustStore::new();
        trust.insert_signing("prod-key-1", &signer).unwrap();
        let bundle = sample_bundle(2, 1, now - 60, now + 3600, &signer);

        let (resolver, binding) = SignedPolicyResolver::from_bundle(bundle, trust, 2, now).unwrap();
        assert_eq!(
            resolver.resolve(&sample_intent(WorkIntentType::Publish), &binding),
            PolicyVerdict::Allow
        );
        assert!(matches!(
            resolver.resolve(&sample_intent(WorkIntentType::ApproveExpense), &binding),
            PolicyVerdict::Deny(_)
        ));
        assert!(resolver.review_routing_required(&sample_intent(WorkIntentType::Publish), &binding));
        assert!(resolver
            .required_worker_evidence(&sample_intent(WorkIntentType::Publish), &binding)
            .is_some());
    }

    #[test]
    fn signed_policy_resolver_fails_closed_on_empty_trust_unsigned_rollback_and_expiry() {
        let now = now_secs();
        let signer = SigningKey::from_bytes(&[10u8; 32]);
        let mut trust = TrustStore::new();
        trust.insert_signing("prod-key-1", &signer).unwrap();

        let valid = sample_bundle(2, 1, now - 60, now + 3600, &signer);
        // Empty trust store
        assert!(
            SignedPolicyResolver::from_bundle(valid.clone(), TrustStore::new(), 1, now).is_err()
        );
        // Unsigned bundle
        let mut unsigned = valid.clone();
        unsigned.signature = None;
        assert!(SignedPolicyResolver::from_bundle(unsigned, trust.clone(), 1, now).is_err());
        // Rollback below min_version
        assert!(SignedPolicyResolver::from_bundle(valid, trust.clone(), 3, now).is_err());
        // Expired bundle
        let expired = sample_bundle(2, 1, now - 120, now - 1, &signer);
        assert!(SignedPolicyResolver::from_bundle(expired, trust, 1, now).is_err());
    }
}
