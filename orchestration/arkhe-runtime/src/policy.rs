//! Production signed policy loading and optional `AuthenticatedResolver` wrapping.
//!
//! Fails closed whenever the `TrustStore` is empty, the `SignedPolicyBundle` is
//! unsigned/expired/rolled back, or required configuration is missing.

use arkhe_core::{work::WorkIntent, Digest32};
use arkhe_governance::{
    authenticated::AuthenticatedResolver,
    policy_bundle::{SignedPolicyBundle, TrustStore},
    EvidenceKindRequirement, PolicyBinding, PolicyResolver, PolicyVerdict,
};
use arkhe_kernel::active_policy::SignedPolicyResolver;
use arkhe_verify_core::policy::Context as AuthenticatedPolicyContext;
use std::{
    collections::BTreeMap,
    env, fs,
    time::{SystemTime, UNIX_EPOCH},
};

/// Live runtime policy resolver backed by a cryptographically verified
/// [`SignedPolicyBundle`] and [`TrustStore`], optionally wrapped with
/// [`AuthenticatedResolver`] when an authenticated policy profile is configured.
pub enum RuntimePolicyResolver {
    Signed(SignedPolicyResolver),
    Authenticated(AuthenticatedResolver<SignedPolicyResolver>),
}

impl RuntimePolicyResolver {
    pub fn from_signed_bundle(
        bundle: SignedPolicyBundle,
        trust_store: TrustStore,
        min_version: u64,
        authenticated_context: Option<AuthenticatedPolicyContext>,
        now: i64,
    ) -> Result<(Self, PolicyBinding), String> {
        let (signed, binding) =
            SignedPolicyResolver::from_bundle(bundle, trust_store, min_version, now)?;
        let resolver = match authenticated_context {
            Some(ctx) => Self::Authenticated(AuthenticatedResolver::new(signed, ctx)),
            None => Self::Signed(signed),
        };
        Ok((resolver, binding))
    }

    pub fn is_authenticated(&self) -> bool {
        matches!(self, Self::Authenticated(_))
    }
}

impl PolicyResolver for RuntimePolicyResolver {
    fn authenticated_context(
        &self,
        intent: &WorkIntent,
        binding: &PolicyBinding,
    ) -> Option<AuthenticatedPolicyContext> {
        match self {
            Self::Signed(r) => r.authenticated_context(intent, binding),
            Self::Authenticated(r) => r.authenticated_context(intent, binding),
        }
    }

    fn required_formal_predicate(
        &self,
        intent: &WorkIntent,
        binding: &PolicyBinding,
    ) -> Option<arkhe_core::formal_proof::FormalPredicate> {
        match self {
            Self::Signed(r) => r.required_formal_predicate(intent, binding),
            Self::Authenticated(r) => r.required_formal_predicate(intent, binding),
        }
    }

    fn required_budget_proof(
        &self,
        intent: &WorkIntent,
        binding: &PolicyBinding,
    ) -> Option<arkhe_core::output_proof::BudgetSpec> {
        match self {
            Self::Signed(r) => r.required_budget_proof(intent, binding),
            Self::Authenticated(r) => r.required_budget_proof(intent, binding),
        }
    }

    fn review_routing_required(&self, intent: &WorkIntent, binding: &PolicyBinding) -> bool {
        match self {
            Self::Signed(r) => r.review_routing_required(intent, binding),
            Self::Authenticated(r) => r.review_routing_required(intent, binding),
        }
    }

    fn human_review_modules(&self, intent: &WorkIntent, binding: &PolicyBinding) -> Vec<String> {
        match self {
            Self::Signed(r) => r.human_review_modules(intent, binding),
            Self::Authenticated(r) => r.human_review_modules(intent, binding),
        }
    }

    fn automatic_review_approved(&self, intent: &WorkIntent, binding: &PolicyBinding) -> bool {
        match self {
            Self::Signed(r) => r.automatic_review_approved(intent, binding),
            Self::Authenticated(r) => r.automatic_review_approved(intent, binding),
        }
    }

    fn required_classification_policy(
        &self,
        intent: &WorkIntent,
        binding: &PolicyBinding,
    ) -> Option<Digest32> {
        match self {
            Self::Signed(r) => r.required_classification_policy(intent, binding),
            Self::Authenticated(r) => r.required_classification_policy(intent, binding),
        }
    }

    fn required_worker_evidence(
        &self,
        intent: &WorkIntent,
        binding: &PolicyBinding,
    ) -> Option<EvidenceKindRequirement> {
        match self {
            Self::Signed(r) => r.required_worker_evidence(intent, binding),
            Self::Authenticated(r) => r.required_worker_evidence(intent, binding),
        }
    }

    fn resolve(&self, intent: &WorkIntent, binding: &PolicyBinding) -> PolicyVerdict {
        match self {
            Self::Signed(r) => r.resolve(intent, binding),
            Self::Authenticated(r) => r.resolve(intent, binding),
        }
    }
}

/// Parse a JSON map `{ "<key_id>": "<64-hex-ed25519-verifying-key>" }` into a [`TrustStore`].
/// Fails closed if the map is empty or any key is malformed.
pub fn parse_trust_store_json(raw: &str) -> Result<TrustStore, String> {
    let keys: BTreeMap<String, String> =
        serde_json::from_str(raw).map_err(|e| format!("invalid trust store JSON: {e}"))?;
    if keys.is_empty() {
        return Err("trust store must contain at least one verifying key".into());
    }
    let mut store = TrustStore::new();
    for (key_id, hex_key) in keys {
        let bytes = hex::decode(hex_key.trim())
            .map_err(|_| format!("invalid hex verifying key for key_id {key_id:?}"))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| format!("verifying key for key_id {key_id:?} must be 32 bytes"))?;
        store
            .insert(key_id, arr)
            .map_err(|e| format!("trust store rejected anchor: {e:?}"))?;
    }
    Ok(store)
}

fn read_env_json(path_var: &str, inline_var: &str) -> Result<Option<String>, String> {
    if let Ok(path) = env::var(path_var) {
        if !path.trim().is_empty() {
            let content = fs::read_to_string(&path)
                .map_err(|e| format!("failed to read {path_var} ({path}): {e}"))?;
            return Ok(Some(content));
        }
    }
    if let Ok(raw) = env::var(inline_var) {
        if !raw.trim().is_empty() {
            return Ok(Some(raw));
        }
    }
    Ok(None)
}

/// Load and verify the production signed policy bundle, deployment trust store,
/// rollback floor, and optional authenticated policy profile from environment variables:
/// - `ARKHE_TRUST_STORE_PATH` or `ARKHE_TRUST_STORE_JSON` (required, non-empty)
/// - `ARKHE_POLICY_BUNDLE_PATH` or `ARKHE_POLICY_BUNDLE_JSON` (required, signed)
/// - `ARKHE_POLICY_MIN_VERSION` (optional `u64`, defaults to `1`)
/// - `ARKHE_AUTH_POLICY_CONTEXT_PATH` or `ARKHE_AUTH_POLICY_CONTEXT_JSON` (optional)
pub fn load_runtime_policy_from_env() -> Result<(RuntimePolicyResolver, PolicyBinding), String> {
    let trust_raw = read_env_json("ARKHE_TRUST_STORE_PATH", "ARKHE_TRUST_STORE_JSON")?
        .ok_or("ARKHE_TRUST_STORE_PATH or ARKHE_TRUST_STORE_JSON is required")?;
    let trust_store = parse_trust_store_json(&trust_raw)?;

    let bundle_raw = read_env_json("ARKHE_POLICY_BUNDLE_PATH", "ARKHE_POLICY_BUNDLE_JSON")?
        .ok_or("ARKHE_POLICY_BUNDLE_PATH or ARKHE_POLICY_BUNDLE_JSON is required")?;
    let bundle: SignedPolicyBundle = serde_json::from_str(&bundle_raw)
        .map_err(|e| format!("invalid signed policy bundle JSON: {e}"))?;

    let min_version = match env::var("ARKHE_POLICY_MIN_VERSION") {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse::<u64>()
            .map_err(|_| "invalid ARKHE_POLICY_MIN_VERSION".to_string())?,
        _ => 1,
    };

    let auth_ctx = match read_env_json(
        "ARKHE_AUTH_POLICY_CONTEXT_PATH",
        "ARKHE_AUTH_POLICY_CONTEXT_JSON",
    )? {
        Some(raw) => {
            let ctx: AuthenticatedPolicyContext = serde_json::from_str(&raw)
                .map_err(|e| format!("invalid authenticated policy context JSON: {e}"))?;
            Some(ctx)
        }
        None => None,
    };

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock before unix epoch".to_string())?
        .as_secs();
    let now = i64::try_from(now).map_err(|_| "system clock overflow".to_string())?;

    RuntimePolicyResolver::from_signed_bundle(bundle, trust_store, min_version, auth_ctx, now)
}
