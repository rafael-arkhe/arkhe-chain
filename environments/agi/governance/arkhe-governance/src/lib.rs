use arkhe_core::{work::WorkIntent, Digest32};

#[derive(Debug, Clone)]
pub struct PolicyBinding {
    pub policy_id: String,
    pub version: u64,
    pub policy_digest: Digest32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyVerdict {
    Allow,
    Deny(String),
    Inconclusive(String),
}

pub trait PolicyResolver: Send + Sync {
    fn resolve(&self, intent: &WorkIntent, binding: &PolicyBinding) -> PolicyVerdict;
}

/// Development policy: only explicitly unprotected intents may pass.
/// Protected-transition policy must be supplied by a real governance profile.
pub struct DevPolicyResolver;

impl PolicyResolver for DevPolicyResolver {
    fn resolve(&self, intent: &WorkIntent, _binding: &PolicyBinding) -> PolicyVerdict {
        use arkhe_core::work::WorkIntentType::*;
        match intent.intent_type {
            DraftDocument | QueryKnowledgeBase | Simulate => PolicyVerdict::Allow,
            _ => PolicyVerdict::Deny("no protected-transition rule in dev profile".into()),
        }
    }
}
